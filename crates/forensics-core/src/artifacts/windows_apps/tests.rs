use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

/// A reader of one file.
type Reader = fn(&Input) -> Result<Vec<NewArtifact>, String>;

fn put_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A Notepad tab as Notepad writes one: `path` for a file's tab (none: never saved), the tab's `text`,
/// then the `edits` not folded in (position, deleted, added).
fn tab(path: Option<&str>, text: &str, unsaved: bool, edits: &[(u64, u64, &str)]) -> Vec<u8> {
    let mut b = b"NP".to_vec();
    put_uleb(&mut b, 0); // sequence
    let start = b.len();
    match path {
        Some(p) => {
            put_uleb(&mut b, 1);
            put_uleb(&mut b, p.encode_utf16().count() as u64);
            b.extend(utf16(p));
            put_uleb(&mut b, 1234); // the file's size
            b.extend([5, 1]); // UTF-8, CRLF
            put_uleb(&mut b, 133_500_000_000_000_000); // FILETIME: 2024-01-17 21:20 UTC
            b.extend([0xab; 32]); // SHA-256
            b.extend([0, 1]);
        }
        None => {
            put_uleb(&mut b, 0);
            b.push(1);
        }
    }
    put_uleb(&mut b, 0); // selection
    put_uleb(&mut b, 0);
    b.extend([1, 0, 0]); // word wrap, right to left, Unicode controls
    put_uleb(&mut b, 0); // more options: none
    put_uleb(&mut b, text.encode_utf16().count() as u64);
    b.extend(utf16(text));
    b.push(u8::from(unsaved));
    let crc = crc32fast::hash(&b[start..]);
    b.extend(crc.to_be_bytes());
    for (pos, del, add) in edits {
        let begin = b.len();
        put_uleb(&mut b, *pos);
        put_uleb(&mut b, *del);
        put_uleb(&mut b, add.encode_utf16().count() as u64);
        b.extend(utf16(add));
        let crc = crc32fast::hash(&b[begin..]);
        b.extend(crc.to_be_bytes());
    }
    b
}

fn rows_of(path: &str, bytes: Vec<u8>, read: Reader) -> Vec<NewArtifact> {
    read(&Input {
        path,
        source: Arc::new(BytesSource::new(bytes)),
        sibling: &|_| None,
    })
    .unwrap()
}

fn field(r: &NewArtifact, k: &str) -> Option<String> {
    r.data.get(k).and_then(|v| v.as_str()).map(str::to_string)
}

const TAB_PATH: &str =
    "/Users/a/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/0a1b.bin";

#[test]
fn the_files_of_the_applications_are_told_by_their_paths() {
    assert!(is_notepad_tab(&TAB_PATH.to_lowercase()));
    // A tab's state files are not its text.
    assert!(!is_notepad_tab(
        &TAB_PATH.replace(".bin", ".0.bin").to_lowercase()
    ));
    assert!(is_sticky_notes(
        "/users/a/appdata/local/packages/microsoft.microsoftstickynotes_8wekyb3d8bbwe/localstate/plum.sqlite"
    ));
    assert!(is_sticky_notes_legacy(
        "/users/a/appdata/roaming/microsoft/sticky notes/stickynotes.snt"
    ));
    assert_eq!(
        crate::artifacts::classify(TAB_PATH),
        Some(crate::artifacts::Role::NotepadTab)
    );
}

#[test]
fn a_files_tab_gives_its_path_its_date_and_what_it_held() {
    let rows = rows_of(
        TAB_PATH,
        tab(
            Some("C:\\Notes\\plan.txt"),
            "Rendez-vous\rà 10 h",
            true,
            &[],
        ),
        notepad,
    );
    let r = &rows[0];
    assert_eq!(field(r, "file").as_deref(), Some("C:\\Notes\\plan.txt"));
    assert_eq!(field(r, "content").as_deref(), Some("Rendez-vous\nà 10 h"));
    assert_eq!(
        field(r, "unsaved").as_deref(),
        Some("yes: the tab differs from the file")
    );
    assert_eq!(field(r, "encoding").as_deref(), Some("UTF-8"));
    assert_eq!(field(r, "line_endings").as_deref(), Some("CRLF"));
    assert_eq!(field(r, "sha256").as_deref().map(str::len), Some(64));
    assert_eq!(r.data["file_size"], serde_json::json!(1234));
    assert!(r
        .occurred
        .as_deref()
        .is_some_and(|t| t.starts_with("2024-01-17 21:20")));
    assert_eq!(field(r, "tab").as_deref(), Some("0a1b"));
}

#[test]
fn a_tab_never_saved_and_its_edits_not_folded_in_are_read() {
    // "abc", then "X" put at 1, then "b" deleted (now at 2): "aXc".
    let rows = rows_of(
        TAB_PATH,
        tab(None, "abc", false, &[(1, 0, "X"), (2, 1, "")]),
        notepad,
    );
    let r = &rows[0];
    assert!(field(r, "file").is_none());
    assert_eq!(field(r, "unsaved").as_deref(), Some("never saved"));
    assert_eq!(field(r, "content").as_deref(), Some("aXc"));
    assert_eq!(r.data["edits"], serde_json::json!(2));
}

#[test]
fn a_tab_whose_checksum_differs_is_said_never_guessed() {
    let mut b = tab(Some("C:\\a.txt"), "secret", false, &[]);
    let n = b.len();
    b[n - 8] ^= 1; // a byte of the text
    let r = &rows_of(TAB_PATH, b, notepad)[0];
    assert!(field(r, "content").is_none());
    assert!(field(r, "state").unwrap().contains("checksum"));
}

#[test]
fn edits_not_read_to_their_end_are_said() {
    // "abc", "X" put at 1, then an edit whose checksum differs: "aXbc" as far as it was read, said so.
    let mut b = tab(None, "abc", false, &[(1, 0, "X"), (0, 0, "Y")]);
    let n = b.len();
    b[n - 1] ^= 1;
    let r = &rows_of(TAB_PATH, b, notepad)[0];
    assert_eq!(field(r, "content").as_deref(), Some("aXbc"));
    let state = field(r, "state").unwrap();
    assert!(
        state.contains("checksum") && state.contains("after 1 edits"),
        "{state}"
    );
    // Cut inside an edit.
    let b = tab(None, "abc", false, &[(1, 0, "XYZ")]);
    let r = &rows_of(TAB_PATH, b[..b.len() - 3].to_vec(), notepad)[0];
    assert_eq!(field(r, "content").as_deref(), Some("abc"));
    assert!(field(r, "state").unwrap().contains("cut short"));
    // Read to its end: nothing said.
    let r = &rows_of(TAB_PATH, tab(None, "abc", false, &[(1, 0, "X")]), notepad)[0];
    assert!(field(r, "state").is_none());
}

#[test]
fn many_edits_at_the_start_of_a_long_tab_are_bounded() {
    // Each insertion at 0 moves the whole text: 300 of them over a million characters is more work
    // than a tab is given.
    let text = "a".repeat(1 << 20);
    let edits: Vec<(u64, u64, &str)> = (0..300).map(|_| (0, 0, "b")).collect();
    let started = std::time::Instant::now();
    let t = notepad_tab(&tab(None, &text, false, &edits)).unwrap();
    assert_eq!(t.stopped, Some("too many edits"));
    assert!(t.edits < 300);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn a_windows_7_note_keeps_its_text_stream_unless_the_rtf_says_more() {
    let s = |v: &str| Some(v.to_string());
    // The text stream cut short: the RTF, which says the same and more.
    assert_eq!(
        legacy_note_text(s("Liste\ndu marché complète"), s("Liste du")).as_deref(),
        Some("Liste\ndu marché complète")
    );
    // Different words: the text stream.
    assert_eq!(
        legacy_note_text(s("Liste de courses longue"), s("Autre chose")).as_deref(),
        Some("Autre chose")
    );
    assert_eq!(legacy_note_text(s("rtf"), None).as_deref(), Some("rtf"));
    assert_eq!(legacy_note_text(None, None), None);
}

#[test]
fn damaged_tabs_never_panic() {
    let good = tab(Some("C:\\a.txt"), "hello world", true, &[(5, 0, "!")]);
    for cut in 0..good.len() {
        let _ = notepad_tab(&good[..cut]);
    }
    let mut seed = 7u32;
    for _ in 0..500 {
        let mut b = good.clone();
        for _ in 0..4 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let i = (seed as usize >> 8) % b.len();
            b[i] = (seed >> 3) as u8;
        }
        let _ = notepad_tab(&b);
    }
    // A huge length claimed: refused, nothing allocated for it.
    let mut b = b"NP\x00\x01".to_vec();
    b.extend([0xff, 0xff, 0xff, 0xff, 0x0f]);
    assert!(notepad_tab(&b).is_none());
}

#[test]
fn sticky_notes_give_their_words_dates_colour_and_the_deleted_ones() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plum.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    // .NET ticks of 2026-01-01 00:00:00 UTC and ten minutes later.
    let t0: i64 = 639_028_224_000_000_000;
    con.execute_batch(&format!(
        "PRAGMA secure_delete = OFF;
         CREATE TABLE Note (Text varchar, WindowPosition varchar, IsOpen integer, IsAlwaysOnTop integer,
           Theme varchar, Type varchar, Id varchar primary key not null, ParentId varchar, CreatedAt bigint,
           DeletedAt bigint, UpdatedAt bigint);
         INSERT INTO Note VALUES ('\\id=11111111-0000-0000-0000-000000000001 Acheter du pain
\\id=11111111-0000-0000-0000-000000000002 Appeler Ada', 'ManagedPosition=', 1, 0, 'Yellow', NULL, 'N1', 'U1', {t0}, NULL, {t1});
         INSERT INTO Note VALUES ('\\id=22222222-0000-0000-0000-000000000001 Code du portail : 4721 et quelques mots de plus', '', 0, 1, 'Pink', NULL, 'N2', 'U1', {t0}, NULL, {t0});
         DELETE FROM Note WHERE Id = 'N2';",
        t1 = t0 + 6_000_000_000,
    ))
    .unwrap();
    drop(con);
    let rows = rows_of(
        "/Users/a/AppData/Local/Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalState/plum.sqlite",
        std::fs::read(&path).unwrap(),
        sticky_notes,
    );
    let live = rows
        .iter()
        .find(|r| field(r, "note_id").as_deref() == Some("N1"))
        .unwrap();
    assert_eq!(
        field(live, "text").as_deref(),
        Some("Acheter du pain\nAppeler Ada")
    );
    assert_eq!(live.title.as_deref(), Some("Acheter du pain"));
    assert_eq!(
        field(live, "created").as_deref(),
        Some("2026-01-01 00:00:00")
    );
    assert_eq!(
        field(live, "modified_on").as_deref(),
        Some("2026-01-01 00:10:00")
    );
    assert_eq!(field(live, "color").as_deref(), Some("Yellow"));
    // Its identity: its id (two notes may begin alike, and Windows 7's have no date).
    assert_eq!(live.origin_locator.as_deref(), Some("note N1"));
    assert_eq!(field(live, "open").as_deref(), Some("yes"));
    assert!(field(live, "recovered").is_none());
    // The deleted note: back from the file's free space, marked.
    let gone = rows
        .iter()
        .find(|r| field(r, "note_id").as_deref() == Some("N2"));
    let gone = gone.expect("the deleted note is recovered");
    assert!(field(gone, "text")
        .unwrap()
        .starts_with("Code du portail : 4721"));
    assert!(field(gone, "recovered").is_some());
}

#[test]
fn the_rtf_of_a_windows_7_note_gives_its_words_and_junk_is_refused() {
    assert_eq!(
        crate::viewer::rtf::plain_text(
            br"{\rtf1\ansi{\fonttbl{\f0 Segoe Print;}}\f0\fs22 Premi\'e8re ligne\par Seconde}"
        ),
        "Premi\u{e8}re ligne\nSeconde"
    );
    // Not a compound file: an error, never a panic.
    let input = Input {
        path: "/Users/a/AppData/Roaming/Microsoft/Sticky Notes/StickyNotes.snt",
        source: Arc::new(BytesSource::new(vec![0x41; 600])) as Arc<dyn DataSource>,
        sibling: &|_| None,
    };
    assert!(sticky_notes_legacy(&input).is_err());
}

/// The applications' files of a real Windows (`FORENSICS_WINAPPS`: a folder of `plum.sqlite` (+ `-wal`) and
/// Notepad's `<guid>.bin` files, extracted): every row, printed.
#[test]
#[ignore]
fn real_windows_apps() {
    let Ok(dir) = std::env::var("FORENSICS_WINAPPS") else {
        return;
    };
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let bytes = std::fs::read(e.path()).unwrap();
        let wal = std::fs::read(e.path().with_extension("sqlite-wal")).ok();
        let sibling = |n: &str| -> Option<Arc<dyn DataSource>> {
            n.ends_with("-wal")
                .then(|| wal.clone())
                .flatten()
                .map(|w| Arc::new(BytesSource::new(w)) as Arc<dyn DataSource>)
        };
        let (path, read): (String, Reader) = if name.ends_with("plum.sqlite") {
            ("/Users/x/AppData/Local/Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalState/plum.sqlite".into(), sticky_notes)
        } else if name.ends_with("MediaDb.v1.sqlite") || name.ends_with("shared.sqlite") {
            (
                format!("/Users/x/AppData/Local/Packages/Microsoft.Windows.Photos_8wekyb3d8bbwe/LocalState/{name}"),
                photos,
            )
        } else if name.ends_with(".bin") && name.matches('.').count() == 1 {
            (format!("/Users/x/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/{name}"), notepad)
        } else {
            continue;
        };
        let rows = read(&Input {
            path: &path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &sibling,
        })
        .unwrap();
        for r in rows {
            println!("{name}: {:?} {:?} {:?}", r.occurred, r.title, r.data);
        }
    }
}

fn sqlite_bytes(sql: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

/// FILETIME of 2026-01-01 00:00:00 UTC.
const FT0: i64 = 134_116_992_000_000_000;

#[test]
fn photos_of_windows_10_give_their_file_camera_faces_and_the_deleted_one() {
    let bytes = sqlite_bytes(&format!(
        "PRAGMA secure_delete = OFF;
         CREATE TABLE Folder (Folder_Id INTEGER PRIMARY KEY, Folder_Path TEXT, Folder_DateCreated INTEGER, Folder_DateModified INTEGER);
         CREATE TABLE Item (Item_Id INTEGER PRIMARY KEY, Item_MediaType INTEGER, Item_DateTaken INTEGER, Item_Width INTEGER,
           Item_Height INTEGER, Item_DateCreated INTEGER, Item_DateModified INTEGER, Item_ParentFolderId INTEGER, Item_FileName TEXT,
           Item_FileSize INTEGER, Item_Latitude REAL, Item_Longitude REAL, Item_Caption TEXT, Item_SimpleRating INTEGER,
           Item_CameraManufacturerId INTEGER, Item_CameraModelId INTEGER, Item_DateIngested INTEGER);
         CREATE TABLE CameraManufacturer (CameraManufacturer_Id INTEGER PRIMARY KEY, CameraManufacturer_Text TEXT);
         CREATE TABLE CameraModel (CameraModel_Id INTEGER PRIMARY KEY, CameraModel_Text TEXT);
         CREATE TABLE Person (Person_Id INTEGER PRIMARY KEY, Person_Name TEXT);
         CREATE TABLE Face (Face_Id INTEGER PRIMARY KEY, Face_ItemId INTEGER, Face_PersonId INTEGER);
         INSERT INTO Folder VALUES (1, 'C:\\Users\\a\\Pictures', {FT0}, {FT0});
         INSERT INTO CameraManufacturer VALUES (1, 'NIKON CORPORATION');
         INSERT INTO CameraModel VALUES (1, 'NIKON D90');
         INSERT INTO Person VALUES (1, 'Ada');
         INSERT INTO Item VALUES (1, 1, {taken}, 640, 480, {FT0}, {modified}, 1, 'plage.jpg', 12345, 48.85, 2.35, 'Vacances', 4, 1, 1, {FT0});
         INSERT INTO Face VALUES (1, 1, 1);
         INSERT INTO Face VALUES (2, 1, NULL);
         INSERT INTO Item VALUES (2, 1, {FT0}, 10, 10, {FT0}, {FT0}, 1, 'efface-ce-fichier-de-nom-assez-long.jpg', 999, NULL, NULL, NULL, 0, NULL, NULL, {FT0});
         DELETE FROM Item WHERE Item_Id = 2;",
        taken = FT0 + 36_000_000_000,
        modified = FT0 + 600_000_000,
    ));
    let rows = rows_of(
        "/Users/a/AppData/Local/Packages/Microsoft.Windows.Photos_8wekyb3d8bbwe/LocalState/MediaDb.v1.sqlite",
        bytes,
        photos,
    );
    let by = |f: &str| rows.iter().find(|r| field(r, "file").as_deref() == Some(f));
    let p = by("C:\\Users\\a\\Pictures\\plage.jpg").unwrap();
    assert_eq!(
        field(p, "camera").as_deref(),
        Some("NIKON CORPORATION NIKON D90")
    );
    assert_eq!(p.data["faces"], serde_json::json!(2));
    assert_eq!(field(p, "people").as_deref(), Some("Ada"));
    assert_eq!(field(p, "caption").as_deref(), Some("Vacances"));
    assert_eq!(field(p, "dimensions").as_deref(), Some("640 x 480"));
    // The camera's local time in its own column, never the row's date.
    assert_eq!(
        field(p, "taken_local").as_deref(),
        Some("2026-01-01 01:00:00")
    );
    assert_eq!(p.occurred.as_deref(), Some("2026-01-01 00:01:00"));
    assert!(rows
        .iter()
        .any(|r| field(r, "folder").as_deref() == Some("C:\\Users\\a\\Pictures")));
    // The picture deleted: back from the base's free space, its folder known.
    let gone =
        by("C:\\Users\\a\\Pictures\\efface-ce-fichier-de-nom-assez-long.jpg").expect("recovered");
    assert!(field(gone, "recovered").is_some());
}

#[test]
fn photos_of_windows_11_give_their_file_and_the_time_taken_in_utc() {
    let bytes = sqlite_bytes(&format!(
        "CREATE TABLE mediaFolder (FolderId UNSIGNED INT32 NOT NULL PRIMARY KEY, Path STRING NOT NULL UNIQUE, ParentFolderId UNSIGNED INT32 NOT NULL,
           DateCreated INT64 NOT NULL, DateModified INT64 NOT NULL);
         CREATE TABLE mediaItemFile (FolderId UNSIGNED INT32 NOT NULL, FileName STRING NOT NULL, MediaItemKey UNSIGNED INT64 PRIMARY KEY,
           DateCreated INT64 NOT NULL, DateModified INT64 NOT NULL, DateIngested INT64, FileSize INT64 NOT NULL, IsImage INT32 NOT NULL);
         CREATE TABLE mediaItemProps (MediaItemKey UNSIGNED INT64 PRIMARY KEY, DateTaken INT64, Width UNSIGNED INT32, Height UNSIGNED INT32,
           Rating UNSIGNED INT32, UserTags STRING, Latitude Decimal(8,6), Longitude Decimal(9,6));
         INSERT INTO mediaFolder VALUES (101, 'C:\\Users\\a\\Pictures\\2026', 0, {FT0}, {FT0});
         INSERT INTO mediaItemFile VALUES (101, '001.JPG', -42, {FT0}, {FT0}, {FT0}, 700000, 1);
         INSERT INTO mediaItemFile VALUES (101, 'clip.mp4', 7, {FT0}, {FT0}, {FT0}, 1000, 0);
         INSERT INTO mediaItemProps VALUES (-42, {taken}, 4000, 3000, 0, 'mer;plage', NULL, NULL);",
        taken = FT0 - 3_600_000_000,
    ));
    let rows = rows_of(
        "/Users/a/AppData/Local/Packages/Microsoft.Windows.Photos_8wekyb3d8bbwe/LocalState/shared.sqlite",
        bytes,
        photos,
    );
    let p = rows
        .iter()
        .find(|r| field(r, "file").as_deref() == Some("C:\\Users\\a\\Pictures\\2026\\001.JPG"))
        .unwrap();
    assert_eq!(field(p, "taken").as_deref(), Some("2025-12-31 23:54:00"));
    assert_eq!(p.occurred.as_deref(), Some("2025-12-31 23:54:00"));
    assert_eq!(field(p, "user_tags").as_deref(), Some("mer;plage"));
    assert_eq!(field(p, "dimensions").as_deref(), Some("4000 x 3000"));
    let clip = rows
        .iter()
        .find(|r| field(r, "file").is_some_and(|f| f.ends_with("clip.mp4")))
        .unwrap();
    assert_eq!(field(clip, "media_type").as_deref(), Some("video"));
    assert!(is_photos("/users/a/appdata/local/packages/microsoft.windows.photos_8wekyb3d8bbwe/localstate/shared.sqlite"));
}
