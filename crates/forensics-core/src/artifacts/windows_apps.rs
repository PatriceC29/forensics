//! The applications of Windows ("Applications" of the Windows artefacts): what an application the system
//! ships with keeps of what its user wrote or opened.
//!
//! - **Sticky Notes** (`apps.sticky_notes`):
//!   - Windows 10 (1607) and 11: `Microsoft.MicrosoftStickyNotes_<id>\LocalState\plum.sqlite` (its
//!     `-wal` beside it): `Note` -- `Text` (each paragraph `\id=<guid> <words>`), `Theme` (its colour),
//!     `IsOpen`, `IsAlwaysOnTop`, `WindowPosition`, `CreatedAt` / `UpdatedAt` / `DeletedAt` in .NET ticks
//!     (100 ns since 0001-01-01 UTC); a note the user deleted may still be in the file's free space;
//!   - Windows 7 and 8: `AppData\Roaming\Microsoft\Sticky Notes\StickyNotes.snt`, a compound file whose
//!     storages (one per note) hold the note as RTF (stream `0`) and as text (`3`).
//! - **Notepad** of Windows 11 (`apps.notepad`): `Microsoft.WindowsNotepad_<id>\LocalState\TabState\
//!   <guid>.bin`, one per tab, **what the tab held, saved or not** -- `NP`, a sequence number, the tab's
//!   kind (1 a file: its path, its size, encoding, line endings, last write as a FILETIME and the SHA-256
//!   of its bytes when it was opened or saved), the selection, the options, then **the tab's text**
//!   (UTF-16), whether it differs from the file, and a CRC-32 (big-endian) of what follows the sequence
//!   number; edits not yet folded in follow, each with its own CRC (position, characters deleted, the
//!   characters added). `<guid>.0.bin` / `.1.bin` are the tab's state (cursor), not its text. Read from
//!   the bytes of a real Windows 11 (Notepad 11.2401), every field checked by its CRC: a tab whose CRC
//!   does not match is said, never shown guessed.
//!
//! - **Photos** (`apps.photos`), the files the application indexed -- **a picture deleted from the disk
//!   may still be there, or in the base's free space** -- and the folders it watches:
//!   - Windows 10: `Microsoft.Windows.Photos_<id>\LocalState\MediaDb.v1.sqlite` (its `-wal` beside it):
//!     `Folder` (`Folder_Path`), `Item` (`Item_FileName`, `Item_ParentFolderId`, `Item_FileSize`,
//!     `Item_DateCreated` / `Item_DateModified` / `Item_DateIngested` as FILETIMEs (UTC), **`Item_DateTaken`
//!     the camera's EXIF time as is -- local time -- in a FILETIME**,
//!     `Item_Width` / `Item_Height`, `Item_Latitude` / `Item_Longitude`, `Item_Caption`, `Item_SimpleRating`,
//!     the camera by `CameraManufacturer` / `CameraModel`), `Face` / `Person` (the faces found, a person's
//!     name when the user gave one). The automatic tags (`ItemTags`) are numbers of the application's own
//!     resources, not words: not shown;
//!   - Windows 11: `LocalState\shared.sqlite`: `mediaFolder` (`Path`), `mediaItemFile` (`FileName`,
//!     `FolderId`, `FileSize`, `IsImage`, `DateCreated` / `DateModified` / `DateIngested`), `mediaItemProps`
//!     (`DateTaken` **converted to UTC**, `Width`, `Height`, `Rating`, `UserTags`, `Latitude`, `Longitude`).
//!
//! Paint, WordPad and Windows Media Player keep their recent files in the user's hive
//! (`artifacts::hives::ntuser`).

use super::{open_sqlite, put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::sqlite::rows::{deleted_rows, int, text, Row};

/// Notes and tabs read at most.
const MAX_ROWS: usize = 100_000;
/// A tab file read at most (a tab's text is Notepad's whole document).
const MAX_TAB: u64 = 256 << 20;
/// Characters of a note or a tab kept.
const MAX_TEXT: usize = 4 << 20;
/// Edits after a tab's text replayed at most.
const MAX_EDITS: usize = 1_000_000;
/// Characters the edits of a tab move, at most (each insertion shifts what follows it).
const MAX_EDIT_WORK: usize = 1 << 28;
/// Characters of all the notes of a `StickyNotes.snt` kept (its streams may share their sectors).
const MAX_SNT_TEXT: usize = 64 << 20;

/// Whether `lower` (a path in lower case) is Sticky Notes' store of Windows 10 and 11.
pub fn is_sticky_notes(lower: &str) -> bool {
    lower.ends_with("/localstate/plum.sqlite") && lower.contains("/microsoft.microsoftstickynotes_")
}

/// Whether `lower` is Sticky Notes' file of Windows 7 and 8.
pub fn is_sticky_notes_legacy(lower: &str) -> bool {
    lower.ends_with("/sticky notes/stickynotes.snt")
}

/// Whether `lower` is a base of Photos (Windows 10's `MediaDb.v1.sqlite`, Windows 11's `shared.sqlite`).
pub fn is_photos(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or("");
    lower.contains("/microsoft.windows.photos_")
        && lower.contains("/localstate/")
        && matches!(name, "mediadb.v1.sqlite" | "shared.sqlite")
}

/// Whether `lower` is a Notepad tab of Windows 11 (`<guid>.bin`, not its state files `.0.bin`, `.1.bin`).
pub fn is_notepad_tab(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or("");
    lower.contains("/microsoft.windowsnotepad_")
        && lower.contains("/localstate/tabstate/")
        && name.ends_with(".bin")
        && name.matches('.').count() == 1
}

/// .NET ticks (100 ns since 0001-01-01 UTC) as naive UTC.
fn ticks(v: Option<i64>) -> Option<String> {
    const UNIX_TICKS: i64 = 621_355_968_000_000_000;
    let t = v.filter(|t| *t > UNIX_TICKS)?;
    crate::messenger::utc_millis(Some((t - UNIX_TICKS) / 10_000))
}

fn yes_no(v: Option<i64>) -> Option<String> {
    v.map(|v| if v != 0 { "yes" } else { "no" }.to_string())
}

/// A note's words: each paragraph's `\id=<guid> ` marker left out.
pub(crate) fn note_text(raw: &str) -> String {
    raw.split(['\n', '\r'])
        .map(|line| match line.strip_prefix("\\id=") {
            Some(rest) => rest.split_once(' ').map_or("", |(_, words)| words),
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn sticky_row(r: &Row, recovered: Option<&str>) -> Option<NewArtifact> {
    let words = note_text(&text(r, "Text")?);
    let mut a = row("apps.sticky_notes");
    a.title = words
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.chars().take(120).collect());
    put(&mut a, "text", Some(words.chars().take(MAX_TEXT).collect()));
    let updated = ticks(int(r, "UpdatedAt"));
    a.occurred = updated.clone().or_else(|| ticks(int(r, "CreatedAt")));
    put(&mut a, "created", ticks(int(r, "CreatedAt")));
    put(&mut a, "modified_on", updated);
    put(&mut a, "deleted", ticks(int(r, "DeletedAt")));
    put(&mut a, "color", text(r, "Theme"));
    put(&mut a, "open", yes_no(int(r, "IsOpen")));
    put(&mut a, "on_top", yes_no(int(r, "IsAlwaysOnTop")));
    // A note's identity (its tags, the index): its id, two notes may share their first line and dates.
    a.origin_locator = text(r, "Id").map(|id| format!("note {id}"));
    put(&mut a, "note_id", text(r, "Id"));
    put(&mut a, "recovered", recovered.map(str::to_string));
    Some(a)
}

/// The notes of `plum.sqlite`, and those the file's free space still holds.
pub fn sticky_notes(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let mut rows: Vec<NewArtifact> =
        crate::sqlite::rows::table_rows_up_to(&db, "Note", None, MAX_ROWS)
            .iter()
            .filter_map(|r| sticky_row(r, None))
            .collect();
    let live: std::collections::HashSet<String> = rows
        .iter()
        .filter_map(|r| {
            r.data
                .get("note_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect();
    for (r, how) in deleted_rows(&db, "Note", None, MAX_ROWS) {
        // A note still in the table is not a deleted one.
        if text(&r, "Id").is_some_and(|id| live.contains(&id)) {
            continue;
        }
        if let Some(a) = sticky_row(&r, Some(how)) {
            rows.push(a);
        }
    }
    Ok(rows)
}

/// The notes of `StickyNotes.snt` (Windows 7 and 8): a storage per note, its RTF and its text.
pub fn sticky_notes_legacy(input: &Input) -> Result<Vec<NewArtifact>, String> {
    use crate::filesystem::ole::{Cfb, STREAM};
    let cfb = Cfb::open(input.source.clone()).map_err(|e| e.to_string())?;
    // Each note's RTF words and its text stream, as many characters as the file's budget leaves.
    let mut notes: std::collections::BTreeMap<String, (Option<String>, Option<String>)> =
        Default::default();
    let mut budget = MAX_SNT_TEXT;
    for e in cfb.entries.iter().filter(|e| e.kind == STREAM) {
        // `/<note>/0` the RTF, `/<note>/3` the text.
        let Some((note, stream)) = e.path.trim_start_matches('/').split_once('/') else {
            continue;
        };
        if !matches!(stream, "0" | "3") || budget == 0 {
            continue;
        }
        if notes.len() >= MAX_ROWS && !notes.contains_key(note) {
            continue;
        }
        let Some(bytes) = cfb.read(&e.path) else {
            continue;
        };
        let words = if stream == "0" {
            crate::viewer::rtf::plain_text(&bytes)
        } else {
            // UTF-16LE, up to its end.
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|u| *u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        };
        let words: String = words.chars().take(MAX_TEXT.min(budget)).collect();
        budget = budget.saturating_sub(words.chars().count());
        let (rtf, plain) = notes.entry(note.to_string()).or_default();
        if stream == "0" {
            *rtf = Some(words);
        } else {
            *plain = Some(words);
        }
    }
    Ok(notes
        .into_iter()
        .filter_map(|(note, (rtf, plain))| {
            let words = legacy_note_text(rtf, plain)?;
            let mut a = row("apps.sticky_notes");
            a.title = words
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|l| l.chars().take(120).collect());
            a.origin_locator = Some(format!("storage {note}"));
            put(&mut a, "note_id", Some(note));
            put(&mut a, "text", Some(words));
            Some(a)
        })
        .collect())
}

/// A Windows 7 note's words: its text stream, unless the RTF holds the same words and more (the text
/// stream of a long note may be cut short).
fn legacy_note_text(rtf: Option<String>, plain: Option<String>) -> Option<String> {
    let squeeze = |s: &str| -> String { s.split_whitespace().collect::<Vec<_>>().join(" ") };
    match (rtf, plain) {
        (Some(r), Some(p)) => {
            let (rs, ps) = (squeeze(&r), squeeze(&p));
            Some(if rs.len() > ps.len() && rs.starts_with(&ps) {
                r
            } else {
                p
            })
        }
        (r, p) => p.or(r),
    }
}

/// A FILETIME column as naive UTC.
fn filetime(r: &Row, col: &str) -> Option<String> {
    int(r, col)
        .filter(|t| *t > 0)
        .and_then(|t| crate::filesystem::archive::filetime_utc(t as u64))
}

fn photo_row(
    r: &Row,
    folder: Option<&String>,
    name_col: &str,
    recovered: Option<&str>,
) -> Option<NewArtifact> {
    let name = text(r, name_col)?;
    let mut a = row("apps.photos");
    let file = match folder {
        Some(f) => format!("{}\\{name}", f.trim_end_matches('\\')),
        None => name,
    };
    a.title = Some(file.clone());
    put(&mut a, "file", Some(file));
    put(&mut a, "recovered", recovered.map(str::to_string));
    Some(a)
}

/// The pictures and folders of Photos' base (Windows 10 or 11).
pub fn photos(input: &Input) -> Result<Vec<NewArtifact>, String> {
    use crate::sqlite::rows::{real, table_rows_up_to};
    let db = open_sqlite(input)?;
    let has = |t: &str| matches!(db.table(t), Ok(Some(_)));
    let mut rows = Vec::new();
    let folder_rows = |table: &str, key: &str, path: &str, created: &str, modified: &str| {
        let mut out = Vec::new();
        let mut paths = std::collections::HashMap::new();
        // An `INTEGER PRIMARY KEY` is the rowid: given its column, the row has its value.
        for r in table_rows_up_to(&db, table, Some(key), MAX_ROWS) {
            let (Some(id), Some(p)) = (int(&r, key), text(&r, path)) else {
                continue;
            };
            let mut a = row("apps.photos");
            put(&mut a, "media_type", Some("folder".into()));
            a.title = Some(p.clone());
            a.occurred = filetime(&r, modified);
            put(&mut a, "folder", Some(p.clone()));
            put(&mut a, "created", filetime(&r, created));
            put(&mut a, "modified_on", filetime(&r, modified));
            out.push(a);
            paths.insert(id, p);
        }
        (out, paths)
    };
    if has("Item") && has("Folder") {
        // Windows 10.
        let (folders, paths) = folder_rows(
            "Folder",
            "Folder_Id",
            "Folder_Path",
            "Folder_DateCreated",
            "Folder_DateModified",
        );
        rows.extend(folders);
        let names =
            |table: &str, key: &str, value: &str| -> std::collections::HashMap<i64, String> {
                table_rows_up_to(&db, table, Some(key), MAX_ROWS)
                    .iter()
                    .filter_map(|r| Some((int(r, key)?, text(r, value)?)))
                    .collect()
            };
        let makers = names(
            "CameraManufacturer",
            "CameraManufacturer_Id",
            "CameraManufacturer_Text",
        );
        let models = names("CameraModel", "CameraModel_Id", "CameraModel_Text");
        let people = names("Person", "Person_Id", "Person_Name");
        // The faces of each picture, and the people named.
        let mut faces: std::collections::HashMap<i64, (i64, Vec<String>)> = Default::default();
        for f in table_rows_up_to(&db, "Face", Some("Face_Id"), MAX_ROWS) {
            if let Some(item) = int(&f, "Face_ItemId") {
                let e = faces.entry(item).or_default();
                e.0 += 1;
                if let Some(n) = int(&f, "Face_PersonId").and_then(|p| people.get(&p)) {
                    if !e.1.contains(n) {
                        e.1.push(n.clone());
                    }
                }
            }
        }
        let item = |r: &Row, recovered: Option<&str>| -> Option<NewArtifact> {
            let folder = int(r, "Item_ParentFolderId").and_then(|f| paths.get(&f));
            let mut a = photo_row(r, folder, "Item_FileName", recovered)?;
            put(
                &mut a,
                "media_type",
                int(r, "Item_MediaType").map(|t| {
                    if t == 1 {
                        "photo".to_string()
                    } else {
                        format!("code {t}")
                    }
                }),
            );
            // The camera's own time (EXIF, the writer's local time) as is -- checked against the EXIF
            // of two pictures --, else the file's creation in local time: never the row's date.
            a.occurred = filetime(r, "Item_DateModified");
            put(&mut a, "taken_local", filetime(r, "Item_DateTaken"));
            put(&mut a, "created", filetime(r, "Item_DateCreated"));
            put(&mut a, "modified_on", filetime(r, "Item_DateModified"));
            put(&mut a, "ingested", filetime(r, "Item_DateIngested"));
            put_number(&mut a, "size", int(r, "Item_FileSize"));
            if let (Some(w), Some(h)) = (int(r, "Item_Width"), int(r, "Item_Height")) {
                put(&mut a, "dimensions", Some(format!("{w} x {h}")));
            }
            let camera = [
                int(r, "Item_CameraManufacturerId").and_then(|m| makers.get(&m).cloned()),
                int(r, "Item_CameraModelId").and_then(|m| models.get(&m).cloned()),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
            put(&mut a, "camera", (!camera.is_empty()).then_some(camera));
            put(
                &mut a,
                "latitude",
                real(r, "Item_Latitude").map(|v| format!("{v:.6}")),
            );
            put(
                &mut a,
                "longitude",
                real(r, "Item_Longitude").map(|v| format!("{v:.6}")),
            );
            put(&mut a, "caption", text(r, "Item_Caption"));
            put_number(
                &mut a,
                "rating",
                int(r, "Item_SimpleRating").filter(|v| *v > 0),
            );
            if let Some((n, named)) = int(r, "Item_Id").and_then(|i| faces.get(&i)) {
                put_number(&mut a, "faces", Some(*n));
                put(
                    &mut a,
                    "people",
                    (!named.is_empty()).then(|| named.join(", ")),
                );
            }
            Some(a)
        };
        rows.extend(
            table_rows_up_to(&db, "Item", Some("Item_Id"), MAX_ROWS)
                .iter()
                .filter_map(|r| item(r, None)),
        );
        for (r, how) in deleted_rows(&db, "Item", Some("Item_Id"), MAX_ROWS) {
            rows.extend(item(&r, Some(how)));
        }
    } else if has("mediaItemFile") && has("mediaFolder") {
        // Windows 11.
        let (folders, paths) = folder_rows(
            "mediaFolder",
            "FolderId",
            "Path",
            "DateCreated",
            "DateModified",
        );
        rows.extend(folders);
        let props: std::collections::HashMap<i64, Row> =
            table_rows_up_to(&db, "mediaItemProps", None, MAX_ROWS)
                .into_iter()
                .filter_map(|r| Some((int(&r, "MediaItemKey")?, r)))
                .collect();
        let item = |r: &Row, recovered: Option<&str>| -> Option<NewArtifact> {
            let folder = int(r, "FolderId").and_then(|f| paths.get(&f));
            let mut a = photo_row(r, folder, "FileName", recovered)?;
            put(
                &mut a,
                "media_type",
                int(r, "IsImage").map(|i| if i != 0 { "photo" } else { "video" }.to_string()),
            );
            put(&mut a, "created", filetime(r, "DateCreated"));
            put(&mut a, "modified_on", filetime(r, "DateModified"));
            put(&mut a, "ingested", filetime(r, "DateIngested"));
            put_number(&mut a, "size", int(r, "FileSize"));
            let p = int(r, "MediaItemKey").and_then(|k| props.get(&k));
            // Converted to UTC by Photos (an EXIF time of 08:39:40, summer time, kept as 06:39:40).
            let taken = p.and_then(|p| filetime(p, "DateTaken"));
            a.occurred = taken.clone().or_else(|| filetime(r, "DateModified"));
            put(&mut a, "taken", taken);
            if let Some(p) = p {
                if let (Some(w), Some(h)) = (int(p, "Width").filter(|w| *w > 0), int(p, "Height")) {
                    put(&mut a, "dimensions", Some(format!("{w} x {h}")));
                }
                put(
                    &mut a,
                    "latitude",
                    real(p, "Latitude").map(|v| format!("{v:.6}")),
                );
                put(
                    &mut a,
                    "longitude",
                    real(p, "Longitude").map(|v| format!("{v:.6}")),
                );
                put_number(&mut a, "rating", int(p, "Rating").filter(|v| *v > 0));
                put(&mut a, "user_tags", text(p, "UserTags"));
            }
            Some(a)
        };
        rows.extend(
            table_rows_up_to(&db, "mediaItemFile", None, MAX_ROWS)
                .iter()
                .filter_map(|r| item(r, None)),
        );
        for (r, how) in deleted_rows(&db, "mediaItemFile", None, MAX_ROWS) {
            rows.extend(item(&r, Some(how)));
        }
    }
    Ok(rows)
}

fn uleb(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*at)?;
        *at += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn utf16(b: &[u8], at: &mut usize, chars: u64) -> Option<Vec<u16>> {
    let n = usize::try_from(chars).ok()?.checked_mul(2)?;
    let bytes = b.get(*at..at.checked_add(n)?)?;
    *at += n;
    Some(
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect(),
    )
}

fn crc_be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// What a Notepad tab holds.
#[derive(Debug, Default, PartialEq)]
pub struct Tab {
    pub path: Option<String>,
    pub file_size: Option<u64>,
    pub encoding: Option<u8>,
    pub line_endings: Option<u8>,
    pub saved: Option<u64>,
    pub sha256: Option<String>,
    pub text: String,
    /// The text differs from the file's.
    pub unsaved: bool,
    /// Edits after the text, replayed.
    pub edits: usize,
    /// Why the edits after the last one replayed were not read: the text shown is the tab's up to there.
    pub stopped: Option<&'static str>,
}

/// The header of a tab from the kind on (`at` after the sequence number), up to its CRC; `None` when its
/// layout does not fit or its CRC differs. `skip` is the bytes an unsaved tab has before its selection.
fn tab_header(b: &[u8], start: usize, skip: usize) -> Option<(Tab, usize)> {
    let mut at = start;
    let kind = uleb(b, &mut at)?;
    let mut tab = Tab::default();
    if kind == 1 {
        let n = uleb(b, &mut at)?;
        tab.path = Some(String::from_utf16_lossy(&utf16(b, &mut at, n)?));
        tab.file_size = Some(uleb(b, &mut at)?);
        tab.encoding = Some(*b.get(at)?);
        tab.line_endings = Some(*b.get(at + 1)?);
        at += 2;
        tab.saved = Some(uleb(b, &mut at)?);
        let hash = b.get(at..at + 32)?;
        tab.sha256 = Some(hash.iter().map(|x| format!("{x:02x}")).collect());
        // Two bytes nobody has named.
        at += 32 + 2;
    } else if kind == 0 {
        at += skip;
    } else {
        return None;
    }
    // The selection, the options (word wrap, right to left, Unicode controls, then a list of more).
    uleb(b, &mut at)?;
    uleb(b, &mut at)?;
    at += 3;
    let more = usize::try_from(uleb(b, &mut at)?).ok()?;
    at = at.checked_add(more)?;
    let chars = uleb(b, &mut at)?;
    let units = utf16(b, &mut at, chars)?;
    tab.unsaved = *b.get(at)? != 0;
    at += 1;
    if crc32fast::hash(b.get(start..at)?) != crc_be(b, at)? {
        return None;
    }
    tab.text = String::from_utf16_lossy(&units);
    Some((tab, at + 4))
}

/// A Notepad tab file (`<guid>.bin`), checked by its CRCs; `None` when it is not one or does not check.
pub fn notepad_tab(b: &[u8]) -> Option<Tab> {
    if !b.starts_with(b"NP") {
        return None;
    }
    let mut at = 2;
    uleb(b, &mut at)?;
    // A file's tab has one layout; an unsaved one is read with the byte it has before its selection,
    // else without: its CRC tells which.
    let (mut tab, mut at) = tab_header(b, at, 1).or_else(|| tab_header(b, at, 0))?;
    // The edits not folded in yet: each `position, deleted, added, characters` and its CRC.
    let mut units: Vec<u16> = tab.text.encode_utf16().collect();
    let mut work = 0usize;
    while at < b.len() {
        if tab.edits >= MAX_EDITS {
            tab.stopped = Some("too many edits");
            break;
        }
        let begin = at;
        let (Some(pos), Some(del), Some(add)) =
            (uleb(b, &mut at), uleb(b, &mut at), uleb(b, &mut at))
        else {
            tab.stopped = Some("an edit is cut short");
            break;
        };
        let Some(chars) = utf16(b, &mut at, add) else {
            tab.stopped = Some("an edit is cut short");
            break;
        };
        match crc_be(b, at) {
            None => {
                tab.stopped = Some("an edit is cut short");
                break;
            }
            Some(crc) if crc != crc32fast::hash(&b[begin..at]) => {
                tab.stopped = Some("an edit's checksum differs");
                break;
            }
            Some(_) => {}
        }
        at += 4;
        let (Ok(pos), Ok(del)) = (usize::try_from(pos), usize::try_from(del)) else {
            tab.stopped = Some("an edit lies outside the text");
            break;
        };
        if pos > units.len() || units.len() - pos < del {
            tab.stopped = Some("an edit lies outside the text");
            break;
        }
        // Each edit moves what follows it: a crafted file of many edits at the start is bounded.
        work = work.saturating_add(units.len() - pos);
        if work > MAX_EDIT_WORK {
            tab.stopped = Some("too many edits");
            break;
        }
        units.splice(pos..pos + del, chars);
        tab.edits += 1;
    }
    if tab.edits > 0 {
        tab.text = String::from_utf16_lossy(&units);
        tab.unsaved = true;
    }
    Some(tab)
}

/// A tab's rows: its file, its text, whether it was saved.
pub fn notepad(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let len = input.source.len();
    if len > MAX_TAB {
        return Err("tab file too big".into());
    }
    let bytes = input.source.read_range(0..len).map_err(|e| e.to_string())?;
    let name = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let mut a = row("apps.notepad");
    put(
        &mut a,
        "tab",
        Some(name.trim_end_matches(".bin").to_string()),
    );
    let Some(tab) = notepad_tab(&bytes) else {
        put(
            &mut a,
            "state",
            Some("not read: not a tab of this layout, or its checksum differs".into()),
        );
        return Ok(vec![a]);
    };
    let saved = tab.saved.and_then(crate::filesystem::archive::filetime_utc);
    a.occurred = saved.clone();
    a.title = tab.path.clone().or_else(|| {
        tab.text
            .lines()
            .next()
            .map(|l| l.chars().take(120).collect())
    });
    let has_file = tab.path.is_some();
    put(&mut a, "file", tab.path);
    put(&mut a, "saved_on", saved);
    if let Some(s) = tab.file_size {
        put_number(&mut a, "file_size", i64::try_from(s).ok());
    }
    put(&mut a, "sha256", tab.sha256);
    // Codes read on a real Notepad: 5 is UTF-8 (sizes and accents agree), 1 CRLF; another is said as is.
    put(
        &mut a,
        "encoding",
        tab.encoding.map(|e| {
            if e == 5 {
                "UTF-8".to_string()
            } else {
                format!("code {e}")
            }
        }),
    );
    put(
        &mut a,
        "line_endings",
        tab.line_endings.map(|e| {
            if e == 1 {
                "CRLF".to_string()
            } else {
                format!("code {e}")
            }
        }),
    );
    put(
        &mut a,
        "unsaved",
        Some(
            if has_file {
                if tab.unsaved {
                    "yes: the tab differs from the file"
                } else {
                    "no"
                }
            } else {
                "never saved"
            }
            .to_string(),
        ),
    );
    if tab.edits > 0 {
        put_number(&mut a, "edits", i64::try_from(tab.edits).ok());
    }
    if let Some(why) = tab.stopped {
        put(
            &mut a,
            "state",
            Some(format!(
                "partly read: {why}; the text is the tab's after {} edits",
                tab.edits
            )),
        );
    }
    // Notepad keeps a line break as `\r`.
    let text: String = tab
        .text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .take(MAX_TEXT)
        .collect();
    put(&mut a, "content", Some(text));
    Ok(vec![a])
}

#[cfg(test)]
mod tests;
