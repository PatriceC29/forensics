use super::super::zip::{self, tests::stored};
use super::*;
use crate::datasource::memory::BytesSource;
use crate::filesystem::{DirEntry, FileSystem};

/// A MessagePack string, whole number, map of `pairs` already written, and bytes.
fn text(s: &str) -> Vec<u8> {
    [&[0xda][..], &(s.len() as u16).to_be_bytes(), s.as_bytes()].concat()
}
fn number(n: i64) -> Vec<u8> {
    [&[0xd3][..], &n.to_be_bytes()].concat()
}
fn map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0xdf];
    out.extend((pairs.len() as u32).to_be_bytes());
    out.extend(
        pairs
            .iter()
            .flat_map(|(k, v)| [text(k), v.clone()].concat()),
    );
    out
}

/// 2026-01-02 03:04:05, in nanoseconds.
const T: i64 = 1_767_323_045_123_456_789;
const SECOND: i64 = 1_000_000_000;

/// Created a day before it was modified, changed two seconds after, accessed three after.
fn stat(mode: i64, size: i64) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("atime", number(T + 3 * SECOND)),
        ("uid", number(501)),
        ("btime", number(T - 86_400 * SECOND)),
        ("size", number(size)),
        ("gid", number(20)),
        ("inode", number(4242)),
        ("ctime", number(T + 2 * SECOND)),
        ("links", number(1)),
        ("mtime", number(T)),
        ("mode", number(mode)),
        ("prot", number(3)),
        ("xattr", map(&[])),
    ]
}

fn metadata() -> Vec<u8> {
    let mut photo = stat(0o100600, 5);
    photo[11].1 = map(&[
        ("com.example.name", [&[0xc4, 5][..], b"photo"].concat()),
        ("com.example.raw", vec![0xc4, 2, 0xff, 0]),
    ]);
    photo.push(("flags", number(32)));
    let mut unknown = stat(0o100644, 1);
    unknown[0].1 = number(0);
    map(&[
        ("mobile", map(&stat(0o040755, 96))),
        ("mobile/photo.heic", map(&photo)),
        ("mobile/log.wal", map(&stat(0o100644, 7))),
        ("mobile/link", map(&stat(0o120755, 3))),
        ("mobile/a.sock", map(&stat(0o140755, 0))),
        ("mobile/never opened", map(&unknown)),
        // Another version of the tool, that says less of a folder.
        ("mobile/bare", map(&[("mtime", number(T))])),
        ("mobile/iCloud/report.pdf", map(&stat(0o100644, 1234))),
        ("mobile/pipe", map(&stat(0o010644, 0))),
    ])
}

/// The extraction as UFED writes it: the three times of an entry are its last access, whatever it is.
fn extraction(metadata: &[u8]) -> Vec<u8> {
    let mut extra = b"UT\x0d\0\x07".to_vec();
    for _ in 0..3 {
        extra.extend((((T / SECOND) + 3) as u32).to_le_bytes());
    }
    stored(
        &[
            ("filesystem2/", b""),
            ("filesystem2/mobile/", b""),
            ("filesystem2/mobile/photo.heic", b"photo"),
            ("filesystem2/mobile/log.wal", b"0123456789"),
            ("filesystem2/mobile/link", b"log"),
            ("filesystem2/mobile/a.sock/", b""),
            ("filesystem2/mobile/bare/", b""),
            ("filesystem2/mobile/never opened", b"x"),
            ("metadata2/metadata.msgpack", metadata),
            (
                "metadata2/filesystem.msgpack",
                &map(&[("mount_point", text("/private/var"))]),
            ),
            ("version", b"CLBX-0.3.1"),
        ],
        &extra,
    )
}

fn mount(bytes: Vec<u8>) -> Option<Box<dyn FileSystem>> {
    zip::open(Arc::new(BytesSource::new(bytes))).ok()?
}

fn row(fs: &dyn FileSystem, folder: &str, name: &str) -> DirEntry {
    let rows = fs.read_dir(folder).unwrap();
    rows.into_iter().find(|e| e.name == name).unwrap()
}

fn shown(fields: &[MetadataField]) -> Vec<(&str, &str)> {
    fields
        .iter()
        .map(|f| (f.label.as_str(), f.value.as_str()))
        .collect()
}

#[test]
fn the_dates_are_the_phones_not_the_zips() {
    let fs = mount(extraction(&metadata())).unwrap();
    let photo = row(fs.as_ref(), "/filesystem2/mobile", "photo.heic");
    assert_eq!(photo.created.as_deref(), Some("2026-01-01 03:04:05"));
    assert_eq!(photo.modified.as_deref(), Some("2026-01-02 03:04:05"));
    assert_eq!(photo.accessed.as_deref(), Some("2026-01-02 03:04:08"));
    assert_eq!(photo.time_basis, Some(TimeBasis::Utc));
    // Neither the ZIP's date nor its permissions are left to be taken for the file's.
    let labels: Vec<_> = shown(&photo.filesystem_metadata)
        .into_iter()
        .map(|(l, _)| l)
        .collect();
    assert_eq!(labels, ["Compression", "CRC-32", "Created by"]);
    let details = fs.extra_metadata("/x", Some(&photo.address)).unwrap();
    assert_eq!(
        shown(&details),
        [
            ("Owner UID", "501"),
            ("Group GID", "20"),
            ("Permissions", "0600"),
            ("Link count", "1"),
            ("Inode", "4242"),
            ("Inode change time", "2026-01-02 03:04:07"),
            ("Data protection class", "3 (C: until first unlock)"),
            ("com.example.name", "photo"),
            ("com.example.raw", "ff00"),
            // What this reader does not know is shown as it is.
            ("flags", "32"),
        ]
    );
    assert!(details[5].timestamp);

    // A folder too, by its address and by its path; a date that is not known is none.
    let folder = row(fs.as_ref(), "/filesystem2", "mobile");
    assert_eq!(folder.created.as_deref(), Some("2026-01-01 03:04:05"));
    let details = fs.extra_metadata("/filesystem2/mobile", None).unwrap();
    assert_eq!(shown(&details)[2], ("Permissions", "0755"));
    let never = row(fs.as_ref(), "/filesystem2/mobile", "never opened");
    assert_eq!(never.accessed, None);
    assert!(never.modified.is_some());

    // What the metadata says nothing of keeps the ZIP's date.
    let version = row(fs.as_ref(), "/", "version");
    assert_eq!(version.modified.as_deref(), Some("2026-01-02 03:04:08"));
    let root = row(fs.as_ref(), "/", "filesystem2");
    assert!(shown(&root.filesystem_metadata).contains(&("Mount point", "/private/var")));
}

#[test]
fn what_a_file_is_and_what_was_not_copied_are_said() {
    let fs = mount(extraction(&metadata())).unwrap();
    let row = |name| row(fs.as_ref(), "/filesystem2/mobile", name);
    assert_eq!(row("link").attributes, ["symlink"]);
    // The ZIP has it as a folder: it keeps that folder's address, under which it may be tagged.
    let socket = row("a.sock");
    assert!(!socket.is_dir && socket.attributes == ["socket"]);
    assert_eq!(socket.address, "zip:d:filesystem2/mobile/a.sock");
    assert_eq!(fs.open_entry("/x", Some(&socket.address)).unwrap().len(), 0);
    let details = fs.extra_metadata("/x", Some(&socket.address)).unwrap();
    assert!(shown(&details).contains(&("Inode", "4242")));
    assert!(row("bare").is_dir);
    // It grew between the two readings.
    let log = row("log.wal");
    assert_eq!(log.logical_size, 10);
    assert!(shown(&log.filesystem_metadata).contains(&("Size when listed", "7")));

    // Listed by the phone, absent from the ZIP: listed here too, and counted.
    let root = fs.read_dir("/").unwrap();
    let root = root.iter().find(|e| e.name == "filesystem2").unwrap();
    assert!(shown(&root.filesystem_metadata).contains(&("Files listed, not extracted", "2")));
    let missing = fs.read_dir("/filesystem2/mobile/iCloud").unwrap().remove(0);
    assert_eq!(missing.name, "report.pdf");
    assert_eq!(missing.logical_size, 1234);
    assert_eq!(missing.attributes, [NOT_EXTRACTED]);
    assert_eq!(missing.modified.as_deref(), Some("2026-01-02 03:04:05"));
    assert!(!fs
        .extra_metadata("/x", Some(&missing.address))
        .unwrap()
        .is_empty());
    let refused = fs.open_entry("/x", Some(&missing.address));
    let why = refused.err().unwrap().to_string();
    assert!(why.contains("not copied"), "{why}");
    let pipe = row("pipe");
    assert_eq!(pipe.attributes, [NOT_EXTRACTED, "fifo"]);
    assert_eq!(fs.open_entry("/x", Some(&pipe.address)).unwrap().len(), 0);
}

/// The metadata of another tree says nothing of these files, and adds none.
#[test]
fn paths_that_are_not_the_zips_change_nothing() {
    let other = map(&[("elsewhere/a", map(&stat(0o100644, 1)))]);
    let fs = mount(extraction(&other)).unwrap();
    let names: Vec<_> = fs.read_dir("/filesystem2").unwrap();
    assert_eq!(names.len(), 1);
    let photo = row(fs.as_ref(), "/filesystem2/mobile", "photo.heic");
    assert_eq!(photo.modified.as_deref(), Some("2026-01-02 03:04:08"));
    let root = row(fs.as_ref(), "/", "filesystem2");
    let said = ("Files' metadata", "of other paths, not used");
    assert!(shown(&root.filesystem_metadata).contains(&said));
}

/// ... unless the ZIP has no file at all to compare them with: then nothing was copied, and that is said.
#[test]
fn a_file_system_nothing_was_copied_of_is_listed() {
    let meta = map(&[("mobile/a", map(&stat(0o100644, 9)))]);
    let fs = mount(stored(
        &[("filesystem2/", b""), ("metadata2/metadata.msgpack", &meta)],
        &[],
    ))
    .unwrap();
    let a = row(fs.as_ref(), "/filesystem2/mobile", "a");
    assert_eq!((a.logical_size, a.attributes), (9, vec![NOT_EXTRACTED]));
}

/// A ZIP without entries for its folders: they are what they are, not files it lacks.
#[test]
fn folders_the_zip_has_no_entry_for_are_not_missing() {
    let meta = map(&[
        ("", map(&stat(0o040755, 0))),
        ("mobile", map(&stat(0o040700, 0))),
        ("mobile/a", map(&stat(0o100644, 1))),
        ("mobile/gone", map(&stat(0o100644, 1))),
        ("mobile/gone", map(&stat(0o100644, 1))),
    ]);
    let fs = mount(stored(
        &[
            ("filesystem2/mobile/a", b"a"),
            ("metadata2/metadata.msgpack", &meta),
        ],
        &[],
    ))
    .unwrap();
    let root = row(fs.as_ref(), "/", "filesystem2");
    assert_eq!(root.modified.as_deref(), Some("2026-01-02 03:04:05"));
    // One file, said twice.
    let said = ("Files listed, not extracted", "1");
    assert!(shown(&root.filesystem_metadata).contains(&said));
    assert_eq!(fs.read_dir("/filesystem2/mobile").unwrap().len(), 2);
    let mobile = row(fs.as_ref(), "/filesystem2", "mobile");
    assert!(mobile.is_dir && mobile.attributes.is_empty());
    let details = fs.extra_metadata("/x", Some(&mobile.address)).unwrap();
    assert!(shown(&details).contains(&("Permissions", "0700")));
}

/// Damage costs the records it touches: their files keep the ZIP's dates, and how many is said.
#[test]
fn what_damage_kept_from_being_read_is_said() {
    let mut pairs = vec![0x86];
    let mut add = |name: Vec<u8>, stat: Vec<u8>| pairs.extend([name, stat].concat());
    let good = || map(&stat(0o100644, 5));
    // Not a record; a name that is not text, which decoded would be another file's; one too long to be one.
    add(text("mobile/photo.heic"), vec![0xc0]);
    add([&[0xa8][..], b"mobile/\xff"].concat(), good());
    add(text(&"d/".repeat(MAX_PATH / 2 + 1)), good());
    add(text("mobile/log.wal"), good());
    // The first of the two that say this one stands.
    add(text("mobile/log.wal"), map(&[("mode", number(0))]));
    add(vec![0xc1], good());
    let fs = mount(stored(
        &[
            ("filesystem2/", b""),
            ("filesystem2/mobile/photo.heic", b"photo"),
            ("filesystem2/mobile/log.wal", b"0123456789"),
            ("filesystem2/mobile/\u{fffd}", b"x"),
            ("metadata2/metadata.msgpack", &pairs),
        ],
        &[&b"UT\x05\0\x01"[..], &1_600_000_000u32.to_le_bytes()].concat(),
    ))
    .unwrap();
    let zips = Some("2020-09-13 12:26:40");
    let modified = |name| row(fs.as_ref(), "/filesystem2/mobile", name).modified;
    assert_eq!(modified("photo.heic").as_deref(), zips);
    assert_eq!(modified("\u{fffd}").as_deref(), zips);
    assert_eq!(modified("log.wal").as_deref(), Some("2026-01-02 03:04:05"));
    assert_eq!(fs.read_dir("/filesystem2/mobile").unwrap().len(), 3);
    let root = row(fs.as_ref(), "/", "filesystem2");
    let said = ("Metadata records not read (damaged)", "4");
    assert!(shown(&root.filesystem_metadata).contains(&said));
}

/// A cancelled job stops the reading, and what was read of it is not kept as the whole.
#[test]
fn a_cancelled_job_stops_the_reading() {
    let cancel = crate::job::CancellationToken::new();
    cancel.cancel();
    let opened = crate::job::with_cancel(&cancel, || {
        zip::open(Arc::new(BytesSource::new(extraction(&metadata()))))
    });
    assert!(opened.is_err());
}

/// An Android's files are under `Dump/`, at the place they were mounted.
#[test]
fn an_androids_dump_is_found_by_where_it_was_mounted() {
    let one = map(&[("app/a.apk", map(&stat(0o100644, 1)))]);
    let mounted = map(&[("mount_point", text("/data"))]);
    let fs = mount(stored(
        &[
            ("Dump/data/app/a.apk", b"a"),
            ("metadata1/metadata.msgpack", &one),
            ("metadata1/filesystem.msgpack", &mounted),
        ],
        &[],
    ))
    .unwrap();
    let apk = row(fs.as_ref(), "/Dump/data/app", "a.apk");
    assert_eq!(apk.modified.as_deref(), Some("2026-01-02 03:04:05"));
}

/// More records than are read at once: the one the end of a reading cuts is read whole.
#[test]
fn records_are_read_across_windows() {
    let long = "d/".repeat(60);
    let names: Vec<String> = (0..45_000).map(|i| format!("{long}{i}")).collect();
    let one = map(&stat(0o100644, 1));
    let pairs: Vec<(&str, Vec<u8>)> = names.iter().map(|n| (n.as_str(), one.clone())).collect();
    let bytes = map(&pairs);
    assert!(bytes.len() as u64 > WINDOW + WINDOW / 4);
    let (mut n, mut last) = (0, (0, 0));
    let unread = each_record(
        &BytesSource::new(bytes.clone()),
        &mut |path, stat, at, len| {
            assert_eq!(path, names[n]);
            assert_eq!(stat.named("inode"), Some(&Value::Int(4242)));
            assert_eq!(bytes[at as usize..at as usize + len], one);
            (n, last) = (n + 1, (at, len));
        },
    );
    assert_eq!((n, unread.unwrap()), (names.len(), 0));
    assert_eq!(last.0 + last.1 as u64, bytes.len() as u64);
}

#[test]
fn damaged_metadata_never_panics() {
    let good = metadata();
    let open = |metadata: &[u8]| {
        let fs = mount(extraction(metadata)).unwrap();
        let mut folders = vec!["/".to_string()];
        while let Some(folder) = folders.pop() {
            for e in fs.read_dir(&folder).unwrap() {
                let _ = fs.extra_metadata("/x", Some(&e.address));
                let _ = fs.open_entry("/x", Some(&e.address));
                if e.is_dir && folders.len() < 100 {
                    folders.push(format!("{}/{}", folder.trim_end_matches('/'), e.name));
                }
            }
        }
    };
    for i in 0..good.len() {
        for value in [0, 0x81, 0xC4, 0xDF, 0xFF] {
            let mut bad = good.clone();
            bad[i] = value;
            open(&bad);
        }
        open(&good[..i]);
    }
}
