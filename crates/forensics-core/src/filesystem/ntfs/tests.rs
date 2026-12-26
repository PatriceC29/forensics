use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;

/// Real 2 MiB NTFS image (`mkntfs`/`ntfs-3g`, ground truth known from
/// `testdata/README.md`) -- see that file for exactly what it contains.
/// Reused straight from the `ntfs` crate's own test suite rather than
/// hand-built: NTFS's B+-tree/attribute-list structure is subtle enough
/// that a synthetic byte-perfect fixture would risk more bugs in the test
/// than in the code under test.
fn open_fixture() -> Arc<dyn DataSource> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ntfs_basic.img");
    Arc::new(FileDataSource::open(path.as_ref()).unwrap())
}

fn mount() -> Box<dyn FileSystem> {
    NtfsParser.mount(open_fixture()).unwrap()
}

#[test]
fn detects_a_real_ntfs_volume_and_rejects_garbage() {
    let source = open_fixture();
    assert!(NtfsParser.detect(source.as_ref()));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x");
    std::fs::write(&path, vec![0u8; 4096]).unwrap();
    let garbage: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(!NtfsParser.detect(garbage.as_ref()));
}

/// `extra_metadata` (the on-demand, per-selected-file path -- module doc on
/// `FileSystem::extra_metadata`) exposes the File Record's own header
/// fields, straight from the crate's own accessors (`NtfsFile::
/// hard_link_count`/`allocated_size`/`data_size`) -- no parsing of this
/// reader's own to get wrong, just wiring, but worth a real assertion since
/// nothing else in this test suite touches these three fields.
#[test]
fn extra_metadata_exposes_mft_record_level_fields() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    let file = root
        .iter()
        .find(|e| !e.is_dir && !e.virtual_file && !e.attributes.contains(&"ADS"))
        .expect("the fixture has at least one real file at its root");
    let fields = fs
        .extra_metadata(&format!("/{}", file.name), Some(&file.address))
        .unwrap();
    let field = |label: &str| fields.iter().find(|f| f.label == label).map(|f| &f.value);
    let hard_links: u32 = field("Hard link count").unwrap().parse().unwrap();
    assert!(hard_links >= 1, "{hard_links}");
    let allocated: u32 = field("MFT record size (allocated)")
        .unwrap()
        .parse()
        .unwrap();
    let used: u32 = field("MFT record size (used)").unwrap().parse().unwrap();
    assert!(
        used <= allocated && allocated > 0,
        "used={used} allocated={allocated}"
    );
}

#[test]
fn metadata_tab_exposes_the_file_name_namespace() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    assert!(!root.is_empty());
    // Alternate Data Streams (§9: "listed as their own rows") and synthetic
    // entries like "[orphans]" don't come from a real $FILE_NAME record
    // at all -- no namespace concept applies to either.
    for entry in root
        .iter()
        .filter(|e| !e.attributes.contains(&"ADS") && !e.virtual_file)
    {
        let ns = entry
            .filesystem_metadata
            .iter()
            .find(|f| f.label == "Name namespace")
            .unwrap_or_else(|| panic!("{} has no Name namespace field", entry.name));
        assert!(
            ["POSIX", "Win32", "DOS (8.3)", "Win32 and DOS (8.3)"].contains(&ns.value.as_str()),
            "unexpected namespace value for {}: {:?}",
            entry.name,
            ns.value
        );
    }
}

#[test]
fn reports_volume_info() {
    let fs = mount();
    let info = fs.info().unwrap();
    assert_eq!(info.label.as_deref(), Some("mylabel"));
    assert_eq!(info.time_basis, crate::filesystem::TimeBasis::Utc);
    // Matches the `ntfs` crate's own `ntfs::tests::test_basics` assertion
    // for this exact fixture -- NTFS reports a hair under the raw 2 MiB
    // container (the volume's own accounting, not a bug in ours).
    assert_eq!(info.total_bytes, 2_096_640);
    assert!(info.free_bytes > 0 && info.free_bytes < info.total_bytes);
    // NTFS facts, not FAT's: no FAT copies, but an MFT whose own creation
    // time is the volume's creation date.
    assert!(info.property("numFats").is_none());
    assert!(info.property("mftRecordSize").is_some());
    // This fixture's `$MFT` carries all-zero timestamps: no date is better
    // than "1601-01-01" passed off as the creation.
    assert!(info.created.is_none());
}

#[test]
fn lists_the_root_including_dollar_files_and_the_test_fixtures_own_entries() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();

    // `$`-prefixed metadata files are real entries -- never filtered.
    for expected in [
        "$MFT", "$MFTMirr", "$LogFile", "$Volume", "$Bitmap", "$Boot",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
    // The fixture's own content (see testdata/README.md).
    for expected in [
        "empty-file",
        "file-with-12345",
        "1000-bytes-file",
        "sparse-file",
        "many_subdirs",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
    let many_subdirs = root.iter().find(|e| e.name == "many_subdirs").unwrap();
    assert!(many_subdirs.is_dir);

    // The "Free space" virtual file, root-only, sorted last.
    let free = root.iter().find(|e| e.name == "Free space").unwrap();
    assert!(free.virtual_file);
    assert_eq!(root.last().unwrap().name, "Free space");

    // "." (this fixture's own real, mkntfs-created self-reference -- see
    // `no_dot_entry_is_synthesized_and_dotdot_addresses_the_real_parent")
    // sorts first despite "$Extend" ('$' < '.' in plain ASCII order, which
    // a naive alphabetical sort would put first instead).
    assert_eq!(root.first().unwrap().name, ".");
}

/// `[orphans]` is always listed at root, even on a fixture with nothing
/// deleted -- browsable live (§9), not just reachable once tagged.
/// Navigating into it never errors, and since this fixture has no
/// deleted/orphaned records, all it holds is the ".." back to root.
#[test]
fn orphan_files_folder_is_always_listed_and_browsable_even_when_empty() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    let folder = root.iter().find(|e| e.name == "[orphans]").unwrap();
    assert!(folder.is_dir);
    assert!(folder.virtual_file);

    let inside = fs.read_dir("/[orphans]").unwrap();
    assert_eq!(inside.len(), 1, "expected only '..' in {inside:?}");
    assert_eq!(inside[0].name, "..");
    assert_eq!(inside[0].address, fs.root_address());

    // `read_dir_raw` is the same curated view for NTFS -- see the module
    // doc comment -- so it must not error on this virtual path either.
    let raw = fs.read_dir_raw("/[orphans]", None).unwrap();
    assert_eq!(raw.len(), 1);

    // Single-click preview (`open_entry`) must not error either -- there are
    // no real bytes behind a virtual folder. A real browser click passes the
    // row's own address along (here, the virtual one `folder.address` --
    // never `None`), which must be handled the same as no address at all:
    // `resolve_file` doesn't know it and would otherwise try, and fail, to
    // find "[orphans]" as a real $I30 entry (regression case for a bug
    // caught live: the address-bearing call fell through this folder's own
    // special-case and hit that real-entry lookup instead).
    let preview = fs.open_entry("/[orphans]", Some(&folder.address)).unwrap();
    assert_eq!(preview.len(), 0);
    let preview_no_address = fs.open_entry("/[orphans]", None).unwrap();
    assert_eq!(preview_no_address.len(), 0);
}

/// `$`-prefixed metadata files' own $FILE_NAME record carries a stale (here,
/// literally zero) size -- real on this exact fixture, not a hand-picked
/// edge case. `$MFT` in particular is substantial (over 500 KiB even on
/// this tiny 2 MiB volume) and would be badly misleading shown as empty.
#[test]
fn dollar_file_sizes_come_from_their_real_data_not_the_stale_file_name_record() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    let size_of = |name: &str| root.iter().find(|e| e.name == name).unwrap().logical_size;

    assert!(
        size_of("$MFT") > 500_000,
        "size_of($MFT) = {}",
        size_of("$MFT")
    );
    assert_eq!(size_of("$AttrDef"), 2560);
    assert_eq!(size_of("$Boot"), 8192);
    assert_eq!(size_of("$MFTMirr"), 4096);
    assert_eq!(size_of("$UpCase"), 131072);
}

/// `$Secure`'s own base record carries no unnamed $DATA attribute at all --
/// every byte it holds lives in its named streams ($SDS/$SDH/$SII), a real
/// NTFS structural fact rather than a corrupt/edge-case fixture. Regression
/// case for a bug caught live: a single click to preview such a file
/// (`open_entry` -> `open_stream(record, None)`) used to error ("has no
/// attribute of type Data") instead of opening it as the simply-empty file
/// it is -- first noticed on `$UsnJrnl`, a real Windows volume's own
/// instance of the exact same structure ($UsnJrnl's base record has no
/// unnamed $DATA either, only $J/$Max), which this small mkntfs fixture
/// doesn't happen to contain, unlike `$Secure`.
#[test]
fn a_file_with_no_unnamed_data_attribute_opens_as_empty_not_an_error() {
    let fs = mount();
    let content = fs.open_file("/$Secure").unwrap();
    assert_eq!(content.len(), 0);
    let mut buf = [0u8; 1];
    assert_eq!(content.read_at(0, &mut buf).unwrap(), 0);

    // Its named streams are the file's children now (entered like a folder),
    // no longer rows next to it -- and each keeps the address it always had.
    let root = fs.read_dir("/").unwrap();
    assert!(
        !root.iter().any(|e| e.name.starts_with("$Secure:")),
        "a stream is not a sibling row any more"
    );
    let base = root.iter().find(|e| e.name == "$Secure").unwrap();
    let kids = base
        .children
        .as_ref()
        .expect("its streams are its children");
    assert_eq!(kids.kind, crate::filesystem::ChildKind::Ads);
    assert!(kids.count.unwrap() >= 1);

    // Through the container wrapper, as the app mounts every filesystem.
    let wrapped = crate::filesystem::container::ContainerFs::wrap(mount());
    let streams = wrapped.read_dir("/$Secure").unwrap();
    assert_eq!(streams.len(), kids.count.unwrap() as usize);
    let sds = streams
        .iter()
        .find(|e| e.name == ":$SDS")
        .expect("named stream listed inside the file");
    assert_eq!(sds.address, format!("{}:data:$SDS", base.address));
    assert!(sds.logical_size > 0);
    let by_address = wrapped
        .open_entry("/$Secure/:$SDS", Some(&sds.address))
        .unwrap();
    let by_path = wrapped.open_file("/$Secure/:$SDS").unwrap();
    assert_eq!(by_address.len(), sds.logical_size);
    assert_eq!(by_path.len(), sds.logical_size);
    // What a mark made while streams were sibling rows still opens.
    let legacy = fs.open_entry("/", Some(&sds.address)).unwrap();
    assert_eq!(legacy.len(), sds.logical_size);

    // A single-click preview passes the row's own address, same as
    // `[orphans]`'s regression test above -- must behave the same way as
    // the path-only lookup just exercised, not fall through to some other
    // resolution path.
    let base = root.iter().find(|e| e.name == "$Secure").unwrap();
    let preview = fs.open_entry("/", Some(&base.address)).unwrap();
    assert_eq!(preview.len(), 0);
}

/// A *named* stream that fails to resolve is a different situation from the
/// test above -- not a real NTFS state, but a stale address (the ADS was
/// removed, or the address is simply wrong) -- and must still be reported as
/// an error rather than silently opening as empty. Exercised directly
/// against `resolve_orphan_path`'s record number-based addressing scheme,
/// since building a real removed-ADS fixture isn't practical here.
#[test]
fn a_named_stream_that_does_not_resolve_is_still_an_error() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    let secure = root.iter().find(|e| e.name == "$Secure").unwrap();
    // `secure.address` is already `ntfs:<record>-<seq>` -- appending a
    // `:data:<stream>` suffix by hand matches `make_stream_address`'s own
    // format exactly, for a stream name known not to exist.
    let bogus_ads_address = format!("{}:data:does-not-exist", secure.address);
    assert!(fs.open_entry("/", Some(&bogus_ads_address)).is_err());
}

/// A file whose long name doesn't fit 8.3 (e.g. `file-with-12345`, 15
/// characters) gets *two* $I30 entries -- one Win32 (long), one
/// auto-generated Dos (short) -- both referencing the same record. Left
/// undeduplicated, both would be listed, one per row: a real bug found live
/// on a Windows install image, where most files/folders have long names and
/// so most rows doubled up, many showing their short form instead of (or
/// alongside) the real one.
#[test]
fn a_long_name_incompatible_with_8_3_is_listed_once_not_twice() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();

    // Exactly one row per underlying record -- no duplicates from a
    // long/short $FILE_NAME pair both surviving into the listing.
    let mut addresses: Vec<&str> = root
        .iter()
        .filter(|e| !e.virtual_file)
        .map(|e| e.address.as_str())
        .collect();
    addresses.sort_unstable();
    let mut deduped = addresses.clone();
    deduped.dedup();
    assert_eq!(
        addresses, deduped,
        "a record is listed more than once: {addresses:?}"
    );

    // The long name is what's shown -- never the generated short one.
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"file-with-12345"));
    assert!(names.contains(&"1000-bytes-file"));
    assert!(
        !names.iter().any(|n| n.contains('~')),
        "a short 8.3 name leaked into the listing: {names:?}"
    );
}

/// `read_dir` never synthesizes a `"."` itself (there's no navigational
/// point to one -- opening the current directory needs no shortcut); this
/// fixture's root happens to carry a genuine self-referencing `.`
/// $FILE_NAME of its own (an `mkntfs` quirk, real on-disk data, correctly
/// left alone rather than filtered out) -- only `many_subdirs`, an
/// ordinary `mkdir`-created directory with no such quirk, actually proves
/// the absence of a *synthesized* one. `".."` is synthesized (navigation
/// convenience, on explicit request) at every directory but the root
/// (which has no parent), pointing at the real parent's own address.
#[test]
fn no_dot_entry_is_synthesized_and_dotdot_addresses_the_real_parent() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    assert!(root.iter().all(|e| e.name != ".."));

    let sub = fs.read_dir("/many_subdirs").unwrap();
    assert!(sub.iter().all(|e| e.name != "."));
    let dotdot = sub.iter().find(|e| e.name == "..").unwrap();
    assert!(dotdot.is_dir);
    assert_eq!(dotdot.address, fs.root_address());

    // `read_dir_raw` is the same curated view as `read_dir` for NTFS (see
    // the module doc comment), so it carries the same synthetic ".." too.
    let raw = fs.read_dir_raw("/many_subdirs", None).unwrap();
    assert!(raw.iter().any(|e| e.name == ".."));
}

/// A name the folder does not hold is said so -- not as a record "with no
/// attribute of type FileName", which is what a click on a file a volume lacks
/// (a backup's symbolic link) used to show.
#[test]
fn a_missing_name_is_reported_as_missing() {
    let fs = mount();
    for path in [
        "/no-such-file",
        "/many_subdirs/no-such-file",
        "/no-such-folder/x",
    ] {
        let err = fs.open_file(path).err().unwrap().to_string();
        assert!(err.contains("no such file or folder"), "{path}: {err}");
        assert!(!err.contains("FileName"), "{path}: {err}");
    }
}

#[test]
fn reads_resident_non_resident_and_sparse_file_content() {
    let fs = mount();

    let resident = fs.open_file("/file-with-12345").unwrap();
    assert_eq!(resident.len(), 5);
    let mut buf = [0u8; 5];
    resident.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"12345");

    let non_resident = fs.open_file("/1000-bytes-file").unwrap();
    assert_eq!(non_resident.len(), 1000);
    let mut buf = vec![0u8; 1000];
    non_resident.read_at(0, &mut buf).unwrap();
    assert!(buf.chunks(5).all(|c| c == b"12345"));

    let sparse = fs.open_file("/sparse-file").unwrap();
    let mut start = [0u8; 5];
    sparse.read_at(0, &mut start).unwrap();
    assert_eq!(&start, b"12345");
    let mut middle = [0u8; 16];
    sparse.read_at(1000, &mut middle).unwrap();
    assert_eq!(middle, [0u8; 16]); // the sparse hole reads back as zeros
    let mut tail = [0u8; 5];
    sparse.read_at(500_000, &mut tail).unwrap();
    assert_eq!(&tail, b"11111");
}

/// Forces a real B+-tree traversal ($INDEX_ALLOCATION, not just a resident
/// $INDEX_ROOT) -- the fixture's `many_subdirs` has 512 children specifically
/// to require one (see `testdata/README.md`).
#[test]
fn lists_a_directory_large_enough_to_need_an_index_allocation_b_tree() {
    let fs = mount();
    let entries = fs.read_dir("/many_subdirs").unwrap();
    // 512 real subdirectories plus the synthesized ".." (see
    // `no_dot_entry_is_synthesized_and_dotdot_addresses_the_real_parent`).
    assert_eq!(entries.len(), 513);
    assert!(entries.iter().all(|e| e.is_dir));
    let names: std::collections::HashSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    for i in [1, 256, 512] {
        assert!(names.contains(i.to_string().as_str()));
    }
}

#[test]
fn addresses_are_stable_and_open_entry_resolves_by_address_alone() {
    let fs = mount();
    let root = fs.read_dir("/").unwrap();
    let entry = root.iter().find(|e| e.name == "file-with-12345").unwrap();
    assert!(entry.address.starts_with("ntfs:"));

    let mut buf = [0u8; 5];
    let by_address = fs
        .open_entry("/file-with-12345", Some(&entry.address))
        .unwrap();
    by_address.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"12345");
}

#[test]
fn a_directory_opens_like_a_file_and_shows_its_own_raw_bytes() {
    let fs = mount();
    let root_bytes = fs.open_file("/").unwrap();
    assert!(!root_bytes.is_empty());
}

#[test]
fn root_address_names_the_root_mft_record() {
    let fs = mount();
    assert!(fs.root_address().starts_with("ntfs:5-"));
}

/// Compression (LZNT1), Alternate Data Streams and hard links, verified
/// against a *real* Windows-formatted-and-populated NTFS volume rather than
/// a hand-built fixture -- `testdata/ntfs_basic.img` has none of these
/// (see `testdata/README.md`), and hand-assembling a genuinely LZNT1-
/// compressed stream byte-for-byte would only prove our own decoder agrees
/// with itself, not with real Windows output.
///
/// Set `FORENSICS_NTFS_FEATURES_TEST_IMAGE` to a raw (MBR + one NTFS
/// partition) disk image to run this. One was built and verified during
/// development (2026-09-15) via a fixed VHD in the project's Windows VM
/// (`project_windows_vm`, Parallels `diskpart`: `create vdisk ... type=fixed`
/// → partition/format NTFS → `compact /c` a repeated-text file, an
/// `:secret.txt` ADS, and `mklink /H` a hard link → detach → strip the
/// trailing 512-byte VHD footer, which leaves an ordinary raw MBR+NTFS
/// image byte-for-byte) -- not committed here (32 MiB, and reproducible
/// from the recipe above), same convention as
/// `FORENSICS_APFS_TEST_IMAGE`/`FORENSICS_DMG_TEST_IMAGE`.
#[test]
#[ignore]
fn compression_ads_and_hard_links_on_a_real_windows_volume() {
    let Ok(path) = std::env::var("FORENSICS_NTFS_FEATURES_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_NTFS_FEATURES_TEST_IMAGE to a raw MBR+NTFS image");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path).unwrap());
    let (_, entries) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(source.as_ref())
        .unwrap()
        .expect("a partition table");
    let p = &entries[0];
    let view: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&source),
            p.start,
            p.size,
            "P1".to_string(),
        ));
    let fs = NtfsParser.mount(Arc::clone(&view)).unwrap();
    let root = fs.read_dir("/").unwrap();

    // LZNT1 decompression, full sequential read.
    let compressed = fs.open_file("/compressed.txt").unwrap();
    let mut buf = vec![0u8; compressed.len() as usize];
    compressed.read_at(0, &mut buf).unwrap();
    let expected = "The quick brown fox jumps over the lazy dog. ".repeat(400);
    assert_eq!(String::from_utf8_lossy(&buf), expected);

    // Stored form: the LZNT1 units as they sit on disk -- not the text, and
    // (compression having saved space) starting with a chunk header whose
    // 0xB000 flag marks it compressed. A file that isn't compressed has none.
    let stored = fs
        .raw_streams("/compressed.txt", None)
        .unwrap()
        .pop()
        .expect("a compressed file has a stored form");
    let head = stored.source.read_range(0..2).unwrap();
    let header = u16::from_le_bytes([head[0], head[1]]);
    assert_eq!(
        header & 0x8000,
        0x8000,
        "an LZNT1 chunk header: {header:#06x}"
    );
    assert_ne!(
        stored.source.read_range(0..8).unwrap(),
        buf[..8],
        "the raw bytes are not the decompressed text"
    );
    assert!(fs.raw_streams("/original.txt", None).unwrap().is_empty());

    // LZNT1 decompression, random access mid-file (crosses compression-unit
    // boundaries, not just a read starting at offset 0).
    let unit = "The quick brown fox jumps over the lazy dog. ";
    let mut mid = vec![0u8; unit.len()];
    compressed
        .read_at((unit.len() * 200) as u64, &mut mid)
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&mid), unit);

    // ADS: a child of its file (entered like a folder), its own address,
    // independent content from the file's default stream.
    let main = fs.open_file("/withads.txt").unwrap();
    let mut mbuf = vec![0u8; main.len() as usize];
    main.read_at(0, &mut mbuf).unwrap();
    assert_eq!(String::from_utf8_lossy(&mbuf), "main stream content");

    let with_ads = root.iter().find(|e| e.name == "withads.txt").unwrap();
    assert_eq!(
        with_ads.children.as_ref().map(|c| c.kind),
        Some(crate::filesystem::ChildKind::Ads)
    );
    let wrapped = crate::filesystem::container::ContainerFs::wrap(
        NtfsParser.mount(Arc::clone(&view)).unwrap(),
    );
    let ads_entry = wrapped
        .read_dir("/withads.txt")
        .unwrap()
        .into_iter()
        .find(|e| e.name == ":secret.txt")
        .expect("ADS listed inside its file");
    let ads_src = fs
        .open_entry("/withads.txt", Some(&ads_entry.address))
        .unwrap();
    let mut abuf = vec![0u8; ads_src.len() as usize];
    ads_src.read_at(0, &mut abuf).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&abuf),
        "hidden alternate stream data"
    );

    // Hard link: two names, same MFT record/address, shared content.
    let orig = root.iter().find(|e| e.name == "original.txt").unwrap();
    let link = root.iter().find(|e| e.name == "hardlink.txt").unwrap();
    assert_eq!(orig.address, link.address);
    assert!(
        link.attributes.contains(&"hard link"),
        "{:?}",
        link.attributes
    );
    assert!(
        orig.attributes.contains(&"hard link"),
        "{:?}",
        orig.attributes
    );
    let ads = root.iter().find(|e| e.name == "withads.txt").unwrap();
    assert!(
        !ads.attributes.contains(&"hard link"),
        "{:?}",
        ads.attributes
    );
    let link_src = fs.open_file("/hardlink.txt").unwrap();
    let mut lbuf = vec![0u8; link_src.len() as usize];
    link_src.read_at(0, &mut lbuf).unwrap();
    assert_eq!(String::from_utf8_lossy(&lbuf), "hard link target content");
}

/// A deleted file, recovered by `scan_unreachable`, on a real Windows
/// volume -- `testdata/ntfs_basic.img` has no deleted files at all (it was
/// never written to after `mkntfs` beyond its own creation), and NTFS
/// deletion removes the live $I30 index entry immediately (unlike FAT's
/// `0xE5` marker, still physically present in the directory's own bytes),
/// so there's no way to exercise this against a hand-built or borrowed
/// fixture -- it has to be a volume something real actually deleted from.
///
/// Set `FORENSICS_NTFS_DELETED_TEST_IMAGE` to a raw (MBR + one NTFS
/// partition) disk image containing exactly one deleted file at its root
/// (plus at least one live file) to run this. One was built and verified
/// during development (2026-09-15): same fixed-VHD recipe as
/// `compression_ads_and_hard_links_on_a_real_windows_volume`, but simpler --
/// `Set-Content gone.txt ...; Set-Content stays.txt ...; Remove-Item
/// gone.txt` before detaching.
#[test]
#[ignore]
fn a_deleted_file_is_recovered_by_scan_unreachable_on_a_real_windows_volume() {
    let Ok(path) = std::env::var("FORENSICS_NTFS_DELETED_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_NTFS_DELETED_TEST_IMAGE to a raw MBR+NTFS image");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path).unwrap());
    let (_, entries) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(source.as_ref())
        .unwrap()
        .expect("a partition table");
    let p = &entries[0];
    let view: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&source),
            p.start,
            p.size,
            "P1".to_string(),
        ));
    let fs = NtfsParser.mount(view).unwrap();

    // The live file is listed normally, not caught by `scan_unreachable` --
    // no false positives on ordinary reachable entries.
    let root = fs.read_dir("/").unwrap();
    assert!(root.iter().any(|e| e.name == "stays.txt" && !e.deleted));

    let mut found = Vec::new();
    fs.scan_unreachable(&mut |u| {
        found.push(u);
        true
    });
    let gone = found
        .iter()
        .find(|u| u.entry.name == "gone.txt")
        .expect("the deleted file should be recovered");
    assert!(gone.entry.deleted);
    // Its real parent (the still-live root) is known, not a genuine orphan.
    assert_eq!(
        gone.parent_address.as_deref(),
        Some(fs.root_address().as_str())
    );
    // Freshly deleted, nothing else has had a chance to claim its clusters
    // (or, if resident, its own MFT record) since.
    assert_eq!(gone.entry.recovery_status, Some(RecoveryStatus::Intact));
    // Its $FILE_NAME record's own cached size (what `to_dir_entry_from_key`
    // alone would report) is exactly the kind of stale/zero mirror
    // `fix_up_size_from_data` exists to correct -- the real content is 25
    // bytes ("this file will be deleted"), not whatever (often zero) size
    // happened to be cached at that file's last rename, which for a file
    // never renamed can be its creation-time size of zero.
    assert_eq!(gone.entry.logical_size, 25);
    // 25 bytes is far below any cluster size Windows formats with, so this
    // file's content lives inside its own MFT record and it occupies no
    // cluster at all -- rounding its size up to one whole cluster would
    // invent storage it never used.
    assert_eq!(gone.entry.clusters_used, 0);
    assert_eq!(gone.entry.physical_size, 0);
    // The "Métadonnées" tab's own table (`ntfs_metadata_fields`) -- cheap
    // here since `scan_record` already has the record's `$STANDARD_INFORMATION`
    // open for every entry it finds (module doc comment). The MFT record
    // modification time is always present, unlike owner/security id/quota/USN
    // (NTFS 3.x-only, absent on this fixture).
    assert!(gone
        .entry
        .filesystem_metadata
        .iter()
        .any(|f| f.label == "MFT record modification time"));

    // Its content is still recoverable by address, nothing else having
    // reused its clusters since.
    let content = fs.open_entry("", Some(&gone.entry.address)).unwrap();
    let mut buf = vec![0u8; content.len() as usize];
    content.read_at(0, &mut buf).unwrap();
    assert_eq!(String::from_utf8_lossy(&buf), "this file will be deleted");
}

fn unreachable(name: &str, record: u64, parent_record: Option<u64>) -> UnreachableEntry {
    UnreachableEntry {
        entry: DirEntry {
            time_basis: None,
            children: None,
            name: name.to_string(),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: record,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: make_address(record, 1),
        },
        parent_address: parent_record.map(|r| make_address(r, 1)),
        path_hint: format!("/{name}"),
    }
}

/// `top_level_unreachable` is what keeps a recovered directory's own
/// (possibly many) descendants from also showing up loose, side by side
/// with it, in `[orphans]`'s top-level listing, and what tells a deleted
/// file whose parent is still there (it belongs in that directory's listing:
/// `deleted_children`) apart from one whose parent is gone or was reused (the
/// "Unknown directory" bucket) -- see its own doc comment. Exercised through
/// the public `read_dir`/cache-seeding surface (it needs a real `NtfsFs`, to
/// check candidate parents' liveness) rather than a real nested-orphan
/// fixture (building one needs a real volume something actually deleted a
/// whole subtree from).
#[test]
fn top_level_listing_distinguishes_found_live_and_missing_parents() {
    let mut fs = mount();
    let root_record = KnownNtfsFileRecordNumber::RootDirectory as u64;
    // D (orphan, no known parent) has children C1/C2 -- folded under D,
    // never shown flat here.
    let d = unreachable("D", 900_001, None);
    let c1 = unreachable("C1", 900_002, Some(900_001));
    let c2 = unreachable("C2", 900_003, Some(900_001));
    // E's recorded parent is the fixture's real, live root, the very one
    // (same sequence number): the ordinary case, most deleted files' parent
    // directories are perfectly fine. It is listed *in the root*, not here.
    let mut e = unreachable("E.txt", 900_004, Some(root_record));
    e.parent_address = Some(fs.root_address());
    // F's recorded parent was neither independently found nor does it
    // resolve as live -- genuinely missing (its own record gone/reused),
    // ground-truthed against a real X-Ways export as the common case, not
    // an edge case (§24).
    let f = unreachable("F.txt", 900_005, Some(999_999));
    // G's recorded parent is the root's *slot* with another sequence number:
    // the directory it was in is gone and the slot reused -- no known parent.
    let g = unreachable("G.txt", 900_006, Some(root_record));

    let cache = Arc::new(std::sync::OnceLock::new());
    cache
        .set(UnreachableScan::new(vec![d, c1, c2, e, f, g]))
        .unwrap();
    fs.install_unreachable_cache(cache);

    let top = fs.read_dir("/[orphans]").unwrap();
    let names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"D"), "{names:?}");
    assert!(
        !names.contains(&"E.txt"),
        "a live parent keeps its child: {names:?}"
    );
    assert!(!names.contains(&"C1"), "{names:?}");
    assert!(!names.contains(&"C2"), "{names:?}");
    assert!(!names.contains(&"F.txt"), "{names:?}");
    assert!(!names.contains(&"G.txt"), "{names:?}");
    let bucket = top
        .iter()
        .find(|e| e.name == "Unknown directory (record 999999)")
        .expect("a synthetic bucket for the missing (not merely unfound) parent");
    assert!(bucket.is_dir);
    assert!(bucket.virtual_file);
    assert!(
        names.contains(&format!("Unknown directory (record {root_record})").as_str()),
        "a reused slot is a missing parent: {names:?}"
    );

    // E is in the root's own listing, as a deleted entry.
    let in_root = fs.deleted_children("/").expect("the scan is done");
    let in_root: Vec<&str> = in_root.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(in_root, ["E.txt"]);
}

/// A deleted *directory* whose parent is still there is entered from that
/// parent, its listing rebuilt from the scan (its own index is empty); with
/// no finished scan, as before, it is just not found.
#[test]
fn a_deleted_directory_is_entered_from_its_live_parent() {
    let mut fs = mount();
    let root_record = KnownNtfsFileRecordNumber::RootDirectory as u64;
    assert!(fs.deleted_children("/").is_none(), "no scan yet: not ready");
    assert!(fs.read_dir("/Corbeille").is_err());

    let mut h = unreachable("Corbeille", 900_007, Some(root_record));
    h.entry.is_dir = true;
    h.parent_address = Some(fs.root_address());
    let i = unreachable("note.txt", 900_008, Some(900_007));
    let cache = Arc::new(std::sync::OnceLock::new());
    cache.set(UnreachableScan::new(vec![h, i])).unwrap();
    fs.install_unreachable_cache(cache);

    let inside = fs.read_dir("/Corbeille").unwrap();
    let names: Vec<&str> = inside.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"note.txt") && names.contains(&".."),
        "{names:?}"
    );
    // Not found stays not found.
    assert!(fs.read_dir("/Autre").is_err());
}

/// Two independently recovered folders can genuinely share a name --
/// `[orphans]` merges unrelated subtrees found anywhere on the volume,
/// unlike a real directory whose $I30 would never allow this. Left
/// ambiguous, both would build the same path segment (double-selection in
/// the UI, and `resolve_orphan_path`'s name lookup always landing on
/// whichever one happens first) -- `disambiguate_orphan_names` must give
/// each a distinct name so every sibling is individually addressable by
/// path again, and `resolve_orphan_path` must actually resolve to the
/// matching record, not just any record sharing the original name.
#[test]
fn same_named_top_level_orphans_are_disambiguated_and_individually_addressable() {
    let mut fs = mount();
    let a = unreachable("123.0.2420.65", 900_010, None);
    let b = unreachable("123.0.2420.65", 900_011, None);

    let cache = Arc::new(std::sync::OnceLock::new());
    cache.set(UnreachableScan::new(vec![a, b])).unwrap();
    fs.install_unreachable_cache(cache);

    let top = fs.read_dir("/[orphans]").unwrap();
    let names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"123.0.2420.65 (record 900010)"),
        "{names:?}"
    );
    assert!(
        names.contains(&"123.0.2420.65 (record 900011)"),
        "{names:?}"
    );
    assert!(!names.contains(&"123.0.2420.65"), "{names:?}");

    let a_dir = fs
        .read_dir("/[orphans]/123.0.2420.65 (record 900010)")
        .unwrap();
    assert!(a_dir.iter().any(|e| e.name == ".."), "{a_dir:?}");
    let b_dir = fs
        .read_dir("/[orphans]/123.0.2420.65 (record 900011)")
        .unwrap();
    assert!(b_dir.iter().any(|e| e.name == ".."), "{b_dir:?}");
}

/// The same collision one level down, where it is reconstructed by
/// `children_of` rather than found in the top-level listing. Descending has
/// to land on the record actually named by the path, not merely on the first
/// one sharing the original name -- so each twin here holds a distinguishable
/// child of its own, and the test fails if a descent lands on the wrong twin.
#[test]
fn same_named_nested_orphans_are_disambiguated_and_descend_into_the_right_record() {
    let mut fs = mount();
    let parent = unreachable("parent", 900_020, None);
    let left = unreachable("dup", 900_021, Some(900_020));
    let right = unreachable("dup", 900_022, Some(900_020));
    let leaf_of_left = unreachable("leaf-of-left", 900_023, Some(900_021));
    let leaf_of_right = unreachable("leaf-of-right", 900_024, Some(900_022));

    let cache = Arc::new(std::sync::OnceLock::new());
    cache
        .set(UnreachableScan::new(vec![
            parent,
            left,
            right,
            leaf_of_left,
            leaf_of_right,
        ]))
        .unwrap();
    fs.install_unreachable_cache(cache);

    let inside = fs.read_dir("/[orphans]/parent").unwrap();
    let names: Vec<&str> = inside.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"dup (record 900021)"), "{names:?}");
    assert!(names.contains(&"dup (record 900022)"), "{names:?}");
    assert!(!names.contains(&"dup"), "{names:?}");

    let left_names: Vec<String> = fs
        .read_dir("/[orphans]/parent/dup (record 900021)")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        left_names.iter().any(|n| n == "leaf-of-left"),
        "{left_names:?}"
    );
    assert!(
        !left_names.iter().any(|n| n == "leaf-of-right"),
        "descended into the wrong twin: {left_names:?}"
    );

    let right_names: Vec<String> = fs
        .read_dir("/[orphans]/parent/dup (record 900022)")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        right_names.iter().any(|n| n == "leaf-of-right"),
        "{right_names:?}"
    );
    assert!(
        !right_names.iter().any(|n| n == "leaf-of-left"),
        "descended into the wrong twin: {right_names:?}"
    );
}

/// An installed cache is consulted instead of scanning -- proven by
/// pre-seeding it with an entry no real scan of this fixture could ever
/// produce, then confirming `[orphans]` shows exactly that instead of
/// (correctly) coming back empty.
#[test]
fn list_orphans_uses_an_installed_cache_instead_of_rescanning() {
    let mut fs = mount();
    let cache = Arc::new(std::sync::OnceLock::new());
    cache
        .set(UnreachableScan::new(vec![unreachable(
            "totally-fake",
            999,
            None,
        )]))
        .unwrap();
    fs.install_unreachable_cache(cache.clone());

    let listing = fs.read_dir("/[orphans]").unwrap();
    let names: Vec<&str> = listing.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["..", "totally-fake"], "{names:?}");
}

/// A recovered directory's own children are rebuilt from the scan's
/// parent/child relationships, not from a real $I30 lookup -- deleting a
/// directory tree clears its own index at the same time as everything
/// inside it, so a genuine deleted-and-recovered directory reads back
/// (correctly) empty through the normal path. Real record numbers stand in
/// for "D"/"C1" here (an actual deleted nested structure needs a real
/// volume something deleted a whole subtree from -- see the `#[ignore]`
/// live tests) -- what's under test is purely the reconstruction logic,
/// driven entirely through an installed cache.
#[test]
fn read_orphans_dir_reconstructs_a_recovered_directorys_children() {
    let mut fs = mount();
    let root_record = KnownNtfsFileRecordNumber::RootDirectory as u64;
    let d = unreachable("D", root_record, None);
    let c1 = unreachable("C1", root_record + 1, Some(root_record));
    let cache = Arc::new(std::sync::OnceLock::new());
    cache.set(UnreachableScan::new(vec![d, c1])).unwrap();
    fs.install_unreachable_cache(cache);

    let listing = fs.read_dir("/[orphans]/D").unwrap();
    let names: Vec<&str> = listing.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"C1"), "{names:?}");
    assert!(names.contains(&".."), "{names:?}");
}

/// A synthetic "Unknown directory" bucket is navigable exactly
/// like a real recovered directory, even though no MFT record actually
/// backs it -- the whole point of the mechanism (a directory's own record
/// can be gone/reused while its children's records still survive).
#[test]
fn navigating_into_a_synthetic_unknown_directory_bucket_lists_its_children() {
    let mut fs = mount();
    // 999_999 is never itself a found record -- only referenced as a
    // parent, so no real MFT lookup for it needs to succeed.
    let f = unreachable("F.txt", 104, Some(999_999));
    let cache = Arc::new(std::sync::OnceLock::new());
    cache.set(UnreachableScan::new(vec![f])).unwrap();
    fs.install_unreachable_cache(cache);

    let root = fs.read_dir("/[orphans]").unwrap();
    let bucket = root
        .iter()
        .find(|e| e.name == "Unknown directory (record 999999)")
        .expect("the synthetic bucket should be listed");
    assert!(bucket.is_dir);

    let inside = fs
        .read_dir("/[orphans]/Unknown directory (record 999999)")
        .unwrap();
    let names: Vec<&str> = inside.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"F.txt"), "{names:?}");
    assert!(names.contains(&".."), "{names:?}");

    // Previewing the bucket itself (single-click, address-based) degrades
    // to empty rather than erroring -- there's no real record behind it.
    let preview = fs
        .open_entry(
            "/[orphans]/Unknown directory (record 999999)",
            Some(&bucket.address),
        )
        .unwrap();
    assert_eq!(preview.len(), 0);
}

// --- $Secure owner/group SID resolution (MS-DTYP 2.4.2/2.4.6) -------------

/// A self-relative SID (revision=1, big-endian 6-byte authority, little-
/// endian sub-authorities) -- the same shape [`parse_sid`] expects.
fn build_sid(authority: u64, sub_authorities: &[u32]) -> Vec<u8> {
    let mut v = vec![1u8, sub_authorities.len() as u8];
    v.extend_from_slice(&authority.to_be_bytes()[2..8]); // 6-byte authority
    for &s in sub_authorities {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

#[test]
fn parses_a_self_relative_security_descriptor_into_owner_and_group_sid_strings() {
    let owner_sid = build_sid(5, &[18]); // S-1-5-18 (LocalSystem)
    let group_sid = build_sid(5, &[32, 544]); // S-1-5-32-544 (Administrators)

    let mut sd = vec![0u8; 20]; // SECURITY_DESCRIPTOR fixed header
    sd[0] = 1; // revision
    let owner_off = sd.len() as u32;
    sd.extend_from_slice(&owner_sid);
    let group_off = sd.len() as u32;
    sd.extend_from_slice(&group_sid);
    sd[4..8].copy_from_slice(&owner_off.to_le_bytes());
    sd[8..12].copy_from_slice(&group_off.to_le_bytes());

    let (owner, group) = parse_security_descriptor_owner_group(&sd);
    assert_eq!(owner.as_deref(), Some("S-1-5-18"));
    assert_eq!(group.as_deref(), Some("S-1-5-32-544"));
}

#[test]
fn a_missing_owner_or_group_offset_is_none_not_a_bogus_sid() {
    let sd = vec![0u8; 20]; // both offsets left 0 -- "not present"
    let (owner, group) = parse_security_descriptor_owner_group(&sd);
    assert_eq!(owner, None);
    assert_eq!(group, None);
}

#[test]
fn finds_a_security_descriptor_by_id_in_an_sds_stream_resyncing_past_a_corrupt_entry() {
    // Entry 0: valid, security_id=5, an empty (header-only) descriptor,
    // padded to the next 16-byte boundary (32) -- real `$SDS` entries always
    // are, and `find_security_descriptor` steps by the padded size.
    let mut entry0 = vec![0u8; 32];
    entry0[4..8].copy_from_slice(&5u32.to_le_bytes());
    entry0[16..20].copy_from_slice(&20u32.to_le_bytes());

    // Two 16-byte-aligned all-zero windows before the next real entry --
    // each reads as an all-zero header (security_id=0, size=0), invalid, so
    // `find_security_descriptor` resyncs 16 bytes at a time across them
    // rather than trusting a corrupt/empty region to be a real entry.
    let junk = vec![0u8; 32];

    // Entry 2 (16-byte aligned): security_id=42, with a real owner SID.
    let owner_sid = build_sid(5, &[21, 1, 2, 3, 1001]);
    let mut sd = vec![0u8; 20];
    sd[4..8].copy_from_slice(&20u32.to_le_bytes()); // owner offset = right after SD header
    sd.extend_from_slice(&owner_sid);
    let mut entry2 = vec![0u8; 20];
    entry2[4..8].copy_from_slice(&42u32.to_le_bytes());
    entry2[16..20].copy_from_slice(&(20 + sd.len() as u32).to_le_bytes()); // whole entry, header included
    entry2.extend_from_slice(&sd);

    let mut sds = Vec::new();
    sds.extend_from_slice(&entry0);
    sds.extend_from_slice(&junk);
    sds.extend_from_slice(&entry2);

    assert!(find_security_descriptor(&sds, 5).is_some());
    assert!(find_security_descriptor(&sds, 999).is_none());
    let found = find_security_descriptor(&sds, 42).expect("entry 2 should be found past the gap");
    let (owner, _group) = parse_security_descriptor_owner_group(found);
    assert_eq!(owner.as_deref(), Some("S-1-5-21-1-2-3-1001"));
}

/// `Self::extra_metadata` against a real, populated Windows volume (an E01
/// image, unlike every other `#[ignore]`d test here, which uses a raw
/// image -- `EwfDataSource` is a first-class `DataSource` backend, module
/// doc `datasource::ewf_image`). Asserts *structure*, never a fixed SID or
/// name (this is real, uncontrolled case data): every resolved SID must
/// parse back as `S-<revision>-<authority>(-<sub>)+`, `$STANDARD_
/// INFORMATION`'s NTFS 3.x extras must actually appear on an ordinary,
/// live, non-deleted root entry (the whole point of this feature: they
/// were unconditionally absent there before), and at least one entry must
/// resolve an owner (real Windows volumes always have *some* ACL'd file).
///
/// Set `FORENSICS_NTFS_OWNER_TEST_IMAGE` to a real, populated `.E01`
/// (verified during development, 2026-09-22, against a real case image) to
/// run this.
#[test]
#[ignore]
fn resolves_plausible_owner_sids_on_a_real_populated_volume() {
    let Ok(path) = std::env::var("FORENSICS_NTFS_OWNER_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_NTFS_OWNER_TEST_IMAGE to a real, populated .E01");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let img: Arc<dyn DataSource> =
        Arc::new(crate::datasource::ewf_image::EwfDataSource::open(path).unwrap());
    let (_, entries) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(img.as_ref())
        .unwrap()
        .expect("a partition table");
    let ntfs_part = entries
        .iter()
        .find(|e| e.detected_filesystem.as_deref() == Some("NTFS"))
        .expect("at least one NTFS partition");
    let view: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&img),
            ntfs_part.start,
            ntfs_part.size,
            "NTFS".to_string(),
        ));
    let fs = NtfsParser.mount(view).unwrap();
    let root = fs.read_dir("/").unwrap();

    let is_plausible_sid = |s: &str| {
        s.starts_with("S-")
            && s.matches('-').count() >= 3
            && s.chars()
                .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
    };

    let mut saw_owner = false;
    let mut saw_extras = false;
    for entry in root
        .iter()
        .filter(|e| !e.virtual_file && e.name != "." && e.name != "..")
    {
        let fields = fs
            .extra_metadata(&format!("/{}", entry.name), Some(&entry.address))
            .unwrap();
        let field = |label: &str| {
            fields
                .iter()
                .find(|f| f.label == label)
                .map(|f| f.value.as_str())
        };
        if field("Security ID").is_some() {
            saw_extras = true;
        }
        if let Some(owner) = field("Owner (SID)") {
            saw_owner = true;
            assert!(is_plausible_sid(owner), "implausible SID: {owner}");
        }
        if let Some(group) = field("Group (SID)") {
            assert!(is_plausible_sid(group), "implausible SID: {group}");
        }
    }
    assert!(
        saw_extras,
        "no root entry exposed $STANDARD_INFORMATION extras at all"
    );
    assert!(saw_owner, "no root entry resolved an owner SID at all");
}

// --- $REPARSE_POINT (MS-FSCC 2.1.2.4/2.1.2.5) -------------------------------

fn utf16le_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// A Symbolic Link Reparse Data Buffer, both substitute and print name set
/// to `target` (this reader only ever shows the substitute name, but a real
/// one always carries both).
fn build_symlink_reparse_buffer(target: &str, relative: bool) -> Vec<u8> {
    let name = utf16le_bytes(target);
    let data_len = 12 + name.len() * 2;
    let mut buf = vec![0u8; 20];
    buf[0..4].copy_from_slice(&REPARSE_TAG_SYMLINK.to_le_bytes());
    buf[4..6].copy_from_slice(&(data_len as u16).to_le_bytes());
    buf[8..10].copy_from_slice(&0u16.to_le_bytes());
    buf[10..12].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf[12..14].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf[14..16].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf[16..20].copy_from_slice(&(relative as u32).to_le_bytes());
    buf.extend_from_slice(&name);
    buf.extend_from_slice(&name);
    buf
}

/// A Mount Point Reparse Data Buffer -- same shape as a symlink's own,
/// minus the 4-byte `Flags` field (MS-FSCC's own text: "does NOT include
/// the Flags field").
fn build_mount_point_reparse_buffer(target: &str) -> Vec<u8> {
    let name = utf16le_bytes(target);
    let data_len = 8 + name.len() * 2;
    let mut buf = vec![0u8; 16];
    buf[0..4].copy_from_slice(&REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf[4..6].copy_from_slice(&(data_len as u16).to_le_bytes());
    buf[8..10].copy_from_slice(&0u16.to_le_bytes());
    buf[10..12].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf[12..14].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf[14..16].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&name);
    buf.extend_from_slice(&name);
    buf
}

#[test]
fn a_symlink_reparse_point_decodes_its_real_target_path() {
    let buf = build_symlink_reparse_buffer(r"C:\Target", false);
    assert_eq!(format_reparse_point(&buf), r"Lien symbolique → C:\Target");
}

#[test]
fn a_relative_symlink_reparse_point_is_flagged_as_relative() {
    let buf = build_symlink_reparse_buffer(r"..\Sibling", true);
    assert_eq!(
        format_reparse_point(&buf),
        r"Lien symbolique (relatif) → ..\Sibling"
    );
}

#[test]
fn a_mount_point_reparse_point_decodes_its_real_target_path() {
    let buf =
        build_mount_point_reparse_buffer(r"\??\Volume{deadbeef-0000-0000-0000-000000000000}\");
    assert_eq!(
        format_reparse_point(&buf),
        r"Point de montage/jonction → \??\Volume{deadbeef-0000-0000-0000-000000000000}\"
    );
}

#[test]
fn an_unknown_reparse_tag_shows_only_the_tag_and_size_never_a_guessed_path() {
    let mut buf = vec![0u8; 24];
    buf[0..4].copy_from_slice(&0x9000_1234u32.to_le_bytes());
    let value = format_reparse_point(&buf);
    assert!(value.contains("90001234"), "{value}");
    assert!(!value.contains('→'), "{value}");
}

/// Set `FORENSICS_WINDOWS_E01` to a real Windows image (OS
/// partition at 122 683 392) to run this. Regression test: one deleted
/// record with a huge non-resident $ATTRIBUTE_LIST used to stall the
/// `[orphans]` scan for minutes at 6654 entries; bounded now, the whole
/// scan takes ~30s (debug build) and finds ~43 000 entries.
#[test]
#[ignore]
fn the_orphan_scan_of_a_real_os_volume_finishes() {
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        eprintln!("skipping: set FORENSICS_WINDOWS_E01 to that image");
        return;
    };
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let part: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            image,
            122_683_392,
            127_091_605_504,
            "p".into(),
        ));
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(part)
        .unwrap()
        .unwrap();
    let started = std::time::Instant::now();
    let mut found = 0u64;
    let mut total_records = 0u64;
    fs.scan_unreachable_with_progress(
        &mut |_| {
            found += 1;
            true
        },
        &mut |_, total| total_records = total,
    );
    eprintln!(
        "orphan scan: {found} entries from {total_records} MFT records in {:?}",
        started.elapsed()
    );
    assert!(found > 10_000, "found only {found}");
    assert!(
        started.elapsed().as_secs() < 300,
        "took {:?}",
        started.elapsed()
    );
}

/// The inventory's own scan doubles as the volume's shared index: a first
/// scan stores it in the app-installed cache, a second one (another
/// inventory pass, or `[orphans]` being browsed) replays it without
/// touching the MFT again -- proven by it reporting no progress at all.
#[test]
fn a_finished_scan_is_stored_and_replayed_without_rescanning() {
    let mut fs = mount();
    let cache = Arc::new(std::sync::OnceLock::new());
    fs.install_unreachable_cache(Arc::clone(&cache));

    let mut first = 0usize;
    let mut first_progress = 0usize;
    fs.scan_unreachable_with_progress(
        &mut |_| {
            first += 1;
            true
        },
        &mut |_, _| first_progress += 1,
    );
    assert!(first_progress > 0, "the first scan reads the MFT");
    assert!(cache.get().is_some(), "and leaves its result in the cache");

    let mut second = 0usize;
    let mut second_progress = 0usize;
    fs.scan_unreachable_with_progress(
        &mut |_| {
            second += 1;
            true
        },
        &mut |_, _| second_progress += 1,
    );
    assert_eq!(second, first);
    assert_eq!(
        second_progress, 0,
        "the second one is served from the cache"
    );
}

/// A scan stopped early (a cancelled inventory) must not leave a partial
/// index behind for `[orphans]` to browse as if it were complete.
#[test]
fn a_cancelled_scan_leaves_no_cache_behind() {
    let mut fs = mount();
    let cache = Arc::new(std::sync::OnceLock::new());
    fs.install_unreachable_cache(Arc::clone(&cache));
    let mut seen = 0;
    fs.scan_unreachable_with_progress(
        &mut |_| {
            seen += 1;
            false
        },
        &mut |_, _| {},
    );
    if seen > 0 {
        assert!(cache.get().is_none());
    }
}

/// The threaded MFT walk must be indistinguishable from a single-threaded
/// one: same entries, same order, whatever the block size / worker count
/// (tiny blocks force many out-of-order hand-offs), and a `false` from the
/// sink must stop it without deadlocking the workers.
#[test]
fn a_parallel_mft_scan_matches_the_sequential_one_and_cancels_cleanly() {
    let fs = super::mount_ntfs(open_fixture()).unwrap();
    let run = |block, workers| {
        let mut out = Vec::new();
        let mut last = 0;
        fs.scan_mft_records_with(
            block,
            workers,
            &mut |e| {
                out.push(format!("{e:?}"));
                true
            },
            &mut |done, _| {
                assert!(done >= last);
                last = done;
            },
        );
        out
    };
    let sequential = run(u64::MAX / 2, 1);
    for (block, workers) in [(1, 4), (3, 8), (64, 3)] {
        assert_eq!(run(block, workers), sequential, "block {block} × {workers}");
    }
    let mut seen = 0;
    fs.scan_mft_records_with(
        1,
        4,
        &mut |_| {
            seen += 1;
            false
        },
        &mut |_, _| {},
    );
    assert!(seen <= 1);
}

/// Selecting the root's virtual "Free space" row used to fail (its
/// `ntfs:virtual:` address has no MFT record, so it fell through to a path
/// lookup in the root index): it must open, sized like `info().free_bytes`.
#[test]
fn the_free_space_virtual_file_opens_with_the_free_clusters_bytes() {
    let fs = mount();
    let entry = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "Free space")
        .expect("root lists Free space");
    for source in [
        fs.open_entry("/Free space", Some(&entry.address)).unwrap(),
        fs.open_entry("/Free space", None).unwrap(),
    ] {
        assert_eq!(source.len(), entry.logical_size);
        let mut buf = vec![0u8; 4096];
        source.read_at(0, &mut buf).unwrap();
    }
    assert!(fs
        .extra_metadata("/Free space", Some(&entry.address))
        .is_ok());
}

/// `$Boot` is the volume's first clusters (LCN 0), which the `ntfs` crate
/// reads as a sparse run: it must still show the real boot sector.
#[test]
fn the_boot_file_holds_the_volumes_real_boot_sector() {
    let fs = mount();
    let boot = fs.open_file("/$Boot").unwrap();
    let mut head = vec![0u8; 512];
    boot.read_at(0, &mut head).unwrap();
    assert_eq!(&head[3..11], b"NTFS    ");
    let volume = open_fixture();
    let mut expected = vec![0u8; 512];
    volume.read_at(0, &mut expected).unwrap();
    assert_eq!(head, expected);
}

/// The content `testdata/ntfs_wof.vhd.gz`'s files were made from -- the
/// same generator as the PowerShell script that built the fixture (see
/// `testdata/README.md`): text, an LCG block (incompressible, so some
/// chunks are stored as-is), text again.
fn wof_fixture_content() -> Vec<u8> {
    let text: String = (0..500)
        .map(|i| format!("line {i} : the quick brown fox jumps over the lazy dog\r\n"))
        .collect();
    let mut x: u32 = 12345;
    let random: Vec<u8> = (0..10_000)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        })
        .collect();
    [text.as_bytes(), &random, text.as_bytes()].concat()
}

/// CompactOS/WOF files, compressed by Windows itself (`WofSetFileDataLocation`)
/// with each of the four algorithms, read back decompressed -- and their
/// stored streams listed under "Données brutes".
#[test]
fn reads_wof_compressed_files_with_every_algorithm() {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../../testdata/ntfs_wof.vhd.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wof.vhd");
    std::fs::write(&path, &bytes).unwrap();
    let disk: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(disk.as_ref())
        .unwrap()
        .unwrap();
    let volume: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            disk,
            parts[0].start,
            parts[0].size,
            "wof".into(),
        ));
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(volume)
        .unwrap()
        .unwrap();
    let expected = wof_fixture_content();
    for (name, algorithm) in [
        ("xpress4k.bin", "XPRESS4K"),
        ("xpress8k.bin", "XPRESS8K"),
        ("xpress16k.bin", "XPRESS16K"),
        ("lzx.bin", "LZX"),
    ] {
        let entry = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == name)
            .unwrap();
        let path = format!("/{name}");
        let source = fs.open_entry(&path, Some(&entry.address)).unwrap();
        assert_eq!(source.len(), expected.len() as u64, "{name}");
        assert!(
            source.read_range(0..source.len()).unwrap() == expected,
            "{name} doesn't read back its original content"
        );
        // A read straddling a chunk boundary.
        assert_eq!(
            source.read_range(4090..4100).unwrap(),
            expected[4090..4100],
            "{name}"
        );
        let raw: Vec<String> = fs
            .raw_streams(&path, Some(&entry.address))
            .unwrap()
            .into_iter()
            .map(|r| r.label)
            .collect();
        assert_eq!(raw.len(), 2, "{name}");
        assert!(raw[1].contains(algorithm), "{name}: {raw:?}");
    }
}

/// A child's parent reference keeps its folder's sequence number from
/// before deletion: linked by record number to the folder the scan found
/// (`ntfs:9-3` here), as the `[orphans]` listing itself does. A parent
/// the scan didn't find is left as it is.
#[test]
fn unreachable_children_are_linked_to_their_folder_by_record_number() {
    let fs = mount();
    let unreachable = |name: &str, address: &str, is_dir: bool, parent: &str| UnreachableEntry {
        entry: DirEntry {
            name: name.into(),
            is_dir,
            address: address.into(),
            ..fs.read_dir("/").unwrap().remove(0)
        },
        parent_address: Some(parent.into()),
        path_hint: format!("/{name}"),
    };
    let mut entries = vec![
        unreachable("child", "ntfs:40-2", false, "ntfs:9-2"),
        unreachable("folder", "ntfs:9-3", true, "ntfs:5-5"),
        unreachable("other", "ntfs:41-1", false, "ntfs:7ffff-1"),
        // A slot reused by a *file* after its folder went: no parent either.
        unreachable("reused file", "ntfs:7fffe-5", false, "ntfs:5-5"),
        unreachable("orphan of it", "ntfs:42-1", false, "ntfs:7fffe-3"),
    ];
    fs.link_unreachable(&mut entries);
    assert_eq!(entries[0].parent_address.as_deref(), Some("ntfs:9-3"));
    assert_eq!(entries[1].parent_address.as_deref(), Some("ntfs:5-5"));
    // Its parent (record 0x7ffff, past the volume's table) is gone: the folder the listing invents for it
    // is added, and the child filed under it.
    assert_eq!(entries[2].parent_address.as_deref(), Some("ntfs:7ffff-0"));
    assert_eq!(entries[3].parent_address.as_deref(), Some("ntfs:5-5"));
    assert_eq!(entries[4].parent_address.as_deref(), Some("ntfs:7fffe-0"));
    assert_eq!(entries.len(), 7, "two folders invented");
    let invented = &entries[5];
    assert_eq!(
        (
            invented.entry.name.as_str(),
            invented.entry.address.as_str()
        ),
        ("Unknown directory (record 524287)", "ntfs:7ffff-0")
    );
    assert!(invented.entry.is_dir && invented.entry.deleted && invented.parent_address.is_none());
}

/// `FORENSICS_NTFS_IMAGE=<image.E01>|<partition offset>[|<directory>]`: after
/// the volume's scan, the deleted entries filed under `directory` (default
/// the recycle bin) and what `[orphans]` still holds (printed with
/// `--nocapture`).
#[test]
#[ignore]
fn real_deleted_files_are_filed_under_their_directory() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_NTFS_IMAGE") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(p[0])).unwrap());
    let offset: u64 = p[1].parse().unwrap();
    let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
        image.clone(),
        offset,
        image.len() - offset,
        "p".into(),
    ));
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    assert!(
        fs.deleted_children("/").is_none(),
        "not ready before the scan"
    );
    let mut found = Vec::new();
    let started = std::time::Instant::now();
    fs.scan_unreachable(&mut |u| {
        found.push(u);
        true
    });
    println!("{} entries scanned in {:?}", found.len(), started.elapsed());
    fs.preload_unreachable(found);
    let dir = p.get(2).copied().unwrap_or("/$Recycle.Bin");
    let mut users = fs.read_dir(dir).unwrap();
    users.retain(|e| e.name != "." && e.name != "..");
    for u in &users {
        let below = format!("{}/{}", dir.trim_end_matches('/'), u.name);
        let deleted = fs.deleted_children(&below).unwrap_or_default();
        let live = fs.read_dir(&below).map(|l| l.len()).unwrap_or(0);
        println!(
            "{below}: {live} live rows, {} deleted children e.g. {:?}",
            deleted.len(),
            deleted
                .iter()
                .take(3)
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>()
        );
    }
    let orphans = fs.read_dir("/[orphans]").unwrap();
    println!("[orphans]: {} rows", orphans.len());
    for e in orphans.iter().take(8) {
        println!("   {} {}", e.name, e.deleted);
    }
}

/// `FORENSICS_DUMP=<image.E01>|<path in the volume>|<output file>`: copies
/// the file out of whichever partition of the image has it (to feed the
/// readers built on real data).
#[test]
#[ignore]
fn real_dump_a_file_of_an_image() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_DUMP") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(p[0])).unwrap());
    // A bare volume (no partition table) is mounted as it is.
    if let Ok(Some(fs)) =
        crate::filesystem::FileSystemRegistry::with_defaults().mount(image.clone())
    {
        if let Ok(file) = fs.open_file(p[1]) {
            let bytes = file.read_range(0..file.len()).unwrap();
            std::fs::write(p[2], &bytes).unwrap();
            println!("{} bytes written from the bare volume", bytes.len());
            return;
        }
    }
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .expect("a partition table");
    for part in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            part.start,
            part.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = crate::filesystem::FileSystemRegistry::with_defaults().mount(view)
        else {
            continue;
        };
        if let Ok(file) = fs.open_file(p[1]) {
            let bytes = file.read_range(0..file.len()).unwrap();
            std::fs::write(p[2], &bytes).unwrap();
            println!(
                "{} bytes written from the partition at {}",
                bytes.len(),
                part.start
            );
            return;
        }
    }
    panic!("not found");
}

/// `FORENSICS_DUMP_LIST=<image.E01>|<file of paths>|<output folder>[|<partition offset>]`:
/// (a line is a path, or `path<TAB>address` for a deleted file) copies each listed file out of the volume (named by its rank and its
/// extension), the paths of `FORENSICS_DUMP` many at a time.
#[test]
#[ignore]
fn real_dump_files_of_an_image() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_DUMP_LIST") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let path = std::path::Path::new(p[0]);
    let mut source: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    if let Some(offset) = p.get(3).and_then(|o| o.parse::<u64>().ok()) {
        source = Arc::new(PartitionViewSource::new(
            source.clone(),
            offset,
            source.len() - offset,
            "p".into(),
        ));
    }
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .expect("a filesystem");
    let paths = std::fs::read_to_string(p[1]).unwrap();
    let mut done = 0;
    for (i, line) in paths.lines().enumerate() {
        // `path`, or `path<TAB>address` for a deleted file (its address is how it is opened).
        let (path, address) = match line.split_once('\t') {
            Some((p, a)) => (p, Some(a)),
            None => (line, None),
        };
        let opened = match address {
            Some(a) => fs.open_entry(path, Some(a)),
            None => fs.open_file(path),
        };
        let Ok(file) = opened else {
            continue;
        };
        let ext = path.rsplit_once('.').map_or("", |(_, e)| e);
        let Ok(bytes) = file.read_range(0..file.len().min(256 << 20)) else {
            continue;
        };
        std::fs::write(
            std::path::Path::new(p[2]).join(format!("{i:04}.{ext}")),
            bytes,
        )
        .unwrap();
        done += 1;
    }
    println!("{done} files copied");
}

/// `FORENSICS_TEXT_DIR=<folder>`: the viewer's indexable text of each file,
/// written beside it as `<name>.ours.txt` (to be compared with another
/// program's).
#[test]
#[ignore]
fn real_text_of_a_folder() {
    let Ok(dir) = std::env::var("FORENSICS_TEXT_DIR") else {
        return;
    };
    let registry = crate::viewer::ViewerRegistry::with_defaults();
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".txt") {
            continue;
        }
        let bytes = std::fs::read(e.path()).unwrap();
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::memory::BytesSource::new(bytes));
        let text = registry
            .indexable_text(&source, &name, 4 << 20)
            .unwrap_or_default();
        std::fs::write(
            std::path::Path::new(&dir).join(format!("{name}.ours.txt")),
            text,
        )
        .unwrap();
    }
}

/// `FORENSICS_NTFS_DELDIR=<image (E01 or virtual disk)>|<partition offset>|<directory>`:
/// what listing a **deleted directory** does before and after the volume's
/// scan, and whether its parent lists it (printed with `--nocapture`).
#[test]
#[ignore]
fn real_deleted_directory_is_listed_and_entered() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_NTFS_DELDIR") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let path = std::path::Path::new(p[0]);
    let image: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    let offset: u64 = p[1].parse().unwrap();
    let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
        image.clone(),
        offset,
        image.len() - offset,
        "p".into(),
    ));
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    let dir = p[2];
    let (parent, name) = dir.rsplit_once('/').unwrap();
    let parent = if parent.is_empty() { "/" } else { parent };
    let show = |when: &str| {
        let live = fs.read_dir(parent).unwrap();
        println!(
            "[{when}] parent lists it live: {}; deleted_children: {:?}",
            live.iter().any(|e| e.name == name),
            fs.deleted_children(parent).map(|d| d
                .iter()
                .filter(|e| e.name == name)
                .map(|e| (e.name.clone(), e.deleted, e.address.clone()))
                .collect::<Vec<_>>())
        );
        match fs.read_dir(dir) {
            Ok(l) => println!("[{when}] read_dir({dir}): {} rows", l.len()),
            Err(e) => println!("[{when}] read_dir({dir}) ERROR: {e}"),
        }
    };
    show("before the scan");
    println!(
        "[before the scan] open_entry by path only: {:?}",
        fs.open_entry(dir, None)
            .map(|s| s.len())
            .map_err(|e| e.to_string())
    );
    let mut found = Vec::new();
    fs.scan_unreachable(&mut |u| {
        found.push(u);
        true
    });
    fs.preload_unreachable(found);
    show("after the scan");
    // Every way a path (with and without the row's address) reaches the
    // directory and a file in it.
    let rows = fs.read_dir(dir).unwrap();
    let file = rows
        .iter()
        .find(|e| !e.is_dir && e.name != "." && e.name != "..");
    let mut targets = vec![(
        dir.to_string(),
        fs.deleted_children(parent)
            .and_then(|d| d.into_iter().find(|e| e.name == name).map(|e| e.address)),
    )];
    if let Some(f) = file {
        targets.push((format!("{dir}/{}", f.name), Some(f.address.clone())));
    }
    for (path, address) in targets {
        for addr in [address.as_deref(), None] {
            let tag = format!("{path} addr={addr:?}");
            println!(
                "  open_entry      {tag}: {:?}",
                fs.open_entry(&path, addr)
                    .map(|s| s.len())
                    .map_err(|e| e.to_string())
            );
            println!(
                "  read_dir_raw    {tag}: {:?}",
                fs.read_dir_raw(&path, addr)
                    .map(|l| l.len())
                    .map_err(|e| e.to_string())
            );
            println!(
                "  extra_metadata  {tag}: {:?}",
                fs.extra_metadata(&path, addr)
                    .map(|l| l.len())
                    .map_err(|e| e.to_string())
            );
            println!(
                "  raw_streams     {tag}: {:?}",
                fs.raw_streams(&path, addr)
                    .map(|l| l.len())
                    .map_err(|e| e.to_string())
            );
        }
    }
}

/// `FORENSICS_DPAPI_SCAN=<image.E01>|<partition offset>`: every DPAPI blob a Chromium
/// `Local State` carried (`"encrypted_key":"RFBBUEkB...`), wherever it is on the volume
/// (deleted files, slack, free space): offset, the master key it names, the blob's length.
#[test]
#[ignore]
fn real_scan_for_local_state_keys() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_DPAPI_SCAN") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let path = std::path::Path::new(p[0]);
    let mut source: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    if let Some(offset) = p.get(1).and_then(|o| o.parse::<u64>().ok()) {
        source = Arc::new(PartitionViewSource::new(
            source.clone(),
            offset,
            source.len() - offset,
            "p".into(),
        ));
    }
    let needle = b"RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6w";
    const CHUNK: u64 = 32 << 20;
    let len = source.len();
    let mut at = 0u64;
    let mut seen: std::collections::BTreeMap<String, Vec<u64>> = Default::default();
    while at < len {
        let end = (at + CHUNK + 1024).min(len);
        let buf = source.read_range(at..end).unwrap_or_default();
        let mut i = 0;
        while let Some(pos) = buf[i..].windows(needle.len()).position(|w| w == needle) {
            let start = i + pos;
            let tail = &buf[start..(start + 700).min(buf.len())];
            let n = tail
                .iter()
                .take_while(|c| {
                    c.is_ascii_alphanumeric() || **c == b'+' || **c == b'/' || **c == b'='
                })
                .count();
            if at + (start as u64) < at + CHUNK || at + CHUNK >= len {
                seen.entry(String::from_utf8_lossy(&tail[..n]).into_owned())
                    .or_default()
                    .push(at + start as u64);
            }
            i = start + needle.len();
        }
        at += CHUNK;
    }
    for (blob, offsets) in &seen {
        use base64::Engine;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(blob)
            .unwrap_or_default();
        let guid = raw.get(5 + 24..5 + 40).map(|g| {
            format!(
                "{:08x}-{:04x}-{:04x}-{}-{}",
                u32::from_le_bytes(g[0..4].try_into().unwrap()),
                u16::from_le_bytes(g[4..6].try_into().unwrap()),
                u16::from_le_bytes(g[6..8].try_into().unwrap()),
                g[8..10]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                g[10..16]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        });
        println!(
            "KEY {} chars {:?} master {guid:?} at {:?}",
            blob.len(),
            &blob[blob.len().saturating_sub(12)..],
            &offsets[..offsets.len().min(6)]
        );
    }
    println!("{} distinct blobs", seen.len());
}

#[test]
fn an_image_cut_before_upcase_still_gets_a_case_table() {
    use crate::datasource::memory::BytesSource;
    use std::io::Read;
    let table = default_upcase_table();
    assert_eq!(table.len(), UPCASE_BYTES);
    let upper = |c: char| {
        let at = 2 * (c as usize);
        u16::from_le_bytes([table[at], table[at + 1]])
    };
    assert_eq!(upper('a'), u16::from(b'A'));
    assert_eq!(upper('é'), 'É' as u16);
    // Two units of upper case (`SS`), and a lone surrogate, stay as they are.
    assert_eq!(upper('ß'), 'ß' as u16);
    assert_eq!(table[2 * 0xD800], 0x00);
    assert_eq!(table[2 * 0xD800 + 1], 0xD8);

    // The whole-table read past the end of the source is answered; any other is not.
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![0u8; 10]));
    let mut cursor = DataSourceCursor::owned(source);
    cursor.pos = 1 << 20;
    let mut fallback = UpcaseFallback(&mut cursor);
    let mut small = [0u8; 16];
    assert_eq!(fallback.read(&mut small).unwrap(), 0);
    let mut whole = vec![0u8; UPCASE_BYTES];
    assert_eq!(fallback.read(&mut whole).unwrap(), UPCASE_BYTES);
    assert_eq!(whole, table);
}

/// A real folder of the root named `[orphans]` (`testdata/
/// ntfs_orphans_name.img.gz`, made by `mkntfs`/`ntfs-3g`): it keeps its path
/// and its content; the orphans folder takes `[orphans] (2)`, still told by
/// its address, and opens as the orphans do.
#[test]
fn a_real_orphans_folder_keeps_its_path() {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../../testdata/ntfs_orphans_name.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("o.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let fs = NtfsParser.mount(source).unwrap();
    assert_eq!(fs.orphans_folder().as_deref(), Some("[orphans] (2)"));
    let root = fs.read_dir("/").unwrap();
    let real = root.iter().find(|e| e.name == "[orphans]").unwrap();
    assert!(real.is_dir && !real.virtual_file && real.address.starts_with("ntfs:"));
    let bucket = root.iter().find(|e| e.name == "[orphans] (2)").unwrap();
    assert!(bucket.virtual_file);
    assert_eq!(bucket.address, ORPHANS_FOLDER_ADDRESS);
    let mine = fs.read_dir("/[orphans]").unwrap();
    assert!(mine.iter().any(|e| e.name == "mine.txt"), "{mine:?}");
    let file = fs.open_file("/[orphans]/mine.txt").unwrap();
    assert_eq!(file.read_range(0..file.len()).unwrap(), b"real\n");
    // The orphans folder lists (the scan) and opens empty, as before.
    assert!(fs.read_dir("/[orphans] (2)").is_ok());
    assert_eq!(fs.open_file("/[orphans] (2)").unwrap().len(), 0);
    // Through the wrapper every mounted volume has, the same.
    let wrapped = crate::filesystem::container::ContainerFs::wrap(
        NtfsParser
            .mount(Arc::new(FileDataSource::open(&path).unwrap()))
            .unwrap(),
    );
    assert_eq!(wrapped.orphans_folder().as_deref(), Some("[orphans] (2)"));
    assert!(wrapped
        .read_dir("/[orphans]")
        .unwrap()
        .iter()
        .any(|e| e.name == "mine.txt"));
}

/// Files a Windows 11 user encrypted with EFS (`testdata/ntfs_efs.img.gz`:
/// the volume, the user's key folders copied into it, password
/// `motdepasse`): encrypted without the password, the plain file with it --
/// one sector and several, the last one past the file's size.
#[test]
fn efs_files_read_decrypted_with_a_password_of_the_case() {
    use std::io::Read as _;
    let _guard = crate::crypto::document_passwords::test_guard();
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../../testdata/ntfs_efs.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("efs.img");
    std::fs::write(&path, &bytes).unwrap();
    let fs = NtfsParser
        .mount(Arc::new(FileDataSource::open(&path).unwrap()))
        .unwrap();
    let read = |p: &str| {
        let f = fs.open_file(p).unwrap();
        f.read_range(0..f.len()).unwrap()
    };
    crate::crypto::document_passwords::set(Vec::new());
    let short = b"Le rapport confidentiel de la preuve, chiffre par EFS.\r\n";
    assert_ne!(read("/Secret/rapport.txt"), short);
    crate::crypto::document_passwords::set(vec!["autre".into(), "motdepasse".into()]);
    assert_eq!(read("/Secret/rapport.txt"), short);
    let long = read("/Secret/long.txt");
    assert_eq!(long.len(), 6372);
    let text = String::from_utf8(long).unwrap();
    assert!(text.starts_with("Ligne 1 du second rapport, sur plusieurs secteurs.\r\n"));
    assert!(text.ends_with("Ligne 120 du second rapport, sur plusieurs secteurs.\r\n"));
    // Read in the middle, across a sector's end.
    let f = fs.open_file("/Secret/long.txt").unwrap();
    assert_eq!(f.read_range(500..530).unwrap(), text.as_bytes()[500..530]);
    // The user's key in the case's certificates (an exported `.pfx`): no password needed.
    let ntfs = super::mount_ntfs(Arc::new(FileDataSource::open(&path).unwrap())).unwrap();
    let key = super::efs::find_keys(&ntfs, &["motdepasse".into()]).remove(0);
    crate::crypto::document_passwords::set(Vec::new());
    crate::crypto::case_keys::set(vec![crate::crypto::case_keys::of(key.clone())]);
    let fs = NtfsParser
        .mount(Arc::new(FileDataSource::open(&path).unwrap()))
        .unwrap();
    let f = fs.open_file("/Secret/rapport.txt").unwrap();
    assert_eq!(f.read_range(0..f.len()).unwrap(), short);
    crate::crypto::case_keys::set(Vec::new());
}
