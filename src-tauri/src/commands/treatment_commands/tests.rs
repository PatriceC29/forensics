use super::extraction::ExtractionSource;
use super::windows::WindowsOutcome;
use super::*;
use forensics_core::datasource::file_source::FileDataSource;
use forensics_core::datasource::DataSource;
use forensics_core::filesystem::FileSystemRegistry;

/// The case as a run's start is lent it.
fn lent(case: &Case) -> impl Fn(parts::Part) -> Result<(), CaseError> + '_ {
    parts::in_hand(case.connection())
}

/// The hashing treatment on a real NTFS image: a file reopened by its
/// address alone gets every requested digest, in the requested order,
/// each the digest of its real content; an address that can't be read
/// gives an error, never a digest.
/// Extraction on a real NTFS image: a file copied byte for byte under
/// the selected folder's own name, dated as recorded, its digest in the
/// report; the report written next to it.
#[test]
fn extraction_copies_a_file_with_its_tree_times_and_digest() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/forensics-core/testdata/ntfs_basic.img"
    );
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path.as_ref()).unwrap());
    let fs = FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .unwrap();
    let entry = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "1000-bytes-file")
        .unwrap();
    let dest = std::env::temp_dir().join(format!("forensics-extraction-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::create_dir_all(&dest).unwrap();
    let treatment = Extraction {
        destination: dest.clone(),
        archive: None,
        per_source_folder: false,
        source_folders: Default::default(),
        layout: export::Layout::FromSelection,
        include_deleted: true,
        include_elements: true,
        french: true,
        algorithms: vec![hash::algorithm("SHA-256").unwrap()],
        selection: Some(vec!["dir-address".into()]),
        report: export::ReservedReport::create(dest.join("rapport.csv")).unwrap(),
        files: Default::default(),
        sources: Default::default(),
        rows: Default::default(),
    };
    // As `prepare` would have it: the file sits in a selected folder
    // "/evidence", dated 2020-01-02 03:04:05 UTC.
    let meta = file_refs::ExtractionMeta {
        path: "/evidence/1000-bytes-file".into(),
        modified: Some("2020-01-02 03:04:05".into()),
        time_basis: Some("utc".into()),
        ..Default::default()
    };
    treatment.files.lock().unwrap().insert(1, (7, meta.clone()));
    treatment.sources.lock().unwrap().insert(
        7,
        Arc::new(ExtractionSource {
            name: "NTFS".into(),
            plan: export::Plan::new(
                dest.clone(),
                export::Layout::FromSelection,
                vec!["/evidence".into()],
                Default::default(),
            ),
            dirs: vec![file_refs::ExtractionMeta {
                path: "/evidence".into(),
                ..Default::default()
            }],
            basis: std::sync::OnceLock::new(),
        }),
    );
    let file = FileForTreatment {
        id: 1,
        address: entry.address.clone(),
        name: entry.name.clone(),
        path: "/evidence/1000-bytes-file".into(),
        size: entry.logical_size,
        symlink: false,
        bomb: false,
    };
    let mut buf = vec![0u8; 64];
    let row = treatment.process(
        fs.as_ref(),
        &file,
        &mut buf,
        &CancellationToken::new(),
        &mut |_| {},
    );
    assert_eq!(row.status, "exported");
    let out = dest.join("evidence/1000-bytes-file");
    let content = fs
        .open_entry(BY_ADDRESS_ONLY, Some(&entry.address))
        .unwrap()
        .read_range(0..1000)
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), content);
    let want = export::parse_time("2020-01-02 03:04:05", TimeBasis::Utc).unwrap();
    assert_eq!(std::fs::metadata(&out).unwrap().modified().unwrap(), want);
    treatment.finished_report_only();
    let report = std::fs::read_to_string(dest.join("rapport.csv")).unwrap();
    assert!(
        report.contains("evidence/1000-bytes-file") && report.contains(&row.digests[0].1),
        "{report}"
    );

    // The same into a ZIP: one entry with the folder layout, readable.
    let zip_path = dest.join("out.zip");
    treatment.rows.lock().unwrap().clear();
    let zipped = Extraction {
        destination: zip_path.clone(),
        archive: Some(ExtractionArchive::new(
            zip_path.clone(),
            export::ArchiveKind::Zip,
        )),
        source_folders: Default::default(),
        report: export::ReservedReport::create(dest.join("rapport-zip.csv")).unwrap(),
        files: std::sync::Mutex::new([(1, (7, meta))].into()),
        sources: Default::default(),
        rows: Default::default(),
        algorithms: vec![hash::algorithm("SHA-256").unwrap()],
        selection: treatment.selection.clone(),
        ..treatment
    };
    zipped.sources.lock().unwrap().insert(
        7,
        Arc::new(ExtractionSource {
            name: "NTFS".into(),
            plan: export::Plan::new(
                std::path::PathBuf::new(),
                export::Layout::FromSelection,
                vec!["/evidence".into()],
                Default::default(),
            ),
            dirs: Vec::new(),
            basis: std::sync::OnceLock::new(),
        }),
    );
    let row = zipped.process(
        fs.as_ref(),
        &file,
        &mut buf,
        &CancellationToken::new(),
        &mut |_| {},
    );
    assert_eq!(
        (row.status.as_str(), row.exported.as_str()),
        ("exported", "evidence/1000-bytes-file")
    );
    zipped.finished_report_only();
    let (output, failure) = zipped.conclude();
    assert_eq!(
        output.as_deref(),
        Some(dest.join("rapport-zip.csv").to_string_lossy().as_ref())
    );
    assert_eq!(failure, None);
    let archive: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&zip_path).unwrap());
    let read = forensics_core::filesystem::archive::open_volume(archive)
        .unwrap()
        .unwrap();
    let back = read
        .open_entry("/evidence/1000-bytes-file", None)
        .unwrap()
        .read_range(0..1000)
        .unwrap();
    assert_eq!(back, content);
    let _ = std::fs::remove_dir_all(&dest);
}

#[test]
fn file_hashing_digests_a_file_reopened_by_address() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/forensics-core/testdata/ntfs_basic.img"
    );
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path.as_ref()).unwrap());
    let fs = FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .unwrap();
    let entry = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "1000-bytes-file")
        .unwrap();
    let file = FileForTreatment {
        id: 1,
        address: entry.address.clone(),
        name: entry.name.clone(),
        path: format!("/{}", entry.name),
        size: entry.logical_size,
        symlink: false,
        bomb: false,
    };
    let treatment = FileHashing {
        max_size: None,
        algorithms: vec![
            hash::algorithm("SHA-256").unwrap(),
            hash::algorithm("MD5").unwrap(),
        ],
        free_space: false,
    };
    let mut buf = vec![0u8; 64];
    let cancel = CancellationToken::new();
    let mut read = 0u64;
    let digests = treatment
        .process(fs.as_ref(), &file, &mut buf, &cancel, &mut |n| read += n)
        .unwrap();
    assert_eq!(read, 1000, "every byte reported as it's read");

    let content = fs
        .open_entry(BY_ADDRESS_ONLY, Some(&entry.address))
        .unwrap()
        .read_range(0..1000)
        .unwrap();
    let expected = |name: &str| {
        let mut h = hash::algorithm(name).unwrap().new_hasher();
        h.update(&content);
        h.finalize_hex()
    };
    assert_eq!(
        digests,
        vec![
            ("SHA-256".to_string(), expected("SHA-256")),
            ("MD5".to_string(), expected("MD5")),
        ]
    );
    assert_eq!(treatment.weight(&file), 1000);

    let gone = FileForTreatment {
        address: "ntfs:fffffff-1".into(),
        ..file
    };
    assert!(treatment
        .process(fs.as_ref(), &gone, &mut buf, &cancel, &mut |_| {})
        .is_err());

    // The "Free space" virtual file hashes like any file.
    let free = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "Free space")
        .unwrap();
    let free_file = FileForTreatment {
        id: 2,
        address: free.address.clone(),
        name: free.name.clone(),
        path: "/Free space".into(),
        size: free.logical_size,
        symlink: false,
        bomb: false,
    };
    let mut read = 0u64;
    let digests = treatment
        .process(fs.as_ref(), &free_file, &mut buf, &cancel, &mut |n| {
            read += n
        })
        .unwrap();
    assert_eq!(digests.len(), 2);
    assert_eq!(read, free.logical_size);
}

/// "Artefacts Windows" picks the files by path out of the case's file
/// table (only those feeding a selected artefact), and a run replaces
/// its kinds' rows for the source -- leaving another kind alone.
#[test]
fn windows_artifacts_pick_their_files_and_replace_their_rows() {
    use forensics_core::case::windows_artifacts::{self, NewArtifact};
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "WIN-ART",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let volume = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let file = |path: &str| file_refs::NewFile {
        address: format!("a:{path}"),
        name: path.rsplit('/').next().unwrap().into(),
        path: path.into(),
        ..Default::default()
    };
    let ids = file_refs::upsert_files(
        conn,
        volume,
        None,
        &[
            file("/Windows/Prefetch/NOTEPAD.EXE-AAAA.pf"),
            file("/Windows/System32/Tasks/Updater"),
            file("/Users/a/Documents/notes.txt"),
            file("/Windows/Prefetch/Layout.ini"),
        ],
    )
    .unwrap();
    let only = |kinds: Vec<&'static str>| {
        WindowsArtifacts {
            kinds,
            ..Default::default()
        }
        .only(&lent(&case), volume)
        .unwrap()
        .unwrap()
    };
    assert_eq!(only(vec!["prefetch"]), [ids[0]].into());
    assert_eq!(only(vec!["scheduled_tasks"]), [ids[1]].into());
    assert_eq!(
        only(vec!["prefetch", "scheduled_tasks"]),
        [ids[0], ids[1]].into()
    );

    let row = |kind: &str, title: &str| NewArtifact {
        kind: kind.into(),
        title: Some(title.into()),
        ..Default::default()
    };
    let both = WindowsArtifacts {
        kinds: vec!["prefetch", "scheduled_tasks"],
        ..Default::default()
    };
    for (id, kind, title) in [
        (ids[0], "prefetch", "old"),
        (ids[1], "scheduled_tasks", "task"),
    ] {
        both.store(&case, id, &WindowsOutcome::Rows(vec![row(kind, title)]))
            .unwrap();
    }
    // A second run for prefetch only: its rows are replaced, the task's kept.
    let prefetch_only = WindowsArtifacts {
        kinds: vec!["prefetch"],
        ..Default::default()
    };
    prefetch_only.prepare(&lent(&case), volume).unwrap();
    prefetch_only
        .store(
            &case,
            ids[0],
            &WindowsOutcome::Rows(vec![row("prefetch", "new")]),
        )
        .unwrap();
    let titles = |kind: &str| -> Vec<String> {
        windows_artifacts::list(conn, kind, None)
            .unwrap()
            .into_iter()
            .filter_map(|r| r.title)
            .collect()
    };
    assert_eq!(titles("prefetch"), ["new"]);
    assert_eq!(titles("scheduled_tasks"), ["task"]);
}

/// "Navigateurs web" asked to include its files' elements takes the files that
/// carry some -- with no artefact chosen, only them -- and leaves those whose
/// elements the case already has: a second run is the complement of a first.
#[test]
fn browsers_include_their_files_elements_once() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "BROWSERS",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let volume = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let file = |path: &str| file_refs::NewFile {
        address: format!("a:{path}"),
        name: path.rsplit('/').next().unwrap().into(),
        path: path.into(),
        ..Default::default()
    };
    let chrome = "/Users/u/AppData/Local/Google/Chrome/User Data/Default";
    let ids = file_refs::upsert_files(
        conn,
        volume,
        None,
        &[
            file(&format!("{chrome}/Local Storage/leveldb/CURRENT")),
            file(&format!("{chrome}/Local Storage/leveldb/000003.ldb")),
            file(&format!("{chrome}/Cache/Cache_Data/0123456789abcdef_0")),
            file("/Users/u/Documents/notes.txt"),
        ],
    )
    .unwrap();
    let run = |kinds: Vec<&'static str>, embed: bool| {
        let t = WindowsArtifacts {
            kinds,
            family: windows::Family::Browsers,
            embed,
            ..Default::default()
        };
        t.prepare(&lent(&case), volume).unwrap();
        let only = t.only(&lent(&case), volume).unwrap().unwrap();
        (t, only)
    };
    // The tables alone: their own files.
    let (_, only) = run(vec!["browsers.local_storage"], false);
    assert_eq!(only, [ids[0]].into());
    // The elements alone: the files that carry some.
    let (t, only) = run(vec![], true);
    assert_eq!(only, [ids[1], ids[2]].into());
    assert!(t.adds_rows());
    // The storage file's element is written under it...
    let element = file_refs::NewFile {
        address: format!("a:{chrome}/Local Storage/leveldb/000003.ldb!emb:0"),
        name: "logo.png".into(),
        path: format!("{chrome}/Local Storage/leveldb/000003.ldb/logo.png"),
        ..Default::default()
    };
    t.store(
        &case,
        ids[1],
        &WindowsOutcome::WithElements(Vec::new(), ArchiveOutcome::Included(vec![(None, element)])),
    )
    .unwrap();
    // ... and a second run leaves that file alone.
    let (_, only) = run(vec![], true);
    assert_eq!(only, [ids[2]].into());
    let (_, only) = run(vec!["browsers.local_storage"], true);
    assert_eq!(only, [ids[0], ids[2]].into());
}

/// Hashing digests what a file *reads as*: the WOF fixture holds one
/// content compressed by Windows four different ways (XPRESS 4/8/16K,
/// LZX) -- all four must give the same digest, and no digest for an
/// empty file.
#[test]
fn file_hashing_digests_decompressed_content() {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(
        &include_bytes!("../../../../crates/forensics-core/testdata/ntfs_wof.vhd.gz")[..],
    )
    .read_to_end(&mut bytes)
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wof.vhd");
    std::fs::write(&path, &bytes).unwrap();
    let disk: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let (_, parts) = forensics_core::partition::PartitionSchemeRegistry::with_defaults()
        .identify(disk.as_ref())
        .unwrap()
        .unwrap();
    let volume: Arc<dyn DataSource> = Arc::new(
        forensics_core::datasource::partition_view::PartitionViewSource::new(
            disk,
            parts[0].start,
            parts[0].size,
            "wof".into(),
        ),
    );
    let fs = FileSystemRegistry::with_defaults()
        .mount(volume)
        .unwrap()
        .unwrap();
    let treatment = FileHashing {
        max_size: None,
        algorithms: vec![hash::algorithm("SHA-1").unwrap()],
        free_space: false,
    };
    let entries = fs.read_dir("/").unwrap();
    let digest = |name: &str| {
        let e = entries.iter().find(|e| e.name == name).unwrap();
        let file = FileForTreatment {
            id: 1,
            address: e.address.clone(),
            name: e.name.clone(),
            path: format!("/{name}"),
            size: e.logical_size,
            symlink: false,
            bomb: false,
        };
        treatment
            .process(
                fs.as_ref(),
                &file,
                &mut vec![0u8; 4096],
                &CancellationToken::new(),
                &mut |_| {},
            )
            .unwrap()
    };
    let first = digest("xpress4k.bin");
    assert_eq!(first.len(), 1);
    for name in ["xpress8k.bin", "xpress16k.bin", "lzx.bin"] {
        assert_eq!(digest(name), first, "{name}");
    }
    // Not the digest of the zero-filled placeholder the $DATA holds.
    let zeros = {
        let e = entries.iter().find(|e| e.name == "lzx.bin").unwrap();
        let mut h = hash::algorithm("SHA-1").unwrap().new_hasher();
        h.update(&vec![0u8; e.logical_size as usize]);
        h.finalize_hex()
    };
    assert_ne!(first[0].1, zeros);
}

/// The files of a sequentially-decoded archive (a RAR, a `.tar.gz`'s
/// members) are one unit, in archive order; everything else stays one
/// file per unit, in its original order, ahead of them.
#[test]
fn work_units_keep_a_sequential_archive_together_and_in_order() {
    let file = |id: i64, address: &str| FileForTreatment {
        id,
        address: address.into(),
        name: String::new(),
        path: String::new(),
        size: 1,
        symlink: false,
        bomb: false,
    };
    let mut files = vec![
        file(1, "ntfs:9-1!rar:10"),
        file(2, "ntfs:5-1"),
        file(3, "ntfs:9-1!rar:2"),
        file(4, "ntfs:7-1!zip:3"),
        file(5, "ntfs:8-1!gz:0!tar:7"),
        file(6, "ntfs:8-1!gz:0!tar:1"),
        file(7, "ntfs:6-1"),
    ];
    let units = work_units(&mut files);
    let ids: Vec<i64> = files.iter().map(|f| f.id).collect();
    assert_eq!(ids, [2, 4, 7, 6, 5, 3, 1]);
    assert_eq!(units, [0..1, 1..2, 2..3, 3..5, 5..7]);
}

/// A `.tar.gz` inside a CAB is read through the CAB's decoder: its
/// members stay in the CAB's unit, right after the file that holds them.
#[test]
fn work_units_keep_what_is_nested_in_a_sequential_archive_with_it() {
    let file = |id: i64, address: &str| FileForTreatment {
        id,
        address: address.into(),
        name: String::new(),
        path: String::new(),
        size: 1,
        symlink: false,
        bomb: false,
    };
    let mut files = vec![
        file(1, "ntfs:9!cab:5!gz:0!tar:2"),
        file(2, "ntfs:9!cab:5"),
        file(3, "ntfs:9!cab:6"),
        file(4, "ntfs:9!cab:5!gz:0!tar:1"),
        file(5, "ntfs:9!cab:3"),
    ];
    let units = work_units(&mut files);
    let ids: Vec<i64> = files.iter().map(|f| f.id).collect();
    assert_eq!(ids, [5, 2, 4, 1, 3]);
    assert_eq!(units, std::slice::from_ref(&(0..5)));
}

/// A `.tar` member: its ustar header and its content, padded to 512.
fn tar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = h.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(data).unwrap();
    gz.finish().unwrap()
}

/// `tar` gzipped, listed by archive inclusion: its rows, and how many times
/// the `.tar.gz` was read beyond opening it (which measures its content).
fn list_tar_gz(tar: &[u8]) -> (Vec<(Option<usize>, file_refs::NewFile)>, f64) {
    let tgz = gzip(tar);
    let read = Arc::new(AtomicU64::new(0));
    let source: Arc<dyn DataSource> = Arc::new(CountingSource::new(
        Arc::new(forensics_core::datasource::memory::BytesSource::new(
            tgz.clone(),
        )),
        read.clone(),
    ));
    let fs = forensics_core::filesystem::archive::open(source, Some("x.tar.gz"))
        .unwrap()
        .unwrap();
    let opened = read.load(Ordering::Relaxed);
    let mut rows = Vec::new();
    archive_rows(
        fs.as_ref(),
        "x:1",
        "/x.tar.gz",
        None,
        0,
        &CancellationToken::new(),
        &mut rows,
    );
    let passes = (read.load(Ordering::Relaxed) - opened) as f64 / tgz.len() as f64;
    (rows, passes)
}

/// `n` bytes that don't compress.
fn noise(n: usize) -> Vec<u8> {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    (0..n)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

/// Archives inside a `.tar.gz`, the last in folder order first in the
/// stream (as a WSL package's `install.tar`): opened in the stream's
/// order, the `.tar.gz` is decoded about three times -- listed, read
/// forward, the big archives again -- not once more per archive. Each sits behind 5 MB that don't compress,
/// past what the stream keeps of its last bytes; three are bigger than that.
#[test]
fn archives_in_a_tar_gz_are_opened_in_the_streams_order() {
    let gap = noise(5 << 20);
    let dirs = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
    let mut tar = Vec::new();
    for d in dirs {
        tar.extend(tar_member(&format!("{d}/{d}.txt.gz"), &gzip(d.as_bytes())));
        tar.extend(tar_member(&format!("{d}/noise.bin"), &gap));
    }
    for d in ["m", "n", "o"] {
        tar.extend(tar_member(&format!("{d}/{d}.bin.gz"), &gzip(&gap)));
    }
    tar.extend([0u8; 1024]);
    let (rows, passes) = list_tar_gz(&tar);
    for d in dirs {
        let p = format!("/x.tar.gz/x.tar/{d}/{d}.txt.gz/{d}.txt");
        assert!(rows.iter().any(|(_, f)| f.path == p), "{p}");
    }
    assert!(rows
        .iter()
        .any(|(_, f)| f.path == "/x.tar.gz/x.tar/o/o.bin.gz/o.bin"));
    // 2.8 (the big ones are read again); in folder order 9.1, growing
    // with their count.
    assert!(passes < 3.5, "{passes:.1} passes over the .tar.gz");
}

/// Archive inclusion lists an archive's whole tree, nested archives
/// included, with addresses composed from the archive file's own (so
/// the other treatments reopen each one) and paths under its path.
#[test]
fn archive_rows_list_nested_archives_with_composed_addresses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/forensics-core/testdata/zip_sample.zip"
    );
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path.as_ref()).unwrap());
    let fs = forensics_core::filesystem::archive::open(source, Some("sample.zip"))
        .unwrap()
        .unwrap();
    let mut rows = Vec::new();
    // The element counter of the progress window follows the rows.
    let items = Arc::new(AtomicU64::new(0));
    set_items_counter(Some(items.clone()));
    archive_rows(
        fs.as_ref(),
        "x:7",
        "/dl/sample.zip",
        None,
        0,
        &CancellationToken::new(),
        &mut rows,
    );
    assert_eq!(items.load(Ordering::Relaxed), rows.len() as u64);
    let find = |p: &str| {
        rows.iter()
            .position(|(_, f)| f.path == p)
            .unwrap_or_else(|| panic!("{p}"))
    };
    let docs = find("/dl/sample.zip/docs");
    let big = find("/dl/sample.zip/docs/big.txt");
    assert_eq!(rows[big].0, Some(docs));
    assert!(
        rows[big].1.address.starts_with("x:7!zip:"),
        "{}",
        rows[big].1.address
    );
    assert_eq!(rows[find("/dl/sample.zip/stored.txt")].0, None);
    // The ZIP inside, followed: its file under the inner archive's row.
    let inner = find("/dl/sample.zip/inner.zip");
    let txt = find("/dl/sample.zip/inner.zip/inner.txt");
    assert_eq!(rows[txt].0, Some(inner));
    assert_eq!(rows[txt].1.address.matches('!').count(), 2);

    // Stored: every row under its own parent, and the archive and the
    // one nested in it read back as included, with their own counts.
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "ARCHIVE-STORE",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let volume = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let zip = file_refs::upsert_files(
        conn,
        volume,
        None,
        &[file_refs::NewFile {
            address: "x:7".into(),
            name: "sample.zip".into(),
            path: "/dl/sample.zip".into(),
            ..Default::default()
        }],
    )
    .unwrap()[0];
    let top = rows.iter().filter(|(p, _)| p.is_none()).count() as u32;
    let in_inner = rows.iter().filter(|(p, _)| *p == Some(inner)).count() as u32;
    let inner_address = rows[inner].1.address.clone();
    ArchiveInclusion::default()
        .store(&case, zip, &ArchiveOutcome::Included(rows))
        .unwrap();
    let included = file_refs::included_archives(conn, volume).unwrap();
    assert_eq!(included.get("x:7").map(|i| i.archive), Some(top));
    assert_eq!(
        included.get(&inner_address).map(|i| i.archive),
        Some(in_inner)
    );
    let parent_of = |path: &str| -> String {
        conn.query_row(
            "SELECT p.path FROM file_ref c JOIN file_ref p ON p.id = c.parent_file_id
             WHERE c.path = ?1",
            [path],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(
        parent_of("/dl/sample.zip/docs/big.txt"),
        "/dl/sample.zip/docs"
    );
    assert_eq!(
        parent_of("/dl/sample.zip/inner.zip/inner.txt"),
        "/dl/sample.zip/inner.zip"
    );
}

/// A Windows Search index read by the embedded-files treatment is filed
/// by the index's own row (what a thumbnail's metadata looks up, and what
/// a later run skips), and reading it again replaces its rows.
#[test]
fn a_search_index_gives_the_originals_of_thumbnails() {
    use forensics_core::windows_search::IndexedItem;
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "SEARCH-INDEX",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let volume = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let index = file_refs::upsert_files(
        conn,
        volume,
        None,
        &[file_refs::NewFile {
            address: "ntfs:5".into(),
            name: "Windows.db".into(),
            path: "/ProgramData/Search/Windows.db".into(),
            ..Default::default()
        }],
    )
    .unwrap()[0];
    let item = |id: &str, path: &str| IndexedItem {
        cache_id: id.into(),
        path: Some(path.into()),
        modified: Some("2026-03-01 08:00:00".into()),
        ..Default::default()
    };
    assert!(!EmbeddedInclusion::default()
        .done(&lent(&case), volume)
        .unwrap()
        .contains(&index));
    EmbeddedInclusion::default()
        .store(
            &case,
            index,
            &ArchiveOutcome::SearchIndex(vec![item("fedcba9876543210", "C:/Users/a/x.jpg")]),
        )
        .unwrap();
    assert!(EmbeddedInclusion::default()
        .done(&lent(&case), volume)
        .unwrap()
        .contains(&index));
    let found = thumbnail_origins::lookup(conn, "FEDCBA9876543210").unwrap();
    assert_eq!(found[0].path.as_deref(), Some("C:/Users/a/x.jpg"));
    assert_eq!(found[0].modified.as_deref(), Some("2026-03-01 08:00:00"));
    // The archive-inclusion's "done" is untouched by it.
    assert!(!ArchiveInclusion::default()
        .done(&lent(&case), volume)
        .unwrap()
        .contains(&index));
    // A purge of the volume removes the rows with the index.
    forensics_core::case::reset::purge(&parts::in_hand(conn), &[volume]).unwrap();
    assert!(thumbnail_origins::lookup(conn, "fedcba9876543210")
        .unwrap()
        .is_empty());
}

/// A comparison keeps every base a file is in (with its category and
/// the digest that matched), only visits files with a usable digest,
/// and starts each source from nothing.
#[test]
fn hash_comparison_records_every_matching_base() {
    use forensics_core::hashdb::{self, Category, HashDb};
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "HASH-COMPARE",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let volume = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let file = |a: &str| file_refs::NewFile {
        address: a.into(),
        name: a.into(),
        path: format!("/{a}"),
        ..Default::default()
    };
    let ids =
        file_refs::upsert_files(conn, volume, None, &[file("a"), file("b"), file("c")]).unwrap();
    let sha1_a = "356a192b7913b04c54574d18c28d46e6395428ab";
    let sha1_b = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    file_hashes::store_hash(conn, ids[0], "SHA-1", sha1_a).unwrap();
    file_hashes::store_hash(conn, ids[1], "SHA-1", sha1_b).unwrap();

    let bases_dir = dir.path().join("bases");
    let algos = vec!["SHA-1".to_string()];
    let nsrl = hashdb::create(&bases_dir, "NSRL", &algos, Category::Irrelevant).unwrap();
    let win = hashdb::create(&bases_dir, "Windows 11", &algos, Category::Notable).unwrap();
    let mut db = HashDb::open(&bases_dir, &nsrl.id).unwrap();
    db.add(&[sha1_a]).unwrap();
    db.add(&[sha1_b]).unwrap();
    let mut db = HashDb::open(&bases_dir, &win.id).unwrap();
    db.add(&[sha1_a]).unwrap();

    let compare = HashComparison {
        bases: [&nsrl.id, &win.id]
            .iter()
            .map(|id| HashDb::open(&bases_dir, id).unwrap())
            .collect(),
        algorithms: algos,
        _busy: None,
    };
    compare.prepare(&lent(&case), volume).unwrap();
    let only = compare.only(&lent(&case), volume).unwrap().unwrap();
    assert_eq!(only, [ids[0], ids[1]].into(), "c has no digest");
    for &id in &only {
        compare.store(&case, id, &()).unwrap();
    }
    let found = hash_matches::matches_for_addresses(conn, volume, &["a", "b", "c"]).unwrap();
    let a: Vec<(&str, &str)> = found["a"]
        .iter()
        .map(|m| (m.base_name.as_str(), m.category.as_str()))
        .collect();
    assert_eq!(a, [("NSRL", "irrelevant"), ("Windows 11", "notable")]);
    assert_eq!(found["b"].len(), 1);
    assert!(!found.contains_key("c"));
    let digest: String = conn
        .query_row(
            "SELECT digest FROM file_hash_match WHERE file_id = ?1 LIMIT 1",
            [ids[0]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(digest, sha1_a);

    // A new comparison (with Windows 11 only) replaces the results.
    let again = HashComparison {
        bases: vec![HashDb::open(&bases_dir, &win.id).unwrap()],
        algorithms: vec!["SHA-1".into()],
        _busy: None,
    };
    again.prepare(&lent(&case), volume).unwrap();
    for &id in &only {
        again.store(&case, id, &()).unwrap();
    }
    let found = hash_matches::matches_for_addresses(conn, volume, &["a", "b"]).unwrap();
    assert_eq!(found["a"].len(), 1);
    assert!(!found.contains_key("b"));
}

/// A deterministic "photograph": soft blobs of random colours over a textured
/// ground, `seed` choosing which.
fn scene(seed: u64, w: u32, h: u32) -> image::RgbaImage {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 11) as f32 / (1u64 << 53) as f32
    };
    let blobs: Vec<(f32, f32, f32, [f32; 3])> = (0..9)
        .map(|_| {
            (
                next(),
                next(),
                0.08 + next() * 0.25,
                [next() * 255.0, next() * 255.0, next() * 255.0],
            )
        })
        .collect();
    let ground = [next() * 255.0, next() * 255.0, next() * 255.0];
    let waves: Vec<(f32, f32, f32)> = (0..4)
        .map(|_| {
            (
                3.0 + next() * 14.0,
                3.0 + next() * 14.0,
                next() * std::f32::consts::TAU,
            )
        })
        .collect();
    image::RgbaImage::from_fn(w, h, |x, y| {
        let (u, v) = (x as f32 / w as f32, y as f32 / h as f32);
        let t: f32 = waves
            .iter()
            .map(|(fx, fy, p)| (fx * u + fy * v + p).sin() * 9.0)
            .sum();
        let mut c = [ground[0] + t, ground[1] + t, ground[2] + t];
        for (bx, by, r, col) in &blobs {
            let d = ((u - bx).powi(2) + (v - by).powi(2)).sqrt();
            let k = (1.0 - d / r).clamp(0.0, 1.0);
            for i in 0..3 {
                c[i] = c[i] * (1.0 - k) + col[i] * k;
            }
        }
        image::Rgba([
            c[0].clamp(0.0, 255.0) as u8,
            c[1].clamp(0.0, 255.0) as u8,
            c[2].clamp(0.0, 255.0) as u8,
            255,
        ])
    })
}

fn png_bytes(img: &image::RgbaImage) -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

/// Perceptual hashing then comparison, end to end: pictures hashed through
/// the viewers (a copy at half size and a turned one included), the files that
/// are no picture or too small recorded as having none, a rerun with the same
/// settings skipping them, then a base of one picture's hash finds that
/// picture, its resized copy and its turned copy (by the orientation that
/// matched) and nothing else -- beside an exact match the comparison leaves
/// alone.
#[test]
fn perceptual_hashing_and_comparison_find_copies_of_a_picture() {
    use forensics_core::case::perceptual as stored;
    use forensics_core::hashdb::{self, Category, HashDb};
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "PERCEPTUAL",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let volume = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let original = scene(31, 640, 480);
    let pictures: Vec<(&str, Vec<u8>)> = vec![
        ("a.png", png_bytes(&original)),
        (
            "b.png",
            png_bytes(&image::imageops::resize(
                &original,
                320,
                240,
                image::imageops::FilterType::Triangle,
            )),
        ),
        ("c.png", png_bytes(&image::imageops::rotate90(&original))),
        ("d.png", png_bytes(&scene(32, 640, 480))),
        ("tiny.png", png_bytes(&scene(33, 16, 16))),
        ("notes.txt", b"hello".to_vec()),
        ("clip.mp4", vec![0; 64]),
    ];
    let new = |name: &str| file_refs::NewFile {
        address: name.into(),
        name: name.into(),
        path: format!("/{name}"),
        ..Default::default()
    };
    let ids = file_refs::upsert_files(
        conn,
        volume,
        None,
        &pictures.iter().map(|(n, _)| new(n)).collect::<Vec<_>>(),
    )
    .unwrap();
    let fs = FilesFs(
        pictures
            .iter()
            .map(|(n, b)| (n.to_string(), b.clone()))
            .collect(),
    );
    let run = PerceptualHashing {
        settings: stored::Settings {
            algorithms: vec!["PDQ".into(), "aHash".into()],
            frames: 3,
            orientations: 8,
            min_side: 32,
        },
        algorithms: vec![
            forensics_core::perceptual::Algorithm::Pdq,
            forensics_core::perceptual::Algorithm::AHash,
        ],
        images: true,
        videos: false,
        max_size: None,
    };
    let row = |name: &str, i: usize| FileForTreatment {
        id: ids[i],
        address: name.into(),
        name: name.into(),
        size: 1,
        path: format!("/{name}"),
        symlink: false,
        bomb: false,
    };
    let files: Vec<FileForTreatment> = pictures
        .iter()
        .enumerate()
        .map(|(i, (n, _))| row(n, i))
        .collect();
    // Images by extension only: no text, no recording (videos are off).
    let wanted: Vec<&str> = files
        .iter()
        .filter(|f| run.wanted(f))
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(wanted, ["a.png", "b.png", "c.png", "d.png", "tiny.png"]);
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; run.buffer_len()];
    for f in files.iter().filter(|f| run.wanted(f)) {
        let out = run.process(&fs, f, &mut buf, &cancel, &mut |_| {});
        run.store(&case, f.id, &out).unwrap();
    }
    // What was made: eight orientations of two hashes for a picture, none for
    // the small one -- which is nonetheless done.
    let a = stored::hashes_of(conn, ids[0]).unwrap();
    assert_eq!(a.len(), 2);
    assert!(a.iter().all(|h| h.variants.len() == 8 && h.frame == 0));
    assert!(stored::hashes_of(conn, ids[4]).unwrap().is_empty());
    assert_eq!(
        run.done(&lent(&case), volume).unwrap(),
        [ids[0], ids[1], ids[2], ids[3], ids[4]].into()
    );
    assert_eq!(
        stored::counts(&parts::in_hand(conn)).unwrap(),
        [("PDQ".to_string(), 4), ("aHash".to_string(), 4)]
    );

    // A base holding the original's hash (as the viewer makes it).
    let bases_dir = dir.path().join("bases");
    let info = hashdb::create(
        &bases_dir,
        "Notables",
        &["PDQ".to_string()],
        Category::Notable,
    )
    .unwrap();
    let mut base = HashDb::open(&bases_dir, &info.id).unwrap();
    let (entries, _) =
        stored::entries_for_base(&parts::in_hand(conn), &[ids[0]].into(), "PDQ", 0).unwrap();
    assert_eq!(
        base.add_entries(std::slice::from_ref(&entries))
            .unwrap()
            .added,
        1
    );
    // An exact match the perceptual comparison must not erase.
    hash_matches::store_matches(
        conn,
        ids[0],
        &[hash_matches::NewMatch {
            base_id: "exact".into(),
            base_name: "NSRL".into(),
            category: "irrelevant".into(),
            algorithm: "SHA-1".into(),
            digest: "00".into(),
            distance: None,
            orientation: None,
        }],
    )
    .unwrap();

    let compare = PerceptualComparison {
        bases: vec![HashDb::open(&bases_dir, &info.id).unwrap()],
        algorithms: vec!["PDQ".into()],
        thresholds: Default::default(),
        min_quality: 0,
        _busy: None,
    };
    compare.prepare(&lent(&case), volume).unwrap();
    let only = compare.only(&lent(&case), volume).unwrap().unwrap();
    assert_eq!(only, [ids[0], ids[1], ids[2], ids[3]].into());
    for &id in &only {
        compare.store(&case, id, &()).unwrap();
    }
    let found =
        hash_matches::matches_for_addresses(conn, volume, &["a.png", "b.png", "c.png", "d.png"])
            .unwrap();
    let names = |a: &str| -> Vec<&str> { found[a].iter().map(|m| m.base_name.as_str()).collect() };
    assert_eq!(names("a.png"), ["NSRL", "Notables"]);
    assert_eq!(names("b.png"), ["Notables"]);
    assert_eq!(names("c.png"), ["Notables"]);
    assert!(!found.contains_key("d.png"), "another picture is no match");
    let detail = |file: i64| -> (i64, i64) {
        conn.query_row(
            "SELECT distance, orientation FROM file_hash_match
             WHERE file_id = ?1 AND distance IS NOT NULL AND deleted_on IS NULL",
            [file],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    assert_eq!(detail(ids[0]), (0, 0));
    let (distance, _) = detail(ids[1]);
    assert!(distance <= 31, "{distance}");
    // The turned copy matches by another orientation than its own as it is.
    let (distance, orientation) = detail(ids[2]);
    assert!(
        distance <= 31 && orientation != 0,
        "{distance} {orientation}"
    );

    // A threshold of 0 keeps only what is identical: the original always, a
    // copy only if its distance was 0; the exact match stays through a rerun,
    // and a rerun replaces the perceptual ones.
    let (resized, _) = detail(ids[1]);
    let (turned, _) = detail(ids[2]);
    let strict = PerceptualComparison {
        bases: vec![HashDb::open(&bases_dir, &info.id).unwrap()],
        algorithms: vec!["PDQ".into()],
        thresholds: [("PDQ".to_string(), 0)].into(),
        min_quality: 0,
        _busy: None,
    };
    strict.prepare(&lent(&case), volume).unwrap();
    for &id in &only {
        strict.store(&case, id, &()).unwrap();
    }
    let found =
        hash_matches::matches_for_addresses(conn, volume, &["a.png", "b.png", "c.png"]).unwrap();
    assert_eq!(names_of(&found, "a.png"), ["NSRL", "Notables"]);
    assert_eq!(
        found.contains_key("b.png"),
        resized == 0,
        "resized at {resized}"
    );
    assert_eq!(
        found.contains_key("c.png"),
        turned == 0,
        "turned at {turned}"
    );
    // Quality: a threshold above every picture's quality finds nothing.
    let demanding = PerceptualComparison {
        min_quality: 100,
        ..PerceptualComparison {
            bases: vec![HashDb::open(&bases_dir, &info.id).unwrap()],
            algorithms: vec!["PDQ".into()],
            thresholds: Default::default(),
            min_quality: 0,
            _busy: None,
        }
    };
    for &id in &only {
        demanding.store(&case, id, &()).unwrap();
    }
    let found = hash_matches::matches_for_addresses(conn, volume, &["a.png"]).unwrap();
    assert_eq!(names_of(&found, "a.png"), ["NSRL"]);

    // A purge of the volume takes the hashes with it.
    forensics_core::case::reset::purge(&parts::in_hand(conn), &[volume]).unwrap();
    assert!(stored::counts(&parts::in_hand(conn)).unwrap().is_empty());
}

fn names_of<'a>(
    found: &'a std::collections::HashMap<String, Vec<hash_matches::MatchSummary>>,
    address: &str,
) -> Vec<&'a str> {
    found[address]
        .iter()
        .map(|m| m.base_name.as_str())
        .collect()
}

/// A volume that is just files by address.
struct FilesFs(std::collections::HashMap<String, Vec<u8>>);

impl FileSystem for FilesFs {
    fn info(&self) -> Result<forensics_core::filesystem::FsInfo, ForensicsError> {
        unimplemented!()
    }
    fn name_compare(&self) -> forensics_core::filesystem::NameCompare {
        forensics_core::filesystem::NameCompare::Insensitive
    }
    fn read_dir(
        &self,
        _: &str,
    ) -> Result<Vec<forensics_core::filesystem::DirEntry>, ForensicsError> {
        // No folders: a reader that lists one finds it absent.
        Err(ForensicsError::FileSystem("no such folder".into()))
    }
    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        // The files of a test sit at the address `a:<path>`.
        self.open_entry(path, Some(&format!("a:{path}")))
    }
    fn open_entry(
        &self,
        _: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let bytes = address
            .and_then(|a| self.0.get(a))
            .ok_or_else(|| ForensicsError::FileSystem("no such file".into()))?;
        Ok(Box::new(
            forensics_core::datasource::memory::BytesSource::new(bytes.clone()),
        ))
    }
    fn read_dir_raw(
        &self,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<forensics_core::filesystem::DirEntry>, ForensicsError> {
        unimplemented!()
    }
}

/// The Mail treatment on a synthetic Thunderbird profile: the files that
/// can be a mail store are picked, a run reads the settings, the folders
/// and every message (a deleted one told apart, a reply grouped with its
/// discussion), and a second run replaces the first -- no duplicate.
#[test]
fn mail_reads_a_thunderbird_profile_and_a_rerun_replaces_it() {
    use forensics_core::case::mail::{self as case_mail, Scope};
    use forensics_core::case::mail_query::{self, MailQuery};
    let root = "/Users/ann/AppData/Roaming/Thunderbird";
    let profile = format!("{root}/Profiles/ab12cd34.default");
    let mbox = |msgs: &[(&str, &str, &str, &str)]| -> Vec<u8> {
        let mut out = String::new();
        for (i, (subject, mid, reply, status)) in msgs.iter().enumerate() {
            out.push_str(&format!(
                "From - Wed Oct  7 10:0{i}:00 2026\nX-Mozilla-Status: {status}\nX-Mozilla-Status2: 00000000\n\
                 From: Ann <ann@x.org>\nTo: bob@x.org\nSubject: {subject}\nMessage-ID: <{mid}>\n{}\
                 Date: Wed, 7 Oct 2026 10:0{i}:00 +0000\n\nbody {i}\n\n",
                if reply.is_empty() { String::new() } else { format!("In-Reply-To: <{reply}>\n") },
            ));
        }
        out.into_bytes()
    };
    let prefs = r#"user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account1.identities", "id1");
user_pref("mail.identity.id1.useremail", "ann@x.org");
user_pref("mail.server.server1.hostname", "imap.x.org");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.directory-rel", "[ProfD]ImapMail/imap.x.org");
"#;
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{profile}/prefs.js"), prefs.as_bytes().to_vec()),
        (
            format!("{profile}/ImapMail/imap.x.org/INBOX"),
            // The first message carries a PDF.
            String::from_utf8(mbox(&[
                ("Invoice", "a@x", "", "0001"),
                ("Re: Invoice", "b@x", "a@x", "0003"),
                ("Lunch", "c@x", "", "0009"),
            ]))
            .unwrap()
            .replacen(
                "Subject: Invoice\n",
                "Subject: Invoice\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"B\"\n",
                1,
            )
            .replacen(
                "body 0\n",
                "--B\nContent-Type: text/plain\n\nbody 0\n--B\nContent-Type: application/pdf; name=\"inv.pdf\"\n\
                 Content-Disposition: attachment; filename=\"inv.pdf\"\nContent-Transfer-Encoding: base64\n\nSGVsbG8gUERG\n--B--\n",
                1,
            )
            .into_bytes(),
        ),
        (
            format!("{profile}/ImapMail/imap.x.org/Sent"),
            mbox(&[("Sent one", "s@x", "", "0001")]),
        ),
        (format!("{profile}/ImapMail/imap.x.org/Drafts"), Vec::new()),
        (
            format!("{profile}/ImapMail/imap.x.org/INBOX.msf"),
            b"// <!-- mdb".to_vec(),
        ),
        (
            format!("{profile}/Mail/Local Folders/notes"),
            b"not an mbox".to_vec(),
        ),
        ("/Users/ann/Documents/letter.txt".into(), b"hello".to_vec()),
    ];

    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "MAIL", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );

    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    // The settings, the three mailboxes, the folder index and the "notes"
    // candidate (read, then skipped as not an mbox); never the letter.
    assert_eq!(picked.len(), 6, "{picked:?}");
    assert!(picked.contains(&ids[4]) && !picked.contains(&ids[6]));

    let run = |case: &Case| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        for (i, id) in ids.iter().enumerate() {
            if !picked.contains(id) {
                continue;
            }
            let file = FileForTreatment {
                id: *id,
                address: format!("a:{}", files[i].0),
                name: rows[i].name.clone(),
                path: files[i].0.clone(),
                size: files[i].1.len() as u64,
                symlink: false,
                bomb: false,
            };
            // Every part, as the engine stores them (messages, attachments).
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                treatment.store(case, *id, out).unwrap();
            }
        }
        forensics_core::case::mail::thread_source(case.connection(), source).unwrap();
    };
    run(&case);
    run(&case);

    // The PDF is an embedded element of the INBOX file, in a folder named after
    // its message, once however many runs.
    let elements: Vec<(String, String, bool)> = conn
        .prepare(
            "SELECT path, address, is_dir FROM file_ref WHERE address LIKE '%!emb:%' ORDER BY path",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(elements.len(), 2, "{elements:?}");
    assert!(elements[0].0.ends_with("/INBOX/000001 Invoice") && elements[0].2);
    assert!(elements[1].0.ends_with("/INBOX/000001 Invoice/inv.pdf") && !elements[1].2);
    assert!(elements[1].1.starts_with("a:") && elements[1].1.contains("/INBOX!emb:"));
    // The elements built while the messages were read are the ones the
    // mailbox's container lists when it is opened later (same names, same
    // addresses): one parse per message must not change what is found.
    {
        let inbox_path = format!("{profile}/ImapMail/imap.x.org/INBOX");
        let bytes = files
            .iter()
            .find(|(p, _)| *p == inbox_path)
            .unwrap()
            .1
            .clone();
        let container = forensics_core::filesystem::embedded::open(
            std::sync::Arc::new(forensics_core::datasource::memory::BytesSource::new(bytes)),
            Some("INBOX"),
        )
        .unwrap()
        .unwrap();
        let mut listed = Vec::new();
        let mut stack = vec![String::from("/")];
        while let Some(dir) = stack.pop() {
            for e in container.read_dir(&dir).unwrap() {
                let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                if e.is_dir {
                    stack.push(path);
                } else {
                    listed.push((
                        format!("{inbox_path}{path}"),
                        format!("a:{inbox_path}!{}", e.address),
                    ));
                }
            }
        }
        let stored: Vec<(String, String)> = elements
            .iter()
            .filter(|(_, _, dir)| !dir)
            .map(|(p, a, _)| (p.clone(), a.clone()))
            .collect();
        assert_eq!(listed, stored);
    }

    let tree = case_mail::tree(conn).unwrap();
    assert_eq!(tree.len(), 1, "a second run replaces the first");
    let account = &tree[0].accounts[0];
    assert_eq!(
        (
            account.server_dir.as_str(),
            account.email.as_str(),
            account.kind.as_str()
        ),
        ("imap.x.org", "ann@x.org", "imap")
    );
    assert_eq!((account.messages, account.deleted), (4, 1));
    let folders = case_mail::folders(conn, Scope::Account(account.id)).unwrap();
    assert_eq!(
        folders.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
        ["Drafts", "INBOX", "Sent"],
        "an empty mailbox is a folder too; the Local Folders note is not (the INBOX index adds none)"
    );
    let inbox = folders.iter().find(|f| f.path == "INBOX").unwrap();
    assert_eq!((inbox.messages, inbox.deleted), (3, 1));
    let query = MailQuery {
        threaded: true,
        ..Default::default()
    };
    let ids =
        mail_query::matching_ids(&parts::in_hand(conn), Scope::Folder(inbox.id), &query).unwrap();
    let list = mail_query::rows_by_ids(conn, &ids).unwrap();
    // Two discussions (Lunch is the newer): the reply is folded.
    assert_eq!(
        list.iter().map(|r| r.subject.as_str()).collect::<Vec<_>>(),
        ["Lunch", "Invoice"]
    );
    assert!(list[0].deleted && !list[1].deleted);
    assert_eq!(list[1].thread_count, 2);
    // Where its bytes are: the mailbox, an offset, a length.
    assert!(list[1].file_path.ends_with("/INBOX"));
    let raw = &files[1].1[list[1].offset as usize..(list[1].offset + list[1].length) as usize];
    assert!(String::from_utf8_lossy(raw).contains("Subject: Invoice"));
    // The files that gave the results are linked.
    let linked = case_mail::files(conn, Scope::Account(account.id)).unwrap();
    assert!(linked
        .iter()
        .any(|f| f.role == "config" && f.path.ends_with("/prefs.js")));
    // A folder's index is kept among the configuration files and databases.
    assert!(linked
        .iter()
        .any(|f| f.role == "config" && f.path.ends_with("/INBOX.msf")));
    assert_eq!(linked.iter().filter(|f| f.role == "mailbox").count(), 3);
}

/// `FORENSICS_MAIL_DIR`: a folder holding a real profile (or
/// `FORENSICS_MAIL_E01`: an image holding one). Runs the Mail treatment over
/// it and prints the tree the Artefacts tab draws (accounts, then folders
/// under their parent, with counts).
#[test]
#[ignore]
fn real_mail_folder_tree() {
    if let Ok(dir) = std::env::var("FORENSICS_MAIL_DIR") {
        let fs = forensics_core::filesystem::host::HostFolderFs::open(std::path::Path::new(&dir))
            .unwrap();
        print_mail_tree(&fs, &dir, "/");
    }
    if let Ok(path) = std::env::var("FORENSICS_MAIL_E01") {
        use forensics_core::datasource::{
            ewf_image::EwfDataSource, partition_view::PartitionViewSource,
        };
        let image: std::sync::Arc<dyn DataSource> =
            std::sync::Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
        let (_, parts) = forensics_core::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        let registry = FileSystemRegistry::with_defaults();
        for p in parts {
            let view: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(
                PartitionViewSource::new(image.clone(), p.start, p.size, "p".into()),
            );
            if let Ok(Some(fs)) = registry.mount(view) {
                println!("== partition at {}", p.start);
                if fs.read_dir("/Users").is_ok() {
                    print_mail_tree(fs.as_ref(), "/e01", "/Users");
                }
            }
        }
    }
}

fn print_mail_tree(fs: &dyn FileSystem, origin: &str, start: &str) {
    use forensics_core::case::mail::{self as case_mail, Scope};
    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "REAL", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "profile",
            backend_kind: "folder",
            origin_path: Some(origin),
            ..Default::default()
        },
    )
    .unwrap();
    let mut rows = Vec::new();
    // The user folders only (an image's system folders hold no profile).
    let mut stack = vec![start.to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.read_dir(&dir) else {
            continue;
        };
        for e in entries
            .iter()
            .filter(|e| e.name != "." && e.name != ".." && !e.deleted)
        {
            if e.is_dir {
                stack.push(format!("{}/{}", dir.trim_end_matches('/'), e.name));
            } else {
                rows.push(forensics_core::inventory::new_file(&dir, e));
            }
        }
    }
    file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    let files = file_refs::list_files_for_treatment(&parts::in_hand(conn), source, false).unwrap();
    treatment.prepare(&lent(&case), source).unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    let started = std::time::Instant::now();
    let (mut t_process, mut t_store) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    for f in files.iter().filter(|f| picked.contains(&f.id)) {
        // Every part, as the engine stores them (messages, then attachments).
        let mut outs = Vec::new();
        let t = std::time::Instant::now();
        let last =
            treatment.process_parts(fs, f, &mut buf, &cancel, &mut |_| {}, &mut |p| outs.push(p));
        outs.push(last);
        t_process += t.elapsed();
        let t = std::time::Instant::now();
        for out in &outs {
            treatment.store(&case, f.id, out).unwrap();
        }
        t_store += t.elapsed();
    }
    println!(
        "TIMING mail treatment {:?} = process {t_process:?} + store {t_store:?}",
        started.elapsed()
    );
    // The attachments pass alone, over every mailbox of some size.
    let t = std::time::Instant::now();
    let mut mailboxes = 0;
    for f in files.iter().filter(|f| picked.contains(&f.id)) {
        if let Ok(src) = fs.open_entry(BY_ADDRESS_ONLY, Some(&f.address)) {
            if src.len() > 4096 {
                mailboxes += 1;
                let _ = forensics_core::filesystem::embedded::open(
                    std::sync::Arc::from(src),
                    Some(&f.name),
                );
            }
        }
    }
    println!(
        "TIMING attachments pass alone over {mailboxes} mailboxes: {:?}",
        t.elapsed()
    );
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    println!(
        "ATTACHMENTS {} files, {} message folders",
        count("SELECT COUNT(*) FROM file_ref WHERE address LIKE '%!emb:%' AND is_dir = 0"),
        count("SELECT COUNT(*) FROM file_ref WHERE address LIKE '%!emb:d:%' AND is_dir = 1")
    );
    let mut stmt = conn
        .prepare(
            "SELECT path, address FROM file_ref WHERE address LIKE '%!emb:%' AND is_dir = 0 LIMIT 5",
        )
        .unwrap();
    for row in stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
    {
        println!("ATTACHMENT {:?}", row.unwrap());
    }
    drop(stmt);
    forensics_core::case::mail::thread_source(conn, source).unwrap();
    // The timings need a profile of some size.
    if count("SELECT COUNT(*) FROM mail_message") > 20_001 {
        time_mail_queries(&case);
    }
    for p in case_mail::tree(conn).unwrap() {
        println!("PROFILE {} [{}]", p.root, p.name);
        for a in &p.accounts {
            println!(
                "  ACCOUNT {} <{}> dir={} ({} msgs)",
                a.name, a.email, a.server_dir, a.messages
            );
            let folders = case_mail::folders(conn, Scope::Account(a.id)).unwrap();
            fn show(all: &[case_mail::FolderNode], parent: Option<i64>, depth: usize) {
                for f in all.iter().filter(|f| f.parent_id == parent) {
                    println!("{}{} ({})", "    ".repeat(depth + 1), f.name, f.messages);
                    show(all, Some(f.id), depth + 1);
                }
            }
            show(&folders, None, 1);
        }
    }
}

/// What each step of the Mail list costs on the case just built: the scope's
/// state, a first listing (plain, threaded, sorted, searched), opening a
/// discussion, and the rows of a window.
fn time_mail_queries(case: &Case) {
    let conn = case.connection();
    use forensics_core::case::mail::Scope;
    use forensics_core::case::mail_query::{listing, rows_by_ids, scope_state, MailQuery};
    let scope = Scope::All;
    let t = std::time::Instant::now();
    let values = forensics_core::case::mail_query::column_values(conn, scope).unwrap();
    println!(
        "TIMING column_values: {:?} ({} columns)",
        t.elapsed(),
        values.len()
    );
    let middle: i64 = conn
        .query_row(
            "SELECT id FROM mail_message WHERE deleted_on IS NULL ORDER BY id LIMIT 1 OFFSET 20000",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let t = std::time::Instant::now();
    let at = forensics_core::case::mail_query::position(conn, scope, middle).unwrap();
    println!("TIMING position of a message: {:?} -> {at:?}", t.elapsed());
    let t = std::time::Instant::now();
    let (total, _) = scope_state(conn, scope).unwrap();
    println!("TIMING scope_state: {:?} ({total} messages)", t.elapsed());
    let query = |json: &str| -> MailQuery { serde_json::from_str(json).unwrap() };
    for (name, json) in [
        ("plain", r#"{}"#),
        ("threaded", r#"{"threaded":true}"#),
        (
            "sorted by subject",
            r#"{"sort":{"column":"subject","desc":false}}"#,
        ),
        (
            "sorted by date",
            r#"{"sort":{"column":"date","desc":true}}"#,
        ),
        ("search 'the'", r#"{"search":"the"}"#),
    ] {
        let q = query(json);
        let t = std::time::Instant::now();
        let l = listing(&parts::in_hand(conn), scope, &q).unwrap();
        let took = t.elapsed();
        let t = std::time::Instant::now();
        let shown = l.shown(&[]);
        println!(
            "TIMING listing {name}: {took:?}; shown(): {:?} -> {} ids",
            t.elapsed(),
            shown.len()
        );
        if name == "threaded" {
            let opened: Vec<i64> = (1..200).collect();
            let t = std::time::Instant::now();
            let n = l.shown(&opened).len();
            println!("TIMING shown(199 open): {:?} -> {n}", t.elapsed());
        }
        let window: Vec<i64> = shown.iter().copied().take(200).collect();
        let t = std::time::Instant::now();
        let rows = rows_by_ids(conn, &window).unwrap();
        println!(
            "TIMING rows_by_ids(200): {:?} ({} rows)",
            t.elapsed(),
            rows.len()
        );
    }
}

/// Inside an archive, embedded inclusion visits only the files whose name
/// says they may hold something (a folder with a 44 000-entry cabinet made
/// a run of 44 000 files); the volume's own files are always visited.
#[test]
fn embedded_inclusion_skips_the_plain_entries_of_an_archive() {
    let file = |address: &str, name: &str| FileForTreatment {
        id: 1,
        address: address.into(),
        name: name.into(),
        size: 1,
        path: format!("/x/{name}"),
        symlink: false,
        bomb: false,
    };
    let t = embedded::EmbeddedInclusion::default();
    assert!(t.wanted(&file("ntfs:dab-1", "openoffice1.cab")));
    assert!(t.wanted(&file("ntfs:dab-1", "renamed.bin")));
    assert!(!t.wanted(&file("ntfs:dab-1!cab:333", "A01_Arrow.svg")));
    assert!(!t.wanted(&file("ntfs:dab-1!cab:349", "A16_CircleArrow.png")));
    assert!(t.wanted(&file("ntfs:dab-1!cab:400", "manual.pdf")));
    assert!(t.wanted(&file("ntfs:dab-1!zip:2", "report.docx")));
    // A stream whose name holds a `!` is a file of the volume.
    assert!(t.wanted(&file("ntfs:12-1:data:a!b", "notes.png")));
}

/// The thumbnail treatment visits files that may be drawn (by extension), makes
/// nothing of the others, and a file it cannot reopen is a failure, not a panic.
#[test]
fn thumbnails_visit_pictures_and_record_the_rest() {
    let file = |address: &str, name: &str| FileForTreatment {
        id: 1,
        address: address.into(),
        name: name.into(),
        size: 1,
        path: format!("/{name}"),
        symlink: false,
        bomb: false,
    };
    let t = thumbnails::Thumbnails;
    assert!(t.wanted(&file("fat:1", "IMG_0001.JPG")));
    assert!(t.wanted(&file("fat:1", "clip.mp4")));
    assert!(t.wanted(&file("fat:1", "report.pdf")));
    assert!(!t.wanted(&file("fat:1", "notes.txt")));

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/forensics-core/testdata/ntfs_basic.img"
    );
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path.as_ref()).unwrap());
    let fs = FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .unwrap();
    let entry = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "1000-bytes-file")
        .unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; t.buffer_len()];
    // A file that is no picture: recorded as having none.
    let plain = file(&entry.address, &entry.name);
    assert!(matches!(
        t.process(fs.as_ref(), &plain, &mut buf, &cancel, &mut |_| {}),
        thumbnails::ThumbOutcome::Nothing
    ));
    let gone = file("ntfs:fffffff-1", "x.png");
    assert!(matches!(
        t.process(fs.as_ref(), &gone, &mut buf, &cancel, &mut |_| {}),
        thumbnails::ThumbOutcome::Failed
    ));
}

/// `FORENSICS_REPLAY=<case.sqlite copy>|<image.E01>|<partition offset>|<source row>|<archives|embedded>`:
/// replays a treatment over a copy of a real case the way the engine runs it
/// (files not done, `wanted`, work units in order, one worker) and times it.
#[test]
#[ignore]
fn replay_treatment_on_a_real_case() {
    use forensics_core::datasource::{
        ewf_image::EwfDataSource, partition_view::PartitionViewSource,
    };
    let Ok(spec) = std::env::var("FORENSICS_REPLAY") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let case = Case::open(std::path::Path::new(p[0])).unwrap();
    let image: std::sync::Arc<dyn DataSource> =
        std::sync::Arc::new(EwfDataSource::open(std::path::Path::new(p[1])).unwrap());
    let offset: u64 = p[2].parse().unwrap();
    let row: i64 = p[3].parse().unwrap();
    let view: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(PartitionViewSource::new(
        image.clone(),
        offset,
        image.len() - offset,
        "p".into(),
    ));
    let fs = FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    fs.set_included_archives(file_refs::included_archives(case.connection(), row).unwrap());
    fn run<T: Treatment>(t: T, case: &Case, row: i64, fs: &dyn FileSystem) {
        let done = t.done(&lent(case), row).unwrap();
        let mut files: Vec<FileForTreatment> =
            file_refs::list_files_for_treatment(&parts::in_hand(case.connection()), row, false)
                .unwrap()
                .into_iter()
                .filter(|f| !done.contains(&f.id) && t.wanted(f))
                .collect();
        let units = work_units(&mut files);
        println!("{} files, {} units", files.len(), units.len());
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; t.buffer_len()];
        let started = std::time::Instant::now();
        let mut slow: Vec<(std::time::Duration, String)> = Vec::new();
        for (i, f) in files.iter().enumerate() {
            let at = std::time::Instant::now();
            let _ = t.process(fs, f, &mut buf, &cancel, &mut |_| {});
            slow.push((at.elapsed(), f.address.clone()));
            if i % 5000 == 0 {
                println!("{i} after {:?}", started.elapsed());
            }
        }
        slow.sort_by_key(|s| std::cmp::Reverse(s.0));
        for (d, a) in slow.iter().take(10) {
            println!("  {d:?} {a}");
        }
        println!("all in {:?}", started.elapsed());
    }
    match p[4] {
        "archives" => run(
            archives::ArchiveInclusion::default(),
            &case,
            row,
            fs.as_ref(),
        ),
        _ => run(
            embedded::EmbeddedInclusion::default(),
            &case,
            row,
            fs.as_ref(),
        ),
    }
}

/// `FORENSICS_REPLAY_THUMBS=<case.sqlite copy>|<image.E01>|<partition offset>|<source row>|<files per kind>`:
/// makes the miniatures of a sample of a real case's pictures, videos, PDFs and
/// audio files (evenly spread, with the media helper if it is built) and tells
/// what came out and how long it took. Writes nothing.
#[test]
#[ignore]
fn replay_thumbnails_on_a_real_case() {
    use forensics_core::datasource::{
        ewf_image::EwfDataSource, partition_view::PartitionViewSource,
    };
    let Ok(spec) = std::env::var("FORENSICS_REPLAY_THUMBS") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let case = Case::open(std::path::Path::new(p[0])).unwrap();
    let image: std::sync::Arc<dyn DataSource> =
        std::sync::Arc::new(EwfDataSource::open(std::path::Path::new(p[1])).unwrap());
    let offset: u64 = p[2].parse().unwrap();
    let row: i64 = p[3].parse().unwrap();
    let per_kind: usize = p[4].parse().unwrap();
    let view: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(PartitionViewSource::new(
        image.clone(),
        offset,
        image.len() - offset,
        "p".into(),
    ));
    let fs = FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    fs.set_included_archives(file_refs::included_archives(case.connection(), row).unwrap());
    // `FORENSICS_DUMP=<path in the volume>|<file>`: copies that file out to look at it.
    if let Ok(spec) = std::env::var("FORENSICS_DUMP") {
        let (path, out) = spec.split_once('|').unwrap();
        let file = file_refs::find_by_path(case.connection(), row, path).unwrap();
        let src = fs
            .open_entry(path, file.as_ref().and_then(|f| f.address.as_deref()))
            .unwrap();
        std::fs::write(out, src.read_range(0..src.len()).unwrap()).unwrap();
        println!("dumped {} bytes", src.len());
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let found =
        forensics_core::media::locate(&root.join("target/debug"), &root.join("src-tauri/media"));
    println!("media helper usable: {}", found.usable());
    if let (Some(helper), Some(library)) = (found.helper, found.library) {
        forensics_core::media::configure(Some(forensics_core::media::MediaSetup {
            helper,
            library,
            timeout: std::time::Duration::from_secs(60),
            extra_args: Vec::new(),
        }));
    }
    let files = file_refs::list_files_for_treatment(&parts::in_hand(case.connection()), row, false)
        .unwrap();
    let kind_of = |name: &str| -> Option<&'static str> {
        let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
        Some(match ext.as_str() {
            "jpg" | "jpeg" => "jpg",
            "png" => "png",
            "pdf" => "pdf",
            "mp3" | "m4a" | "flac" | "ogg" => "audio",
            "mp4" | "mov" | "avi" | "mkv" | "mpg" | "mpeg" | "wmv" | "webm" | "3gp" | "m4v" => {
                "video"
            }
            _ => return None,
        })
    };
    let t = thumbnails::Thumbnails;
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    for kind in ["jpg", "png", "pdf", "audio", "video"] {
        let all: Vec<&FileForTreatment> = files
            .iter()
            .filter(|f| kind_of(&f.name) == Some(kind))
            .collect();
        let step = (all.len() / per_kind.max(1)).max(1);
        let sample: Vec<&&FileForTreatment> = all.iter().step_by(step).take(per_kind).collect();
        let started = std::time::Instant::now();
        let (mut made, mut none, mut failed, mut bytes) = (0, 0, 0, 0usize);
        let mut slow: Vec<(std::time::Duration, String, u64)> = Vec::new();
        for f in &sample {
            let at = std::time::Instant::now();
            match t.process(fs.as_ref(), f, &mut buf, &cancel, &mut |_| {}) {
                thumbnails::ThumbOutcome::Made { jpeg, .. } => {
                    made += 1;
                    bytes += jpeg.len();
                }
                thumbnails::ThumbOutcome::Nothing => {
                    none += 1;
                    if kind != "audio" && none <= 12 {
                        println!("    none: {} bytes {}", f.size, f.path);
                    }
                }
                thumbnails::ThumbOutcome::Failed => {
                    failed += 1;
                    println!("    failed: {} bytes {}", f.size, f.path);
                }
            }
            slow.push((at.elapsed(), f.path.clone(), f.size));
        }
        slow.sort_by_key(|s| std::cmp::Reverse(s.0));
        println!(
            "{kind}: {} of {} files: made {made}, none {none}, failed {failed}; {} bytes a miniature; {:?} in all, {:?} a file",
            sample.len(),
            all.len(),
            bytes.checked_div(made).unwrap_or(0),
            started.elapsed(),
            started.elapsed().checked_div(sample.len().max(1) as u32).unwrap_or_default()
        );
        for (d, path, size) in slow.iter().take(3) {
            println!("    {d:?} {size} bytes {path}");
        }
        for (d, path, size) in slow.iter().filter(|_| false) {
            println!("{d:?} {path} {size}");
        }
    }
}

/// `FORENSICS_REPLAY_PERCEPTUAL=<case.sqlite copy>|<image.E01>|<partition offset>|<source row>|<images>|<videos>`:
/// hashes an even sample of a real case's images and videos (the four
/// algorithms, the eight orientations, three pictures a video, with the media
/// helper if it is built), stores them in the copy, and tells what came out, how
/// long it took, the quality of the pictures and which of them are near each
/// other (PDQ, 31 bits) -- the look-alikes of the case.
#[test]
#[ignore]
fn replay_perceptual_on_a_real_case() {
    use forensics_core::case::perceptual as stored;
    use forensics_core::datasource::{
        ewf_image::EwfDataSource, partition_view::PartitionViewSource,
    };
    use forensics_core::perceptual::{self, source, Algorithm};
    let Ok(spec) = std::env::var("FORENSICS_REPLAY_PERCEPTUAL") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let case = Case::open(std::path::Path::new(p[0])).unwrap();
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(p[1])).unwrap());
    let offset: u64 = p[2].parse().unwrap();
    let row: i64 = p[3].parse().unwrap();
    let (images, videos): (usize, usize) = (p[4].parse().unwrap(), p[5].parse().unwrap());
    let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
        image.clone(),
        offset,
        image.len() - offset,
        "p".into(),
    ));
    let fs = FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    fs.set_included_archives(file_refs::included_archives(case.connection(), row).unwrap());
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let found =
        forensics_core::media::locate(&root.join("target/debug"), &root.join("src-tauri/media"));
    println!("media helper usable: {}", found.usable());
    if let (Some(helper), Some(library)) = (found.helper, found.library) {
        forensics_core::media::configure(Some(forensics_core::media::MediaSetup {
            helper,
            library,
            timeout: std::time::Duration::from_secs(60),
            extra_args: Vec::new(),
        }));
    }
    let run = PerceptualHashing {
        settings: stored::Settings {
            algorithms: Algorithm::ALL
                .iter()
                .map(|a| a.name().to_string())
                .collect(),
            frames: 3,
            orientations: 8,
            min_side: 64,
        },
        algorithms: Algorithm::ALL.to_vec(),
        images: true,
        videos: true,
        max_size: None,
    };
    let files = file_refs::list_files_for_treatment(&parts::in_hand(case.connection()), row, false)
        .unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    let mut hashed: Vec<(String, Vec<stored::StoredHash>)> = Vec::new();
    for (kind, want) in [(source::Kind::Image, images), (source::Kind::Video, videos)] {
        let all: Vec<&FileForTreatment> = files
            .iter()
            .filter(|f| source::kind(&f.name) == Some(kind))
            .collect();
        let step = (all.len() / want.max(1)).max(1);
        let sample: Vec<&&FileForTreatment> = all.iter().step_by(step).take(want).collect();
        let started = std::time::Instant::now();
        let (mut made, mut none, mut failed, mut pictures) = (0, 0, 0, 0usize);
        let mut slow: Vec<(std::time::Duration, String, u64)> = Vec::new();
        for f in &sample {
            let at = std::time::Instant::now();
            let out = run.process(fs.as_ref(), f, &mut buf, &cancel, &mut |_| {});
            match out.state {
                stored::State::Ok => {
                    made += 1;
                    pictures += out.hashes.len() / Algorithm::ALL.len();
                }
                stored::State::None => none += 1,
                stored::State::Failed => {
                    failed += 1;
                    println!("    failed: {} bytes {}", f.size, f.path);
                }
            }
            run.store(&case, f.id, &out).unwrap();
            slow.push((at.elapsed(), f.path.clone(), f.size));
            hashed.push((
                f.path.clone(),
                stored::hashes_of(case.connection(), f.id).unwrap(),
            ));
        }
        slow.sort_by_key(|s| std::cmp::Reverse(s.0));
        println!(
            "{kind:?}: {} of {} files: hashed {made} ({pictures} pictures), none {none}, failed {failed}; {:?} in all, {:?} a file",
            sample.len(),
            all.len(),
            started.elapsed(),
            started.elapsed().checked_div(sample.len().max(1) as u32).unwrap_or_default()
        );
        for (d, path, size) in slow.iter().take(3) {
            println!("    {d:?} {size} bytes {path}");
        }
    }
    // Quality of what was hashed.
    let mut qualities: Vec<u8> = hashed
        .iter()
        .flat_map(|(_, h)| h.iter().filter(|x| x.algorithm == "PDQ").map(|x| x.quality))
        .collect();
    qualities.sort_unstable();
    if !qualities.is_empty() {
        println!(
            "PDQ quality: min {} median {} max {}; under 50: {} of {}",
            qualities[0],
            qualities[qualities.len() / 2],
            qualities[qualities.len() - 1],
            qualities.iter().filter(|q| **q < 50).count(),
            qualities.len()
        );
    }
    // Look-alikes: every pair of pictures at 31 bits or less, whatever the orientation.
    let pdq: Vec<(&str, u8, &Vec<Vec<u8>>)> = hashed
        .iter()
        .flat_map(|(path, h)| {
            h.iter()
                .filter(|x| x.algorithm == "PDQ" && x.quality >= 50)
                .map(move |x| (path.as_str(), x.quality, &x.variants))
        })
        .collect();
    // Why the images with nothing gave nothing: a side under the minimum, or
    // a picture the viewers do not draw.
    let (mut small, mut undrawn) = (0, 0);
    for f in files
        .iter()
        .filter(|f| source::kind(&f.name) == Some(source::Kind::Image))
        .step_by((files.len() / 2000).max(1))
        .take(400)
    {
        if hashed.iter().any(|(p, h)| *p == f.path && !h.is_empty()) {
            continue;
        }
        let Ok(opened) = fs.open_entry(BY_ADDRESS_ONLY, Some(&f.address)) else {
            continue;
        };
        let opened: Arc<dyn DataSource> = opened.into();
        match source::image(&opened, &f.name, 64, false) {
            source::Outcome::TooSmall => small += 1,
            source::Outcome::Unsupported => undrawn += 1,
            _ => {}
        }
    }
    println!("images with no hash: {small} under 64 pixels, {undrawn} not drawn by the viewers");
    // Real pictures against a copy of themselves, resized and blurred: the
    // distances PDQ puts between a picture and what is made of it.
    let mut shown = 0;
    for (path, _) in hashed.iter().filter(|(p, h)| {
        !h.is_empty() && source::kind(p) == Some(source::Kind::Image) && !p.ends_with(".svg")
    }) {
        let Some(f) = files.iter().find(|f| f.path == *path) else {
            continue;
        };
        let Ok(opened) = fs.open_entry(BY_ADDRESS_ONLY, Some(&f.address)) else {
            continue;
        };
        let opened: Arc<dyn DataSource> = opened.into();
        let Ok(Some(drawn)) =
            forensics_core::viewer::ViewerRegistry::with_defaults().picture(&opened, &f.name)
        else {
            continue;
        };
        let Ok(decoded) = image::load_from_memory(&drawn.data) else {
            continue;
        };
        if decoded.width().min(decoded.height()) < 200 {
            continue;
        }
        let original = decoded.to_rgba8();
        let copy = image::imageops::blur(
            &image::imageops::resize(
                &original,
                original.width() * 6 / 10,
                original.height() * 6 / 10,
                image::imageops::FilterType::Triangle,
            ),
            1.0,
        );
        let hash = |img: &image::RgbaImage| {
            let base = perceptual::Base::from_rgba8(
                img.width() as usize,
                img.height() as usize,
                img.as_raw(),
            )
            .unwrap();
            perceptual::hash(&base, &[Algorithm::Pdq, Algorithm::PHash], false)
        };
        let (a, b) = (hash(&original), hash(&copy));
        let d = |i: usize| perceptual::hamming(&a.hashes[i].1[0], &b.hashes[i].1[0]);
        println!(
            "    copy at 60% blurred: PDQ {} bits, pHash {} bits (quality {}): {path}",
            d(0),
            d(1),
            a.quality
        );
        shown += 1;
        if shown == 8 {
            break;
        }
    }
    let started = std::time::Instant::now();
    let mut pairs = Vec::new();
    for (i, (a, _, va)) in pdq.iter().enumerate() {
        for (b, _, vb) in &pdq[i + 1..] {
            if a == b {
                continue;
            }
            let (d, o) = va
                .iter()
                .enumerate()
                .map(|(o, v)| (perceptual::hamming(v, &vb[0]), o))
                .min()
                .unwrap();
            if d <= 31 {
                pairs.push((d, o, *a, *b));
            }
        }
    }
    pairs.sort();
    println!(
        "{} pictures of quality >= 50, {} look-alike pairs (<= 31) found in {:?}",
        pdq.len(),
        pairs.len(),
        started.elapsed()
    );
    for (d, o, a, b) in pairs.iter().take(25) {
        println!("    {d:>3} bits orientation {o}: {a}  ~  {b}");
    }
}

/// A size limit leaves the bigger files out of the run -- not counted, not
/// opened -- and says how many; no limit, or a file exactly at it, is kept.
#[test]
fn a_size_limit_leaves_the_bigger_files_alone() {
    let file = |size: u64, name: &str| FileForTreatment {
        id: size as i64,
        address: "ntfs:1-1".into(),
        name: name.into(),
        size,
        path: format!("/x/{name}"),
        symlink: false,
        bomb: false,
    };
    let files = || {
        vec![
            file(5, "a"),
            file(100, "b"),
            file(101, "c"),
            file(1 << 40, "d"),
        ]
    };
    let (kept, skipped) = apply_size_limit(files(), Some(100));
    assert_eq!(
        kept.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(skipped, 2);
    let (kept, skipped) = apply_size_limit(files(), None);
    assert_eq!((kept.len(), skipped), (4, 0));
    // The three treatments that offer it hand their limit to the engine; no
    // other does, and only the inclusions add rows.
    let hashing = FileHashing {
        algorithms: vec![hash::algorithm("MD5").unwrap()],
        free_space: false,
        max_size: Some(7),
    };
    assert_eq!(hashing.size_limit(), Some(7));
    assert_eq!(ArchiveInclusion { max_size: Some(8) }.size_limit(), Some(8));
    assert_eq!(
        EmbeddedInclusion { max_size: Some(9) }.size_limit(),
        Some(9)
    );
    assert_eq!(TypeIdentification.size_limit(), None);
    assert!(ArchiveInclusion::default().adds_rows() && EmbeddedInclusion::default().adds_rows());
    assert!(!hashing.adds_rows() && !TypeIdentification.adds_rows());
    // An archive's entry that isn't worth opening stays out whatever the limit.
    let entry = FileForTreatment {
        address: "ntfs:1-1!zip:3".into(),
        ..file(10, "plain.png")
    };
    assert!(!EmbeddedInclusion::default().wanted(&entry));
}

/// A big mailbox read by several threads gives exactly what one thread gives,
/// in the same order: the messages numbered the same, the same elements.
#[test]
fn a_mailbox_read_by_several_threads_reads_the_same_as_by_one() {
    use forensics_core::datasource::memory::BytesSource;
    let mut mbox = String::new();
    for i in 0..61 {
        let body = if i % 4 == 0 {
            format!(
                "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"B\"\n\n\
                 --B\nContent-Type: text/plain\n\nbody {i}\n\
                 --B\nContent-Type: application/pdf; name=\"f{i}.pdf\"\n\
                 Content-Disposition: attachment; filename=\"f{i}.pdf\"\n\
                 Content-Transfer-Encoding: base64\n\nSGVsbG8gUERG\n--B--\n"
            )
        } else {
            format!("\n{}\n", "x".repeat(i * 37))
        };
        mbox.push_str(&format!(
            "From - Wed Oct  7 10:03:11 2026\nFrom: a@x.org\nSubject: message {i}\n\
             Date: Mon, 1 Jan 2024 10:{:02}:00 +0000\nMessage-ID: <{i}@x>\n{body}\n",
            i % 60
        ));
    }
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(mbox.into_bytes()));
    let mut entries = Vec::new();
    forensics_core::mail::mbox::scan(src.as_ref(), &mut |e| {
        entries.push(e);
        true
    });
    assert_eq!(entries.len(), 61);
    let cancel = CancellationToken::new();
    let summary =
        |reads: &[super::mail::MessageRead]| -> Vec<(i64, u64, u32, String, Vec<String>)> {
            reads
                .iter()
                .map(|r| {
                    (
                        r.message.offset as i64,
                        r.message.length,
                        r.message.seq,
                        r.message.summary.subject.clone(),
                        r.elements.iter().map(|i| i.path.clone()).collect(),
                    )
                })
                .collect()
        };
    let one = super::mail::read_window(&src, &entries, 0, 1, &cancel);
    assert_eq!(one.len(), 61);
    assert!(one.iter().any(|r| !r.elements.is_empty()));
    for threads in [2, 3, 4, 7, 100] {
        let many = super::mail::read_window(&src, &entries, 0, threads, &cancel);
        assert_eq!(summary(&many), summary(&one), "{threads} threads");
    }
    // The numbering follows the mailbox, not the window.
    let tail = super::mail::read_window(&src, &entries[40..], 40, 3, &cancel);
    assert_eq!(tail[0].message.seq, 40);
    assert_eq!(summary(&tail), summary(&one[40..]));
    // Cancelled: no more messages are read.
    let stop = CancellationToken::new();
    stop.cancel();
    assert!(super::mail::read_window(&src, &entries, 0, 4, &stop).is_empty());
}

/// "Indexer le contenu" on a synthetic volume: a text file and a mailbox the
/// Mail treatment read are found by their words, a picture is left alone, a
/// second run replaces the first (no duplicate), and an artefact is found by
/// the values of its row.
#[test]
fn content_indexing_finds_files_messages_and_artefacts_and_a_rerun_replaces() {
    use forensics_core::case::fulltext::{self, Kind, Query};
    let profile = "/Users/ann/AppData/Roaming/Thunderbird/Profiles/ab12cd34.default";
    let prefs = r#"user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.server.server1.hostname", "imap.x.org");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.directory-rel", "[ProfD]ImapMail/imap.x.org");
"#;
    let mbox = "From - Wed Oct  7 10:00:00 2026\nFrom: Ann <ann@x.org>\nTo: bob@x.org\n\
                Subject: Facture trimestrielle\nMessage-ID: <a@x>\nDate: Wed, 7 Oct 2026 10:00:00 +0000\n\n\
                Merci de régler la facture avant vendredi.\n\n";
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{profile}/prefs.js"), prefs.as_bytes().to_vec()),
        (
            format!("{profile}/ImapMail/imap.x.org/INBOX"),
            mbox.as_bytes().to_vec(),
        ),
        (
            "/Users/ann/Documents/lettre.txt".into(),
            "Rendez-vous à la gare demain".as_bytes().to_vec(),
        ),
        (
            "/Users/ann/Pictures/photo.png".into(),
            b"\x89PNG\r\n\x1a\n gare".to_vec(),
        ),
        ("/Users/ann/Documents/vide.txt".into(), b"   \n".to_vec()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "IDX", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let file_of = |i: usize| FileForTreatment {
        id: ids[i],
        address: format!("a:{}", files[i].0),
        name: rows[i].name.clone(),
        path: files[i].0.clone(),
        size: files[i].1.len() as u64,
        symlink: false,
        bomb: false,
    };
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];

    // The Mail treatment first: it records where the messages are.
    let mail = MailArtifacts::default();
    mail.prepare(&lent(&case), source).unwrap();
    let picked = mail.only(&lent(&case), source).unwrap().unwrap();
    for (i, id) in ids.iter().enumerate() {
        if picked.contains(id) {
            let mut outs = Vec::new();
            let last =
                mail.process_parts(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for o in &outs {
                mail.store(&case, *id, o).unwrap();
            }
        }
    }
    // An artefact row.
    conn.execute(
        "INSERT INTO windows_artifact (source_id, kind, user_name, occurred, title, data, created_on)
         VALUES (?1, 'prefetch', 'ann', '2026-10-07 10:00:00', 'NOTEPAD.EXE', '{\"runs\": 3, \"path\": \"C:\\\\Windows\\\\notepad.exe\"}', 'now')",
        [source],
    )
    .unwrap();

    let mut run = |treatment: &indexing::ContentIndexing| {
        treatment.prepare(&lent(&case), source).unwrap();
        for (i, id) in ids.iter().enumerate() {
            if !treatment.wanted(&file_of(i)) {
                continue;
            }
            let mut outs = Vec::new();
            let last = treatment.process_parts(
                &fs,
                &file_of(i),
                &mut buf,
                &cancel,
                &mut |_| {},
                &mut |p| outs.push(p),
            );
            outs.push(last);
            for o in &outs {
                treatment.store(&case, *id, o).unwrap();
            }
        }
        // `finished` writes the artefacts through the app's state, which this
        // test has none of: the core function it calls is checked instead.
        fulltext::remove_kind(case.connection(), source, Kind::Artifact).unwrap();
        let (docs, _) =
            fulltext::artifact_docs(case.connection(), source, "prefetch", None, (0, 0), 100)
                .unwrap();
        fulltext::add(case.connection(), &docs).unwrap();
    };
    let treatment = indexing::ContentIndexing::new(true, true, true, None);
    // The picture is not wanted; the mailbox and the texts are; settings too.
    assert!(!treatment.wanted(&file_of(3)));
    run(&treatment);
    run(&treatment);

    let find = |text: &str| {
        fulltext::search(
            case.connection(),
            &Query {
                text: text.into(),
                limit: 20,
                ..Default::default()
            },
        )
        .unwrap()
        .0
    };
    let gare = find("gare");
    assert_eq!(gare.len(), 1, "{gare:?}");
    assert_eq!((gare[0].kind, gare[0].file_id), (Kind::File, ids[2]));
    let facture = find("facture");
    assert_eq!(facture.len(), 1);
    assert_eq!((facture[0].kind, facture[0].file_id), (Kind::Mail, ids[1]));
    assert_eq!(facture[0].title, "Facture trimestrielle");
    assert_eq!(find("trimestrielle").len(), 1);
    assert!(find("bob").iter().any(|h| h.kind == Kind::Mail));
    assert_eq!(find("notepad")[0].kind, Kind::Artifact);
    assert_eq!(find("vendredi").len(), 1);
    let counts = fulltext::counts(case.connection(), Some(source)).unwrap();
    assert_eq!(
        (counts.files, counts.mail, counts.artifacts),
        (counts.files, 1, 1)
    );
}

/// "Recherche avancée" on the same kind of synthetic volume: each term found
/// on its own (a regular expression too), each match counted; with the index
/// the same is found while what the index holds without a term is not read,
/// and a file it does not hold (added after) still is.
#[test]
fn text_search_finds_each_term_with_or_without_the_index() {
    use forensics_core::case::fulltext::{self, Kind};
    use forensics_core::case::text_search;
    let profile = "/Users/ann/AppData/Roaming/Thunderbird/Profiles/ab12cd34.default";
    let prefs = r#"user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.server.server1.hostname", "imap.x.org");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.directory-rel", "[ProfD]ImapMail/imap.x.org");
"#;
    let mbox = "From - Wed Oct  7 10:00:00 2026\nFrom: Ann <ann@x.org>\nTo: bob@x.org\n\
                Subject: Facture trimestrielle\nMessage-ID: <a@x>\nDate: Wed, 7 Oct 2026 10:00:00 +0000\n\n\
                Merci de régler la facture avant vendredi.\n\n";
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{profile}/prefs.js"), prefs.as_bytes().to_vec()),
        (
            format!("{profile}/ImapMail/imap.x.org/INBOX"),
            mbox.as_bytes().to_vec(),
        ),
        (
            "/Users/ann/Documents/lettre.txt".into(),
            "Rendez-vous à la gare demain, Gare de l'Est"
                .as_bytes()
                .to_vec(),
        ),
        (
            "/Users/ann/Pictures/photo.png".into(),
            b"\x89PNG\r\n\x1a\n gare".to_vec(),
        ),
        // Read by the index, no text in it: never read again.
        ("/Users/ann/Documents/vide.xyz".into(), vec![0u8; 4096]),
        (
            "/Users/ann/Documents/plus-tard.txt".into(),
            "ajouté après : la gare".as_bytes().to_vec(),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "TXT", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let file_of = |i: usize| FileForTreatment {
        id: ids[i],
        address: format!("a:{}", files[i].0),
        name: rows[i].name.clone(),
        path: files[i].0.clone(),
        size: files[i].1.len() as u64,
        symlink: false,
        bomb: false,
    };
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    let mail = MailArtifacts::default();
    mail.prepare(&lent(&case), source).unwrap();
    let picked = mail.only(&lent(&case), source).unwrap().unwrap();
    for (i, id) in ids.iter().enumerate() {
        if picked.contains(id) {
            let mut outs = Vec::new();
            let last =
                mail.process_parts(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for o in &outs {
                mail.store(&case, *id, o).unwrap();
            }
        }
    }

    // Runs a search over every file; how many files it read.
    let search = |treatment: &text_search_treatment::TextSearch| -> usize {
        let mut buf = vec![0u8; 1];
        treatment.prepare(&lent(&case), source).unwrap();
        let mut read = 0;
        for (i, id) in ids.iter().enumerate() {
            if !treatment.wanted(&file_of(i)) {
                continue;
            }
            read += 1;
            let mut outs = Vec::new();
            let last = treatment.process_parts(
                &fs,
                &file_of(i),
                &mut buf,
                &cancel,
                &mut |_| {},
                &mut |p| outs.push(p),
            );
            outs.push(last);
            for o in &outs {
                treatment.store(&case, *id, o).unwrap();
            }
        }
        let id = text_search::list(case.connection()).unwrap()[0].id;
        text_search::finish(case.connection(), id, "done", None).unwrap();
        read
    };
    let terms = || {
        forensics_core::search::text::parse_terms("gare\nfacture\nre:vendre\\w+\nBob\nabsent")
            .unwrap()
    };
    let counts = || -> Vec<(i64, i64)> {
        text_search::list(case.connection()).unwrap()[0]
            .terms
            .iter()
            .map(|t| (t.items, t.matches))
            .collect()
    };

    // Without the index: everything is read; the picture is no text.
    search(&text_search_treatment::TextSearch::new(
        terms(),
        true,
        true,
        false,
        false,
    ));
    let without = counts();
    assert_eq!(without, [(2, 3), (1, 2), (1, 1), (1, 1), (0, 0)]);

    // The index, made before `plus-tard.txt` was there.
    let indexing = indexing::ContentIndexing::new(true, true, false, None);
    indexing.prepare(&lent(&case), source).unwrap();
    for (i, id) in ids.iter().enumerate().take(5) {
        if indexing.wanted(&file_of(i)) {
            let out = indexing.process(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {});
            assert_eq!(
                i != 4,
                !matches!(out, indexing::IndexOutcome::NoText),
                "file {i}"
            );
            indexing.store(&case, *id, &out).unwrap();
        }
    }
    let indexed =
        fulltext::indexed_files(&parts::in_hand(case.connection()), source, Kind::File).unwrap();
    assert!(indexed.contains(&ids[2]));
    assert!(
        indexed.contains(&ids[4]),
        "a file with no text is one the index read"
    );

    // "gare" alone: the mailbox and settings, held by the index without it,
    // are not read, nor the file the index found no text in; the letter is,
    // and the file the index never saw.
    let gare = forensics_core::search::text::parse_terms("gare").unwrap();
    let read = search(&text_search_treatment::TextSearch::new(
        gare, true, true, false, true,
    ));
    assert_eq!(read, 2, "the letter and the file added after");
    assert_eq!(counts(), [(2, 3)]);

    // Every term, with the index: a regular expression reads everything,
    // and finds the same as without.
    search(&text_search_treatment::TextSearch::new(
        terms(),
        true,
        true,
        false,
        true,
    ));
    assert_eq!(counts(), without);
}

/// `FORENSICS_MAIL_DIR`: a real profile. The Mail treatment, then "Indexer le
/// contenu" (files, messages), then timed searches on the case's index.
#[test]
#[ignore]
fn real_content_indexing() {
    use forensics_core::case::fulltext::{self, Query};
    let Ok(dir) = std::env::var("FORENSICS_MAIL_DIR") else {
        return;
    };
    let fs = forensics_core::filesystem::container::ContainerFs::wrap(Box::new(
        forensics_core::filesystem::host::HostFolderFs::open(std::path::Path::new(&dir)).unwrap(),
    ));
    let fs = &*fs;
    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "REAL", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "profile",
            backend_kind: "folder",
            origin_path: Some(&dir),
            ..Default::default()
        },
    )
    .unwrap();
    let mut rows = Vec::new();
    let mut stack = vec!["/".to_string()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs.read_dir(&d) else {
            continue;
        };
        for e in entries
            .iter()
            .filter(|e| e.name != "." && e.name != ".." && !e.deleted)
        {
            if e.is_dir {
                stack.push(format!("{}/{}", d.trim_end_matches('/'), e.name));
            } else {
                rows.push(forensics_core::inventory::new_file(&d, e));
            }
        }
    }
    file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];

    // 1. Mail.
    let t = std::time::Instant::now();
    let mail = MailArtifacts::default();
    mail.prepare(&lent(&case), source).unwrap();
    let picked = mail.only(&lent(&case), source).unwrap().unwrap();
    let files = file_refs::list_files_for_treatment(&parts::in_hand(conn), source, false).unwrap();
    for f in files.iter().filter(|f| picked.contains(&f.id)) {
        let mut outs = Vec::new();
        let last = mail.process_parts(fs, f, &mut buf, &cancel, &mut |_| {}, &mut |p| outs.push(p));
        outs.push(last);
        for o in &outs {
            mail.store(&case, f.id, o).unwrap();
        }
    }
    println!(
        "mail: {} files, {:.1} s",
        picked.len(),
        t.elapsed().as_secs_f64()
    );

    // What the app does when the Mail treatment ends: the mailboxes with
    // attachments become openable.
    fs.set_included_archives(file_refs::included_archives(conn, source).unwrap());
    // 2. Indexing -- over the file table as the Mail treatment left it, the
    // attachments (elements of the mailboxes) included.
    let files = file_refs::list_files_for_treatment(&parts::in_hand(conn), source, false).unwrap();
    println!("file table: {} files", files.len());
    let t = std::time::Instant::now();
    let indexing = indexing::ContentIndexing::new(true, true, false, None);
    indexing.prepare(&lent(&case), source).unwrap();
    let (mut mailboxes, mut texts, mut none, mut attachments, mut shown) = (0, 0, 0, 0, 0);
    for f in files.iter().filter(|f| indexing.wanted(f)) {
        let mut outs = Vec::new();
        let last =
            indexing.process_parts(fs, f, &mut buf, &cancel, &mut |_| {}, &mut |p| outs.push(p));
        outs.push(last);
        for o in &outs {
            match o {
                indexing::IndexOutcome::Docs(_, fulltext::Kind::Mail, _) => mailboxes += 1,
                indexing::IndexOutcome::Docs(..) => {
                    texts += 1;
                    if f.address.contains("!emb:") {
                        attachments += 1;
                    }
                }
                other => {
                    none += 1;
                    if f.address.contains("!emb:") && shown < 4 {
                        shown += 1;
                        let why = match other {
                            indexing::IndexOutcome::Failed(w) => w.clone(),
                            indexing::IndexOutcome::NoText => "no text".into(),
                            _ => String::new(),
                        };
                        println!("  attachment {} ({} bytes): {why}", f.name, f.size);
                    }
                }
            }
            indexing.store(&case, f.id, o).unwrap();
        }
    }
    println!(
        "indexing: {:.1} s ({mailboxes} mailbox parts, {texts} text docs of which {attachments} attachments, {none} without text) -> {:?}",
        t.elapsed().as_secs_f64(),
        fulltext::counts(case.connection(), None).unwrap()
    );
    let size = std::fs::metadata(case.path()).map(|m| m.len()).unwrap_or(0);
    println!("case file {:.1} MB", size as f64 / 1e6);

    // 3. Searches.
    for q in [
        "facture",
        "réunion",
        "\"bonne année\"",
        "fact*",
        "rapport -facture",
        "title:planning",
        "zzzzqq",
    ] {
        let t = std::time::Instant::now();
        let (hits, total) = fulltext::search(
            case.connection(),
            &Query {
                text: q.into(),
                limit: 100,
                ..Default::default()
            },
        )
        .unwrap();
        let found = fulltext::resolve(case.connection(), hits).unwrap();
        println!(
            "  {q:20} {total:6} hits, page resolved ({}) in {:.1} ms",
            found.len(),
            t.elapsed().as_secs_f64() * 1000.0
        );
    }
}

/// A reader that reads nothing: it names the picture it is given.
struct NamingReader;

impl forensics_core::ocr::PictureReader for NamingReader {
    fn recognize(
        &mut self,
        picture: &forensics_core::ocr::Gray,
    ) -> Result<forensics_core::ocr::Recognized, forensics_core::ocr::OcrError> {
        Ok(forensics_core::ocr::Recognized {
            text: format!("Reçu de paiement {}x{}", picture.width, picture.height),
            // The smallest picture is noise to the engine.
            confidence: if picture.width < 50 { 10 } else { 90 },
        })
    }
}

/// An uncompressed 24-bit BMP of one grey.
fn bmp(width: u32, height: u32) -> Vec<u8> {
    let row = (width * 3).div_ceil(4) * 4;
    let size = 54 + row * height;
    let mut v = b"BM".to_vec();
    v.extend(size.to_le_bytes());
    v.extend([0, 0, 0, 0]);
    v.extend(54u32.to_le_bytes());
    v.extend(40u32.to_le_bytes());
    v.extend(width.to_le_bytes());
    v.extend(height.to_le_bytes());
    v.extend([1, 0, 24, 0]);
    v.extend([0; 24]);
    v.extend(vec![200u8; (row * height) as usize]);
    v
}

/// A PDF whose only page is a 100 x 100 grey picture: no text.
fn scanned_pdf() -> Vec<u8> {
    let pixels = vec![230u8; 100 * 100];
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
        [b"<< /Length 30 >>\nstream\n".to_vec(), b"q 595 0 0 842 0 0 cm /Im0 Do Q".to_vec(), b"\nendstream".to_vec()].concat(),
        [
            format!("<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length {} >>\nstream\n", pixels.len()).into_bytes(),
            pixels,
            b"\nendstream".to_vec(),
        ]
        .concat(),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).bytes());
        out.extend(o);
        out.extend(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).bytes());
    for off in &offsets {
        out.extend(format!("{off:010} 00000 n \n").bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .bytes(),
    );
    out
}

/// OCR reads a picture file and a scanned PDF page, keeps what the engine is
/// sure of, stores the text it read, and is left out when not asked for.
#[test]
fn content_indexing_reads_pictures_with_ocr_when_asked() {
    use forensics_core::case::fulltext::{self, Query};
    let files: Vec<(String, Vec<u8>)> = vec![
        ("/scans/page.pdf".into(), scanned_pdf()),
        ("/scans/photo.bmp".into(), bmp(100, 80)),
        ("/scans/noise.bmp".into(), bmp(40, 40)),
        ("/docs/note.txt".into(), b"quelques mots".to_vec()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "OCR", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let run = |treatment: &indexing::ContentIndexing| {
        treatment.prepare(&lent(&case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        for (i, id) in ids.iter().enumerate() {
            let file = FileForTreatment {
                id: *id,
                address: format!("a:{}", files[i].0),
                name: rows[i].name.clone(),
                path: files[i].0.clone(),
                size: files[i].1.len() as u64,
                symlink: false,
                bomb: false,
            };
            if !treatment.wanted(&file) {
                continue;
            }
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for o in &outs {
                treatment.store(&case, *id, o).unwrap();
            }
        }
    };
    let find = |text: &str| {
        fulltext::search(
            case.connection(),
            &Query {
                text: text.into(),
                limit: 20,
                ..Default::default()
            },
        )
        .unwrap()
        .0
    };

    // Without OCR: pictures are not even visited.
    run(&indexing::ContentIndexing::with_ocr(
        true, false, false, None,
    ));
    assert!(find("paiement").is_empty());
    assert_eq!(find("mots").len(), 1);

    // With it.
    let with = indexing::ContentIndexing::with_ocr(
        true,
        false,
        false,
        Some(Box::new(|| Ok(Box::new(NamingReader)))),
    );
    run(&with);
    let hits = find("paiement");
    assert_eq!(hits.len(), 2, "{hits:?}");
    let by_file = |name: &str| {
        hits.iter()
            .find(|h| h.file_id == ids[files.iter().position(|f| f.0.ends_with(name)).unwrap()])
    };
    assert_eq!(by_file("page.pdf").unwrap().reference, "ocr:0");
    assert_eq!(by_file("photo.bmp").unwrap().reference, "ocr:0");
    assert!(by_file("noise.bmp").is_none(), "low confidence is dropped");
    // The text is kept in the case: an excerpt reads it from there.
    let text =
        fulltext::stored_text(case.connection(), by_file("photo.bmp").unwrap().doc_id).unwrap();
    assert_eq!(text.as_deref(), Some("Reçu de paiement 100x80"));
    // A rerun replaces, never duplicates.
    run(&with);
    assert_eq!(find("paiement").len(), 2);
}

/// An OCR engine that cannot start refuses the run before a file is read, with
/// its reason, instead of being started again for each picture; one that
/// starts is kept for the first picture.
#[test]
fn an_ocr_that_cannot_start_refuses_the_run() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let started = Arc::new(AtomicUsize::new(0));
    let with = |works: bool| {
        let started = started.clone();
        indexing::ContentIndexing::with_ocr(
            true,
            false,
            false,
            Some(Box::new(move || {
                started.fetch_add(1, Ordering::Relaxed);
                if works {
                    Ok(Box::new(NamingReader))
                } else {
                    Err(forensics_core::ocr::OcrError::Unavailable(
                        "no language data".into(),
                    ))
                }
            })),
        )
    };
    let why = with(false).ready().unwrap_err();
    assert!(
        why.contains("OCR") && why.contains("no language data"),
        "{why}"
    );
    assert_eq!(started.swap(0, Ordering::Relaxed), 1);
    let working = with(true);
    working.ready().unwrap();
    working.ready().unwrap();
    assert_eq!(
        started.load(Ordering::Relaxed),
        1,
        "kept, not started again"
    );
    // Without OCR there is nothing to start.
    indexing::ContentIndexing::with_ocr(true, false, false, None)
        .ready()
        .unwrap();
}

/// An advanced search keeps the first matches of an item and counts them all;
/// the item read again (`item_matches`) gives the same matches at the
/// same places, and the rest after them.
#[test]
fn an_items_text_read_again_gives_the_matches_the_search_counted() {
    use forensics_core::case::text_search;
    use forensics_core::search::text::parse_terms;
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "MORE", &std::collections::BTreeMap::new(), None).unwrap();
    let state = AppState::new();
    let source = {
        let conn = case.connection();
        let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let words: Vec<String> = (0..60).map(|i| format!("bail n{i}")).collect();
        conn.execute(
            "INSERT INTO windows_artifact (source_id, kind, title, data, created_on)
             VALUES (?1, 'prefetch', 'BAIL.EXE', ?2, 'now')",
            (
                source,
                serde_json::json!({ "notes": words.join(" ; ") }).to_string(),
            ),
        )
        .unwrap();
        source
    };
    state.replace_current_case(case);
    let treatment = text_search_treatment::TextSearch::new(
        parse_terms("bail").unwrap(),
        false,
        false,
        true,
        false,
    );
    state
        .with_case(|c| treatment.prepare(&lent(c), source).unwrap())
        .unwrap();
    treatment
        .case_rows(&state, source, &CancellationToken::new(), &mut || {})
        .unwrap();
    treatment.ended(&state, false, None);

    let (term, hit) = state
        .with_case(|c| {
            let term = text_search::list(c.connection()).unwrap()[0].terms[0].clone();
            let (page, _) = text_search::hits(c.connection(), term.id, 0, 10).unwrap();
            (term, page[0].clone())
        })
        .unwrap();
    assert_eq!(
        (term.items, term.matches),
        (1, 61),
        "60 in the notes, one in the title"
    );
    // The progress window's figure: an item a term was found in is a result.
    assert_eq!(treatment.hits(), Some(1));
    let kept = state
        .with_case(|c| text_search::matches(c.connection(), hit.0.hit.doc_id).unwrap())
        .unwrap();
    assert_eq!(kept.len(), 50);

    let (item, typed) = state
        .with_case(|c| {
            text_search::hit(c.connection(), hit.0.hit.doc_id)
                .unwrap()
                .unwrap()
        })
        .unwrap();
    let all = super::item_matches(&state, &item, &parse_terms(&typed).unwrap()[0], 100).unwrap();
    assert_eq!(all.len(), 61);
    let positions: Vec<u64> = all.iter().map(|m| m.position).collect();
    let stored: Vec<u64> = kept.iter().map(|m| m.position).collect();
    assert_eq!(&positions[..50], &stored[..]);
}

/// `FORENSICS_TEXT_SEARCH_PLAN=<case copy>|<source row>|<terms, \n-separated>`:
/// times each step the engine takes before a text search's first file
/// (`prepare` and its parts, the file list, `wanted`).
#[test]
#[ignore]
fn probe_text_search_planning() {
    use forensics_core::case::fulltext::{self, Kind};
    let Ok(spec) = std::env::var("FORENSICS_TEXT_SEARCH_PLAN") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let case = Case::open(std::path::Path::new(p[0])).unwrap();
    let conn = case.connection();
    let row: i64 = p[1].parse().unwrap();
    let terms = forensics_core::search::text::parse_terms(&p[2].replace("\\n", "\n")).unwrap();
    let time = |what: &str, at: std::time::Instant| println!("{what}: {:?}", at.elapsed());

    let at = std::time::Instant::now();
    let boxes = fulltext::mailbox_files(conn, row).unwrap();
    let mut messages = 0;
    for b in &boxes {
        messages += fulltext::mailbox_messages(conn, *b).unwrap().len();
    }
    time(
        &format!("mailboxes ({} files, {messages} messages)", boxes.len()),
        at,
    );
    let at = std::time::Instant::now();
    let ocr = fulltext::stored_texts(&parts::in_hand(conn), row).unwrap();
    time(&format!("stored_texts ({})", ocr.len()), at);
    for term in &terms {
        let at = std::time::Instant::now();
        let q = forensics_core::search::text::fts_query(term).unwrap();
        let found = fulltext::matching(&parts::in_hand(conn), row, &q)
            .unwrap()
            .docs;
        time(
            &format!("matching_docs {:?} ({})", term.text, found.len()),
            at,
        );
    }
    let at = std::time::Instant::now();
    let a = fulltext::indexed_files(&parts::in_hand(conn), row, Kind::Mail).unwrap();
    let b = fulltext::indexed_files(&parts::in_hand(conn), row, Kind::File).unwrap();
    time(&format!("indexed_files ({} + {})", a.len(), b.len()), at);

    let t = text_search_treatment::TextSearch::new(terms, true, true, true, true)
        .with_rows(true, false);
    let at = std::time::Instant::now();
    t.prepare(&lent(&case), row).unwrap();
    time("prepare (whole)", at);
    let at = std::time::Instant::now();
    let mut files = file_refs::list_files_for_treatment(&parts::in_hand(conn), row, false).unwrap();
    time(&format!("list_files_for_treatment ({})", files.len()), at);
    let at = std::time::Instant::now();
    files.retain(|f| t.wanted(f));
    time(&format!("wanted ({} kept)", files.len()), at);
}

/// A run over two sources: the engine prepares every source before it reads
/// the first one, so what the first source's `prepare` found -- its
/// mailboxes, what OCR read of its pictures -- must still be there when its
/// files are read (it was replaced by the second's: its mailbox was read as
/// a plain text file, its OCR texts not searched).
#[test]
fn a_run_over_two_sources_keeps_what_each_source_prepared() {
    use forensics_core::case::fulltext::{self, Kind, NewDoc};
    use forensics_core::case::mail as case_mail;
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "TWO", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let mut made = Vec::new();
    for name in ["vol1", "vol2"] {
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: name,
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let file = |n: &str| file_refs::NewFile {
            address: format!("a:{n}"),
            name: n.into(),
            path: format!("/{n}"),
            size_bytes: Some(10),
            ..Default::default()
        };
        let ids = file_refs::upsert_files(conn, source, None, &[file("INBOX"), file("scan.png")])
            .unwrap();
        let profile = case_mail::ensure_profile(conn, source, "thunderbird", "/p").unwrap();
        let account = case_mail::ensure_account(conn, profile, "imap.x.org").unwrap();
        let folder = case_mail::ensure_folder(conn, account, "INBOX", Some(ids[0])).unwrap();
        case_mail::insert_messages(
            conn,
            source,
            folder,
            ids[0],
            &[case_mail::NewMessage {
                offset: 0,
                length: 10,
                seq: 0,
                summary: Default::default(),
                deleted: false,
            }],
        )
        .unwrap();
        fulltext::add(
            conn,
            &[NewDoc {
                source_id: source,
                kind: Kind::File,
                file_id: ids[1],
                reference: "ocr:0".into(),
                title: "scan.png".into(),
                people: String::new(),
                body: "facture".into(),
                files: String::new(),
                stored_text: Some("facture".into()),
                seam: 0,
            }],
        )
        .unwrap();
        made.push((source, ids));
    }

    let indexing = indexing::ContentIndexing::new(true, true, false, None);
    let search = text_search_treatment::TextSearch::new(
        forensics_core::search::text::parse_terms("facture").unwrap(),
        true,
        true,
        false,
        false,
    );
    for (source, _) in &made {
        indexing.prepare(&lent(&case), *source).unwrap();
        search.prepare(&lent(&case), *source).unwrap();
    }
    for (_, ids) in &made {
        assert!(indexing.is_mailbox(ids[0]), "each source's mailbox");
        let picture = FileForTreatment {
            id: ids[1],
            address: "a:scan.png".into(),
            name: "scan.png".into(),
            path: "/scan.png".into(),
            size: 10,
            symlink: false,
            bomb: false,
        };
        assert!(search.wanted(&picture), "each source's OCR text");
    }
}

/// A text file longer than a piece (4 MiB) is one item of an advanced search:
/// its pieces' matches counted together -- one cut between two pieces once,
/// the file's name once -- at their place in the whole text, and reading it
/// again piece by piece (as "Charger les suivantes" does) gives the same.
#[test]
fn a_long_text_file_is_one_item_whatever_its_pieces() {
    use forensics_core::case::text_search;
    use forensics_core::search::text::parse_terms;
    use forensics_core::viewer::ViewerRegistry;
    let piece = 4 << 20;
    let mut text = "mot ".repeat(piece * 2 / 4 + 1_000);
    // Word starts (the filler is "mot "); the second cut by the first edge.
    for at in [100, piece - 4, piece + piece / 2] {
        text.replace_range(at..at + 7, "facture");
    }
    let bytes = text.into_bytes();
    let name = "facture-log.txt";
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "LONG", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let id = file_refs::upsert_files(
        conn,
        source,
        None,
        &[file_refs::NewFile {
            address: "a:log".into(),
            name: name.into(),
            path: format!("/{name}"),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        }],
    )
    .unwrap()[0];
    let fs = FilesFs([("a:log".to_string(), bytes.clone())].into_iter().collect());
    let file = FileForTreatment {
        id,
        address: "a:log".into(),
        name: name.into(),
        path: format!("/{name}"),
        size: bytes.len() as u64,
        symlink: false,
        bomb: false,
    };
    let terms = parse_terms("facture").unwrap();
    let treatment =
        text_search_treatment::TextSearch::new(terms.clone(), true, false, false, false);
    treatment.prepare(&lent(&case), source).unwrap();
    let mut outs = Vec::new();
    let last = treatment.process_parts(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
        &mut |p| outs.push(p),
    );
    outs.push(last);
    for o in &outs {
        treatment.store(&case, id, o).unwrap();
    }
    let search = text_search::list(conn).unwrap()[0].clone();
    text_search::finish(conn, search.id, "done", None).unwrap();
    let term = text_search::list(conn).unwrap()[0].terms[0].clone();
    // One item; the name, the start, the cut word and the second piece.
    assert_eq!((term.items, term.matches), (1, 4));
    let (page, _) = text_search::hits(conn, term.id, 0, 10).unwrap();
    let kept = text_search::matches(conn, page[0].0.hit.doc_id).unwrap();
    let positions: Vec<u64> = kept.iter().map(|m| m.position).collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "{positions:?}");
    assert!(kept.iter().all(|m| m.matched == "facture"));

    // Read again piece by piece: the same matches.
    let source: Arc<dyn DataSource> =
        Arc::new(forensics_core::datasource::memory::BytesSource::new(bytes));
    let mut again = text_search_treatment::Matches::new(&terms, 100);
    let mut pieces = 0;
    ViewerRegistry::with_defaults().index_pieces(&source, name, 4 << 20, &mut |_, body, seam| {
        pieces += 1;
        again.feed(&forensics_core::case::fulltext::NewDoc {
            source_id: 0,
            kind: forensics_core::case::fulltext::Kind::File,
            file_id: id,
            reference: String::new(),
            title: name.into(),
            people: String::new(),
            body,
            files: String::new(),
            stored_text: None,
            seam,
        });
        true
    });
    assert_eq!(pieces, 3);
    let again: Vec<u64> = again.into_first().iter().map(|m| m.position).collect();
    assert_eq!(again, positions);
}

/// The index is up to date once a whole indexing run covered what a source
/// has -- also when some files gave no text -- and stale again when rows
/// arrive after it; a run on a selection, or cancelled, covers nothing.
#[test]
fn the_index_is_up_to_date_after_a_whole_run_and_stale_when_rows_arrive() {
    use forensics_core::case::fulltext::{self, Kind};
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "STALE",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let state = AppState::new();
    let file = |n: &str| file_refs::NewFile {
        address: format!("a:{n}"),
        name: n.into(),
        path: format!("/{n}"),
        size_bytes: Some(10),
        ..Default::default()
    };
    let source = {
        let conn = case.connection();
        let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        conn.execute(
            "INSERT INTO volume_inventory (source_id, started_on, finished_on, file_count)
             VALUES (?1, 'x', 'y', 1)",
            [source],
        )
        .unwrap();
        file_refs::upsert_files(conn, source, None, &[file("a.txt"), file("b.bin")]).unwrap();
        source
    };
    state.replace_current_case(case);
    let stale = || -> Vec<Vec<Kind>> {
        state
            .with_case(|c| fulltext::stale(c.connection()).unwrap())
            .unwrap()
            .into_iter()
            .map(|s| s.kinds)
            .collect()
    };
    let run = |treatment: indexing::ContentIndexing, cancel: &CancellationToken| {
        state
            .with_case(|c| treatment.prepare(&lent(c), source).unwrap())
            .unwrap();
        treatment
            .case_rows(&state, source, cancel, &mut || {})
            .unwrap();
        treatment.finished(&state, source, cancel).unwrap();
    };

    // Never indexed.
    assert_eq!(stale(), vec![vec![Kind::File]]);
    // A run on a selection covers nothing; neither does a cancelled one.
    run(
        indexing::ContentIndexing::new(true, false, false, None).partial(),
        &CancellationToken::new(),
    );
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    run(
        indexing::ContentIndexing::new(true, false, false, None),
        &cancelled,
    );
    assert_eq!(stale(), vec![vec![Kind::File]]);
    // A whole run covers the files, whether or not they gave text.
    run(
        indexing::ContentIndexing::new(true, false, false, None),
        &CancellationToken::new(),
    );
    assert!(stale().is_empty());

    // Rows arrive: new files, then an artefact (a run of files alone doesn't
    // cover it).
    state
        .with_case(|c| {
            let conn = c.connection();
            file_refs::upsert_files(conn, source, None, &[file("c.txt")]).unwrap();
            conn.execute(
                "INSERT INTO windows_artifact (source_id, kind, title, data, created_on)
                 VALUES (?1, 'prefetch', 'CMD.EXE', '{}', 'now')",
                [source],
            )
            .unwrap();
        })
        .unwrap();
    assert_eq!(stale(), vec![vec![Kind::File, Kind::Artifact]]);
    run(
        indexing::ContentIndexing::new(true, false, true, None),
        &CancellationToken::new(),
    );
    assert!(stale().is_empty());

    // A reset forgets what was covered.
    state
        .with_case(|c| {
            forensics_core::case::reset::purge(&parts::in_hand(c.connection()), &[source]).unwrap()
        })
        .unwrap();
    let runs: i64 = state
        .with_case(|c| {
            c.connection()
                .query_row("SELECT COUNT(*) FROM fulltext_run", [], |r| r.get(0))
                .unwrap()
        })
        .unwrap();
    assert_eq!(runs, 0);
}

/// Indexing reports the bytes it reads of a file while it reads it (the
/// viewers give no progress of their own): the window's per-file lines and
/// byte total move instead of staying at 0.
#[test]
fn indexing_reports_the_bytes_it_reads_of_a_file() {
    let text = "Rendez-vous à la gare demain. ".repeat(10_000);
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "BYTES",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let id = file_refs::upsert_files(
        conn,
        source,
        None,
        &[file_refs::NewFile {
            address: "a:big.txt".into(),
            name: "big.txt".into(),
            path: "/big.txt".into(),
            size_bytes: Some(text.len() as i64),
            ..Default::default()
        }],
    )
    .unwrap()[0];
    let fs = FilesFs(
        [("a:big.txt".to_string(), text.clone().into_bytes())]
            .into_iter()
            .collect(),
    );
    let file = FileForTreatment {
        id,
        address: "a:big.txt".into(),
        name: "big.txt".into(),
        path: "/big.txt".into(),
        size: text.len() as u64,
        symlink: false,
        bomb: false,
    };
    let treatment = indexing::ContentIndexing::new(true, false, false, None);
    treatment.prepare(&lent(&case), source).unwrap();
    let mut reported = 0u64;
    let mut docs = 0;
    let last = treatment.process_parts(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |n| reported += n,
        &mut |_| docs += 1,
    );
    assert!(matches!(last, indexing::IndexOutcome::Docs(..)));
    assert!(
        reported >= text.len() as u64,
        "{reported} of {}",
        text.len()
    );
}

/// "Mail" over a Windows Live Mail storage folder: the account from its
/// `.oeaccount` file (UTF-16 XML), a message per `.eml` file in the folder
/// its path gives, the client's database kept with the profile; the
/// directory account, the calendar and a message's own elements read as no
/// message. A rerun replaces, never duplicates.
#[test]
fn mail_reads_a_windows_live_mail_store_and_a_rerun_replaces_it() {
    let base = "/Users/ann/AppData/Local/Microsoft/Windows Live Mail";
    let utf16 = |s: &str| -> Vec<u8> {
        let mut b = vec![0xFF, 0xFE];
        b.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        b
    };
    let account = utf16(
        "<?xml version=\"1.0\" encoding=\"utf-16\" ?>\r\n<MessageAccount>\r\n\
         <Account_Name type=\"SZ\">Gmail (ann)</Account_Name>\r\n\
         <IMAP_Server type=\"SZ\">imap.gmail.com</IMAP_Server>\r\n\
         <IMAP_User_Name type=\"SZ\">ann@example.org</IMAP_User_Name>\r\n\
         <IMAP_Port type=\"DWORD\">000003e1</IMAP_Port>\r\n\
         <SMTP_Email_Address type=\"SZ\">ann@example.org</SMTP_Email_Address>\r\n\
         </MessageAccount>\r\n",
    );
    let directory = utf16(
        "<?xml version=\"1.0\" encoding=\"utf-16\" ?>\r\n<MessageAccount>\r\n\
         <Account_Name type=\"SZ\">Active Directory</Account_Name>\r\n\
         <LDAP_Server type=\"SZ\">NULL</LDAP_Server>\r\n</MessageAccount>\r\n",
    );
    let eml = |subject: &str, id: &str| -> Vec<u8> {
        format!(
            "From: Bob <bob@x.org>\r\nTo: ann@example.org\r\nSubject: {subject}\r\n\
             Message-ID: <{id}>\r\nDate: Tue, 13 May 2014 16:53:20 +0000\r\n\r\nHello\r\n"
        )
        .into_bytes()
    };
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{base}/Gmail (ann)/account{{AAAA}}.oeaccount"),
            account,
        ),
        (format!("{base}/account{{BBBB}}.oeaccount"), directory),
        (format!("{base}/Mail.MSMessageStore"), vec![0u8; 64]),
        (
            format!("{base}/Gmail (ann)/Inbox/11111111-00000001.eml"),
            eml("Facture", "a@x"),
        ),
        (
            format!("{base}/Gmail (ann)/[Gmail]/Sent Mail/22222222-00000001.eml"),
            eml("Re: Facture", "b@x"),
        ),
        // An element of a message, a calendar file, another folder's .eml.
        (
            format!("{base}/Gmail (ann)/Inbox/11111111-00000001.eml/000001 Facture/a.pdf"),
            b"%PDF".to_vec(),
        ),
        (
            format!("{base}/Calendars/DBStore/WLCalendarStore.edb"),
            vec![0u8; 64],
        ),
        (
            "/Users/ann/Documents/Windows Live Mail/Inbox/x.eml".into(),
            eml("x", "c@x"),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "WLM", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );

    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    // The two account files, the database and the two messages.
    let names: Vec<&str> = (0..ids.len())
        .filter(|&i| picked.contains(&ids[i]))
        .map(|i| rows[i].name.as_str())
        .collect();
    assert_eq!(names.len(), 5, "{names:?}");
    assert!(!picked.contains(&ids[5]) && !picked.contains(&ids[6]) && !picked.contains(&ids[7]));

    let run = |case: &Case| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        for (i, id) in ids.iter().enumerate() {
            if !picked.contains(id) {
                continue;
            }
            let file = FileForTreatment {
                id: *id,
                address: format!("a:{}", files[i].0),
                name: rows[i].name.clone(),
                path: files[i].0.clone(),
                size: files[i].1.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                treatment.store(case, *id, out).unwrap();
            }
        }
        forensics_core::case::mail::thread_source(case.connection(), source).unwrap();
    };
    run(&case);
    run(&case);

    let one = |sql: &str| -> String { conn.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap() };
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        one("SELECT client || '|' || root FROM mail_profile WHERE deleted_on IS NULL"),
        format!("windows_live_mail|{base}")
    );
    // The account of the folder, named by its file; the directory account
    // is no account.
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_account WHERE deleted_on IS NULL"),
        1
    );
    assert_eq!(
        one(
            "SELECT name || '|' || email || '|' || hostname || '|' || username || '|' || kind
             FROM mail_account WHERE deleted_on IS NULL"
        ),
        "Gmail (ann)|ann@example.org|imap.gmail.com|ann@example.org|imap"
    );
    assert_eq!(
        one("SELECT group_concat(path) FROM
             (SELECT path FROM mail_folder WHERE deleted_on IS NULL ORDER BY path)"),
        "Inbox,[Gmail],[Gmail]/Sent Mail"
    );
    // A message per file, its bytes the whole file.
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_message WHERE deleted_on IS NULL"),
        2
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_message WHERE deleted_on IS NULL AND offset = 0 AND length > 50"),
        2
    );
    assert_eq!(
        one("SELECT group_concat(subject) FROM
             (SELECT subject FROM mail_message WHERE deleted_on IS NULL ORDER BY subject)"),
        "Facture,Re: Facture"
    );
    // The account files and the database are the profile's, linked once.
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_file WHERE deleted_on IS NULL AND role = 'config'"),
        4
    );
}

/// An `Envelope Index` of Apple Mail 11 with four messages: the first three are
/// the `.emlx` files of the test below (`1`, `2`, `3`), the fourth (`7`) only the
/// index has.
fn envelope_index(account: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Envelope Index");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(&format!(
        "CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT, normalized_subject TEXT);
         CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT, total_count INTEGER);
         CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, sender INTEGER, subject_prefix TEXT, subject INTEGER,
            date_sent INTEGER, date_received INTEGER, date_last_viewed INTEGER, mailbox INTEGER, flags INTEGER,
            size INTEGER, snippet TEXT);
         CREATE TABLE recipients (ROWID INTEGER PRIMARY KEY, message_id INTEGER, type INTEGER, address_id INTEGER, position INTEGER);
         CREATE TABLE attachments (ROWID INTEGER PRIMARY KEY, message INTEGER, attachment_id TEXT, name TEXT);
         INSERT INTO addresses VALUES (1, 'bob@x.org', 'Bob'), (2, 'ann@x.org', NULL), (3, 'cc@x.org', 'Carl');
         INSERT INTO subjects VALUES (1, 'Facture', 'facture'), (2, 'Relance', 'relance'), (3, 'Archive', 'archive'), (4, 'Perdu', 'perdu');
         INSERT INTO mailboxes VALUES (1, 'imap://{account}/INBOX', 2), (2, 'imap://{account}/Sent%20Messages', 1);
         INSERT INTO messages VALUES (1, 1, '', 1, 1400000000, 1500000000, 1780000000, 1, 5, 1200, 'Hello');
         INSERT INTO messages VALUES (2, 1, 'Re: ', 2, 1400000000, 1500000000, 1500000000, 1, 3, 900, NULL);
         INSERT INTO messages VALUES (3, 1, '', 3, 1400000000, 1500000000, 0, 1, 0, 700, NULL);
         INSERT INTO messages VALUES (7, 1, '', 4, 1400000020, 1500000010, 1780000050, 2, 1, 500, 'Disparu du disque');
         INSERT INTO recipients VALUES (1, 7, 0, 2, 0), (2, 7, 1, 3, 0), (3, 1, 0, 2, 0);
         INSERT INTO attachments VALUES (1, 7, 'a', 'plan.pdf');"
    ))
    .unwrap();
    drop(conn);
    std::fs::read(path).unwrap()
}

#[test]
fn mail_reads_an_apple_mail_store_and_a_rerun_replaces_it() {
    let mail = "/Users/ann/Library/Mail";
    let account = "40000004-0000-4000-8000-000000000004";
    let plist = |flags: u64| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\
             <key>date-received</key>\n<integer>1500000000</integer>\n\
             <key>flags</key>\n<integer>{flags}</integer>\n</dict>\n</plist>\n"
        )
    };
    let emlx = |subject: &str, id: &str, flags: u64| -> Vec<u8> {
        let message = format!(
            "From: Bob <bob@x.org>\r\nTo: ann@x.org\r\nSubject: {subject}\r\n\
             Message-ID: <{id}>\r\nDate: Tue, 13 May 2014 16:53:20 +0000\r\n\r\nHello\r\n"
        );
        format!("{}     \n{message}{}", message.len(), plist(flags)).into_bytes()
    };
    let messages =
        |mbox: &str, file: &str| format!("{mail}/V8/{account}/{mbox}/GUID/Data/Messages/{file}");
    let files: Vec<(String, Vec<u8>)> = vec![
        // Read and answered, read and deleted, a partial one, nothing set.
        (messages("INBOX.mbox", "1.emlx"), emlx("Facture", "a@x", 5)),
        (
            messages("INBOX.mbox", "2.partial.emlx"),
            emlx("Relance", "b@x", 3),
        ),
        (
            messages("[Gmail].mbox/All Mail.mbox", "3.emlx"),
            emlx("Archive", "c@x", 0),
        ),
        // A folder with nothing in it, the index, the account list of the mailbox.
        (
            format!("{mail}/V8/{account}/Drafts.mbox/Info.plist"),
            b"<plist/>".to_vec(),
        ),
        (
            format!("{mail}/V8/MailData/Envelope Index"),
            envelope_index(account),
        ),
        // A resource fork, an attachment, a file of another folder.
        (
            format!("{}/:rsrc", messages("INBOX.mbox", "1.emlx")),
            vec![1u8; 8],
        ),
        (
            format!("{mail}/V8/{account}/INBOX.mbox/GUID/Data/Attachments/1/2/a.jpg"),
            vec![2u8; 8],
        ),
        (
            "/Users/ann/Documents/Mail/x.emlx".into(),
            emlx("x", "d@x", 0),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "AM", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Mac").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    // Three messages, the folder's file and the index: not the fork, the attachment, the stranger.
    assert_eq!(picked.len(), 5, "{picked:?}");
    assert!((5..8).all(|i| !picked.contains(&ids[i])));

    let run = |case: &Case| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        for (i, id) in ids.iter().enumerate() {
            if !picked.contains(id) {
                continue;
            }
            let file = FileForTreatment {
                id: *id,
                address: format!("a:{}", files[i].0),
                name: rows[i].name.clone(),
                path: files[i].0.clone(),
                size: files[i].1.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                treatment.store(case, *id, out).unwrap();
            }
        }
        forensics_core::case::mail::thread_source(case.connection(), source).unwrap();
        forensics_core::case::mail::reconcile_apple_index(case.connection(), source).unwrap();
    };
    run(&case);
    run(&case);

    let one = |sql: &str| -> String { conn.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap() };
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        one("SELECT client || '|' || root FROM mail_profile WHERE deleted_on IS NULL"),
        format!("apple_mail|{mail}")
    );
    // Apple Mail's index: a row a message, a rerun replaces them, and each says whether
    // the `.emlx` files hold its message (the fourth, 7, is the index's alone).
    assert_eq!(
        count("SELECT COUNT(*) FROM windows_artifact WHERE kind = 'apple_mail.index' AND deleted_on IS NULL"),
        4
    );
    assert_eq!(
        one("SELECT group_concat(json_extract(data, '$.rowid') || ':' || json_extract(data, '$.state'), '|') FROM
             (SELECT data FROM windows_artifact WHERE kind = 'apple_mail.index' AND deleted_on IS NULL
              ORDER BY json_extract(data, '$.rowid'))"),
        "1:in the mailbox|2:in the mailbox|3:in the mailbox|7:not in the mailbox"
    );
    assert_eq!(
        one("SELECT json_extract(data, '$.subject') || '|' || json_extract(data, '$.from') || '|' ||
                    json_extract(data, '$.to') || '|' || json_extract(data, '$.cc') || '|' ||
                    json_extract(data, '$.folder') || '|' || json_extract(data, '$.last_viewed') || '|' ||
                    json_extract(data, '$.attachments[0]') || '|' || json_extract(data, '$.flag_names')
             FROM windows_artifact WHERE kind = 'apple_mail.index' AND json_extract(data, '$.rowid') = 7
               AND deleted_on IS NULL"),
        "Perdu|Bob <bob@x.org>|ann@x.org|Carl <cc@x.org>|Sent Messages|2026-05-28 20:27:30|plan.pdf|read"
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_account WHERE deleted_on IS NULL"),
        1
    );
    // The folders, the empty one (Drafts) and the nested one included.
    assert_eq!(
        one("SELECT group_concat(path) FROM
             (SELECT path FROM mail_folder WHERE deleted_on IS NULL ORDER BY path)"),
        "Drafts,INBOX,[Gmail],[Gmail]/All Mail"
    );
    // A message per file, the bytes of the message only: after the byte count line, before the plist.
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_message WHERE deleted_on IS NULL"),
        3
    );
    let (offset, length): (i64, i64) = conn
        .query_row(
            "SELECT offset, length FROM mail_message WHERE subject = 'Facture'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let bytes = &files[0].1;
    assert!(bytes[offset as usize..].starts_with(b"From: Bob"));
    assert!(bytes[(offset + length) as usize..].starts_with(b"<?xml"));
    // The client's flags: read and answered; read and "deleted"; nothing. Its date
    // received only fills a message with no date of its own.
    assert_eq!(
        one("SELECT group_concat(subject || ':' || flags || ':' || deleted) FROM
             (SELECT subject, flags, deleted FROM mail_message WHERE deleted_on IS NULL ORDER BY subject)"),
        "Archive:0:0,Facture:3:0,Relance:2097153:1"
    );
    // The index is the profile's, linked once; the folder's own file too.
    assert_eq!(
        count("SELECT COUNT(*) FROM mail_file WHERE deleted_on IS NULL AND role = 'config'"),
        2
    );
}

/// `FORENSICS_APPLE_MAIL_DIR=<a folder of a user's files, `Users/<name>/Library/Mail/...`>`:
/// the Mail treatment on a real Apple Mail profile, then what the index and the
/// mailbox came to. `FORENSICS_APPLE_MAIL_DROP=<n>` leaves the first `n` `.emlx`
/// files out, as if they were gone.
#[test]
#[ignore]
fn real_apple_mail_profile_is_read_with_its_index() {
    let Ok(root) = std::env::var("FORENSICS_APPLE_MAIL_DIR") else {
        return;
    };
    let drop: usize = std::env::var("FORENSICS_APPLE_MAIL_DROP")
        .ok()
        .and_then(|d| d.parse().ok())
        .unwrap_or(0);
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut paths = Vec::new();
    walk(std::path::Path::new(&root), &mut paths);
    paths.sort();
    let mut dropped = 0;
    let files: Vec<(String, Vec<u8>)> = paths
        .iter()
        .filter_map(|p| {
            let virtual_path = p.to_string_lossy().replacen(&root, "", 1);
            if virtual_path.ends_with(".emlx") && dropped < drop {
                dropped += 1;
                return None;
            }
            Some((virtual_path, std::fs::read(p).unwrap()))
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "AM", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Mac").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    treatment.prepare(&lent(&case), source).unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    for (i, id) in ids.iter().enumerate() {
        if !picked.contains(id) {
            continue;
        }
        let file = FileForTreatment {
            id: *id,
            address: format!("a:{}", files[i].0),
            name: rows[i].name.clone(),
            path: files[i].0.clone(),
            size: files[i].1.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
            outs.push(p)
        });
        outs.push(last);
        for out in &outs {
            treatment.store(&case, *id, out).unwrap();
        }
    }
    let reconciled =
        forensics_core::case::mail::reconcile_apple_index(case.connection(), source).unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    println!(
        "{} files picked, {} messages, {} index rows: {reconciled:?}",
        picked.len(),
        count("SELECT COUNT(*) FROM mail_message WHERE deleted_on IS NULL"),
        count("SELECT COUNT(*) FROM windows_artifact WHERE kind = 'apple_mail.index' AND deleted_on IS NULL"),
    );
    println!(
        "last opened: {} rows with a date",
        count("SELECT COUNT(*) FROM windows_artifact WHERE kind = 'apple_mail.index' AND json_extract(data, '$.last_viewed') IS NOT NULL")
    );
}

/// `FORENSICS_THUNDERBIRD_PROFILE=<profile folder>`: the Mail treatment on the
/// profile's own files (`prefs.js`, `key4.db`/`key3.db`, `logins.json`/
/// `signons.sqlite`), then the saved logins decrypted with the empty master
/// password (the case's secrets are empty here). Never prints a password.
#[test]
#[ignore]
fn real_thunderbird_profile_logins_are_decrypted() {
    let Ok(profile) = std::env::var("FORENSICS_THUNDERBIRD_PROFILE") else {
        return;
    };
    let base = "/Users/u/AppData/Roaming/Thunderbird/Profiles/p.default";
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for name in [
        "prefs.js",
        "key4.db",
        "key3.db",
        "logins.json",
        "signons.sqlite",
    ] {
        if let Ok(bytes) = std::fs::read(std::path::Path::new(&profile).join(name)) {
            files.push((format!("{base}/{name}"), bytes));
        }
    }
    assert!(!files.is_empty(), "no profile file in {profile}");
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "TB", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    treatment.prepare(&lent(&case), source).unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    for (i, id) in ids.iter().enumerate() {
        if !picked.contains(id) {
            continue;
        }
        let file = FileForTreatment {
            id: *id,
            address: format!("a:{}", files[i].0),
            name: rows[i].name.clone(),
            path: files[i].0.clone(),
            size: files[i].1.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
            outs.push(p)
        });
        outs.push(last);
        for out in &outs {
            println!("{}: {}", rows[i].name, treatment.tally(out));
            treatment.store(&case, *id, out).unwrap();
        }
    }
    let profiles = forensics_core::case::mail::profiles_of_source(conn, source).unwrap();
    assert_eq!(profiles.len(), 1, "one profile");
    let outcome = forensics_core::case::mail::decrypt_logins(conn, profiles[0], &[]).unwrap();
    println!("{outcome:?}");
    assert!(matches!(
        outcome,
        forensics_core::case::mail::LoginsOutcome::Decrypted { .. }
    ));
}

/// `FORENSICS_COMMS_DIR=<a copy of a user's AppData\Local\Comms folder>`:
/// the Mail treatment over Windows 10's Mail app files (`UnistoreDB\store.vol`
/// and the body files), the way the application runs it; then each message is
/// built as the viewer builds it.
#[test]
#[ignore]
fn real_windows_mail_store_is_read() {
    let Ok(dir) = std::env::var("FORENSICS_COMMS_DIR") else {
        return;
    };
    let base = "/Users/u/AppData/Local/Comms";
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    fn walk(dir: &std::path::Path, rel: &str, out: &mut Vec<(String, Vec<u8>)>, base: &str) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = format!("{rel}/{name}");
            if e.path().is_dir() {
                walk(&e.path(), &path, out, base);
            } else {
                out.push((format!("{base}{path}"), std::fs::read(e.path()).unwrap()));
            }
        }
    }
    walk(std::path::Path::new(&dir), "", &mut files, base);
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "WM", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    assert_eq!(picked.len(), 1, "only store.vol is a candidate");
    treatment.prepare(&lent(&case), source).unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    for (i, id) in ids.iter().enumerate() {
        if !picked.contains(id) {
            continue;
        }
        let file = FileForTreatment {
            id: *id,
            address: format!("a:{}", files[i].0),
            name: rows[i].name.clone(),
            path: files[i].0.clone(),
            size: files[i].1.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
            outs.push(p)
        });
        outs.push(last);
        for out in &outs {
            println!("{}: {}", rows[i].name, treatment.tally(out));
            treatment.store(&case, *id, out).unwrap();
        }
    }
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    let messages = count("SELECT COUNT(*) FROM mail_message WHERE deleted_on IS NULL");
    let with_body = count(
        "SELECT COUNT(*) FROM mail_message m JOIN file_ref f ON f.id = m.file_id
         WHERE m.deleted_on IS NULL AND f.path LIKE '%1013.dat'",
    );
    println!(
        "{messages} messages, {with_body} with a body file, {} folders, {} accounts",
        count("SELECT COUNT(*) FROM mail_folder WHERE deleted_on IS NULL"),
        count("SELECT COUNT(*) FROM mail_account WHERE deleted_on IS NULL"),
    );
    assert_eq!(messages, 27);
    // Every message of this image has its body file (rows spelled as the app does).
    assert_eq!(with_body, 27);
    // The artefacts of the database's other tables, stored by the same run.
    let artifacts = forensics_core::case::windows_artifacts::kind_counts(conn).unwrap();
    println!("artefacts: {artifacts:?}");
    assert_eq!(artifacts.get("windows_mail.contacts"), Some(&5));
    assert!(artifacts
        .get("windows_mail.folders")
        .is_some_and(|n| *n > 10));
    // What the viewer reads for a message with a body.
    let (path, offset, length, subject): (String, i64, i64, String) = conn
        .query_row(
            "SELECT f.path, m.offset, m.length, m.subject FROM mail_message m
             JOIN file_ref f ON f.id = m.file_id
             WHERE m.deleted_on IS NULL AND f.path LIKE '%1013.dat' ORDER BY m.id LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    let body = &files.iter().find(|(p, _)| *p == path).unwrap().1;
    let built = forensics_core::mail::windows_mail::synthesize(
        &forensics_core::mail::windows_mail::Headers {
            subject: &subject,
            from_name: "",
            from_addr: "a@x.org",
            to: "",
            cc: "",
            date: None,
            message_id: "",
            extra: &[],
        },
        &body[offset as usize..(offset + length) as usize],
        &[],
    );
    let detail = forensics_core::mail::message::detail(&built).expect("a readable message");
    assert!(
        detail.html.as_deref().is_some_and(|h| h.len() > 100),
        "its HTML body"
    );

    // Message 5's attachment: listed by the database, its bytes found by name.
    let store = &files
        .iter()
        .find(|(p, _)| p.ends_with("/UnistoreDB/store.vol"))
        .unwrap()
        .1;
    let db = forensics_core::ese::Database::open(std::sync::Arc::new(
        forensics_core::datasource::memory::BytesSource::new(store.clone()),
    ))
    .unwrap();
    let list = forensics_core::mail::windows_mail::attachments_of(&db, 5);
    assert_eq!(list.len(), 1);
    let file = forensics_core::mail::windows_mail::attachment_file_name(list[0].row_id);
    let data = &files
        .iter()
        .find(|(p, _)| p.ends_with(&file))
        .expect("its data file")
        .1;
    let built = forensics_core::mail::windows_mail::synthesize(
        &forensics_core::mail::windows_mail::Headers {
            subject: "ta femme",
            from_name: "",
            from_addr: "a@x.org",
            to: "",
            cc: "",
            date: None,
            message_id: "",
            extra: &[],
        },
        &[],
        &[forensics_core::mail::windows_mail::Part {
            info: &list[0],
            data: Some(data),
        }],
    );
    let detail = forensics_core::mail::message::detail(&built).unwrap();
    assert_eq!(detail.attachments.len(), 1);
    println!(
        "attachment {:?}, {} bytes",
        detail.attachments[0].name, detail.attachments[0].size
    );
    assert_eq!(detail.attachments[0].size, data.len() as u64);

    // Every message with attachments, as the viewer lists and opens them.
    for m in [5, 9, 14, 26, 7, 13] {
        let list = forensics_core::mail::windows_mail::attachments_of(&db, m);
        let parts: Vec<(usize, Option<&Vec<u8>>)> = list
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let f = forensics_core::mail::windows_mail::attachment_file_name(a.row_id);
                (
                    i,
                    files.iter().find(|(p, _)| p.ends_with(&f)).map(|(_, b)| b),
                )
            })
            .collect();
        let headers = forensics_core::mail::windows_mail::Headers {
            subject: "s",
            from_name: "",
            from_addr: "a@x.org",
            to: "",
            cc: "",
            date: None,
            message_id: "",
            extra: &[],
        };
        let built = forensics_core::mail::windows_mail::synthesize(
            &headers,
            &[],
            &list
                .iter()
                .zip(&parts)
                .map(|(info, (_, d))| forensics_core::mail::windows_mail::Part {
                    info,
                    data: d.map(|v| v.as_slice()),
                })
                .collect::<Vec<_>>(),
        );
        let shown = forensics_core::mail::message::attachment_list(&built);
        println!(
            "message {m}: listed {} -> shown {:?}",
            list.len(),
            shown
                .iter()
                .map(|a| (a.name.clone(), a.size, a.inline, a.mime.clone()))
                .collect::<Vec<_>>()
        );
        for a in &shown {
            let (name, mime, bytes) =
                forensics_core::mail::message::attachment_bytes(&built, a.index).expect("opens");
            println!("   opens {name:?} {mime} {} bytes", bytes.len());
        }
    }

    // The content index: every message, subject and body.
    let indexing = indexing::ContentIndexing::new(false, true, false, None);
    indexing.prepare(&lent(&case), source).unwrap();
    let file_of = |i: usize| FileForTreatment {
        id: ids[i],
        address: format!("a:{}", files[i].0),
        name: rows[i].name.clone(),
        path: files[i].0.clone(),
        size: files[i].1.len() as u64,
        symlink: false,
        bomb: false,
    };
    for (i, id) in ids.iter().enumerate() {
        if !indexing.wanted(&file_of(i)) {
            continue;
        }
        let mut outs = Vec::new();
        let last =
            indexing.process_parts(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {}, &mut |p| {
                outs.push(p)
            });
        outs.push(last);
        for o in &outs {
            indexing.store(&case, *id, o).unwrap();
        }
    }
    let mail_docs = forensics_core::case::fulltext::counts(conn, Some(source))
        .unwrap()
        .mail;
    println!("{mail_docs} messages indexed");
    assert_eq!(mail_docs, 27);
    let find = |text: &str| {
        forensics_core::case::fulltext::search(
            conn,
            &forensics_core::case::fulltext::Query {
                text: text.into(),
                limit: 20,
                ..Default::default()
            },
        )
        .unwrap()
        .0
    };
    // A subject (a message with no body file) and a word of a body.
    assert!(!find("Alerte de sécurité").is_empty(), "a subject");
    assert!(!find("astuces").is_empty(), "a subject with a body");
    let found = find("Gmail");
    println!("'Gmail': {} hits", found.len());
    assert!(found.len() >= 3);
}

/// A big archive or document is a step of the bar of its own size, the other
/// files a glance; the bytes taken from it while it is read are reported.
#[test]
fn inclusions_weigh_what_they_read_and_report_the_bytes() {
    let file = |name: &str| FileForTreatment {
        id: 1,
        address: "a".into(),
        name: name.into(),
        path: format!("/{name}"),
        size: 5_000,
        symlink: false,
        bomb: false,
    };
    assert_eq!(
        ArchiveInclusion::default().weight(&file("backup.tar.gz")),
        5_000
    );
    assert_eq!(ArchiveInclusion::default().weight(&file("notes.txt")), 1);
    assert_eq!(
        EmbeddedInclusion::default().weight(&file("report.docx")),
        5_000
    );
    assert_eq!(EmbeddedInclusion::default().weight(&file("notes.txt")), 1);

    let read = Arc::new(AtomicU64::new(0));
    let source: Arc<dyn DataSource> = Arc::new(CountingSource::new(
        Arc::new(forensics_core::datasource::memory::BytesSource::new(
            vec![0u8; 1_000],
        )),
        read.clone(),
    ));
    let mut reported = Vec::new();
    let out = with_read_progress(&read, &mut |n| reported.push(n), 1 << 20, move || {
        let mut buf = [0u8; 400];
        source.read_at(0, &mut buf).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(450));
        source.read_at(400, &mut buf).unwrap();
        "done"
    });
    assert_eq!(out, "done");
    // Reported while it worked (more than once) and in full at the end.
    assert!(reported.len() >= 2, "{reported:?}");
    assert_eq!(reported.iter().sum::<u64>(), 800);
}

/// The Mail treatment over a Thunderbird profile's calendar databases: the
/// events and tasks of each copy become artefacts pointing at their file, a
/// second run replaces them without touching the other copy's.
#[test]
fn mail_reads_thunderbird_calendars_and_a_rerun_keeps_each_copy() {
    let profile = "/home/ann/.thunderbird/ab12cd34.default";
    let calendar = |title: &str| -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(&format!(
            "CREATE TABLE cal_events (cal_id TEXT, id TEXT, time_created INTEGER, last_modified INTEGER,
               title TEXT, priority INTEGER, privacy TEXT, ical_status TEXT, flags INTEGER,
               event_start INTEGER, event_end INTEGER, event_stamp INTEGER, event_start_tz TEXT,
               event_end_tz TEXT, recurrence_id INTEGER, recurrence_id_tz TEXT, alarm_last_ack INTEGER,
               offline_journal INTEGER);
             INSERT INTO cal_events (cal_id, id, title, flags, event_start, event_start_tz)
               VALUES ('c1', 'e1', '{title}', 0, 1700006400000000, 'UTC');"
        ))
        .unwrap();
        drop(con);
        std::fs::read(path).unwrap()
    };
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{profile}/prefs.js"),
            b"user_pref(\"x\", 1);".to_vec(),
        ),
        (
            format!("{profile}/calendar-data/local.sqlite"),
            calendar("Local one"),
        ),
        (
            format!("{profile}/calendar-data/cache.sqlite"),
            calendar("Cached one"),
        ),
        (
            format!("{profile}/places.sqlite"),
            calendar("Not a calendar"),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "CAL", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    // The two calendar databases and the settings; never places.sqlite.
    assert!(
        picked.contains(&ids[1]) && picked.contains(&ids[2]),
        "{picked:?}"
    );
    assert!(!picked.contains(&ids[3]));

    let run = |case: &Case, which: &[usize]| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        for &i in which {
            let file = FileForTreatment {
                id: ids[i],
                address: format!("a:{}", files[i].0),
                name: rows[i].name.clone(),
                path: files[i].0.clone(),
                size: files[i].1.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                treatment.store(case, ids[i], out).unwrap();
            }
        }
    };
    let titles = |conn: &rusqlite::Connection| -> Vec<(String, String)> {
        let mut st = conn
            .prepare(
                // The origin path as read (stored only when not its file's own).
                "SELECT title, COALESCE(origin_path, (SELECT path FROM file_ref f WHERE f.id = origin_file_id))
                 FROM windows_artifact
                 WHERE kind = 'thunderbird.calendar' AND deleted_on IS NULL ORDER BY title",
            )
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    run(&case, &[1, 2]);
    run(&case, &[1]);
    let found = titles(conn);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].0, "Cached one");
    assert!(found[0].1.ends_with("/calendar-data/cache.sqlite"));
    assert_eq!(found[1].0, "Local one");
    assert!(found[1].1.ends_with("/calendar-data/local.sqlite"));
}

/// The Mail treatment lists the OpenPGP keys a profile's keyrings hold, in
/// the profile's data, and reading again replaces them.
#[test]
fn mail_lists_the_openpgp_keys_of_a_profile() {
    let profile = "/home/ann/.thunderbird/ab12cd34.default";
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{profile}/secring.gpg"),
            include_bytes!("../../../../crates/forensics-core/testdata/pgp/test.sec.asc").to_vec(),
        ),
        (
            format!("{profile}/pubring.gpg"),
            include_bytes!("../../../../crates/forensics-core/testdata/pgp/test.pub.asc").to_vec(),
        ),
        (format!("{profile}/notes.txt"), b"hello".to_vec()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "PGP", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = MailArtifacts::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    assert!(picked.contains(&ids[0]) && picked.contains(&ids[1]) && !picked.contains(&ids[2]));
    let run = |case: &Case| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        for i in [0usize, 1] {
            let file = FileForTreatment {
                id: ids[i],
                address: format!("a:{}", files[i].0),
                name: rows[i].name.clone(),
                path: files[i].0.clone(),
                size: files[i].1.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                treatment.store(case, ids[i], out).unwrap();
            }
        }
    };
    run(&case);
    run(&case);
    let data: String = conn
        .query_row("SELECT data FROM mail_profile LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let data: serde_json::Value = serde_json::from_str(&data).unwrap();
    let keys = data["pgpKeys"].as_array().unwrap();
    assert_eq!(
        keys.len(),
        2,
        "one secret and one public key, once however many runs: {keys:?}"
    );
    let secret = keys.iter().find(|k| k["secret"] == true).unwrap();
    assert_eq!(
        secret["fingerprint"],
        "E5F2B378700E6382F39E9D426A00C15D75C55E92"
    );
    assert_eq!(secret["userIds"][0], "Test Key <test@example.org>");
    assert!(secret["file"].as_str().unwrap().ends_with("/secring.gpg"));
    assert!(keys.iter().any(|k| k["secret"] == false));
}

/// A volume of files by path, reachable by address too (`a:<path>`).
struct PathFs(std::collections::HashMap<String, Vec<u8>>);

impl FileSystem for PathFs {
    fn info(&self) -> Result<forensics_core::filesystem::FsInfo, ForensicsError> {
        unimplemented!()
    }
    fn name_compare(&self) -> forensics_core::filesystem::NameCompare {
        forensics_core::filesystem::NameCompare::Insensitive
    }
    fn read_dir(
        &self,
        _: &str,
    ) -> Result<Vec<forensics_core::filesystem::DirEntry>, ForensicsError> {
        Err(ForensicsError::FileSystem("no such folder".into()))
    }
    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }
    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let key = address.and_then(|a| a.strip_prefix("a:")).unwrap_or(path);
        let bytes = self
            .0
            .get(key)
            .ok_or_else(|| ForensicsError::FileSystem("no such file".into()))?;
        Ok(Box::new(
            forensics_core::datasource::memory::BytesSource::new(bytes.clone()),
        ))
    }
    fn read_dir_raw(
        &self,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<forensics_core::filesystem::DirEntry>, ForensicsError> {
        unimplemented!()
    }
}

/// "Indexer le contenu" with its option: an OpenPGP message of a profile that
/// holds the key (the passphrase is a secret of the case) is indexed by what
/// it says -- its protected subject and its body -- and, without the option,
/// only by its envelope.
#[test]
fn indexing_decrypts_openpgp_messages_when_asked() {
    use forensics_core::case::fulltext::{self, Kind, Query};
    let profile = "/home/ann/.thunderbird/ab12cd34.default";
    let armor = include_str!("../../../../crates/forensics-core/testdata/pgp/inner.eml.asc");
    let mbox = format!(
        "From - Wed Oct  7 10:00:00 2026\nX-Mozilla-Status: 0001\nFrom: Ann <ann@x.org>\nTo: bob@x.org\n\
         Subject: ...\nMessage-ID: <e1@x>\nDate: Wed, 7 Oct 2026 10:00:00 +0000\nMIME-Version: 1.0\n\
         Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"B\"\n\n\
         --B\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\
         --B\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\n\n{armor}\n--B--\n\n\
         From - Wed Oct  7 10:01:00 2026\nX-Mozilla-Status: 0001\nFrom: Ann <ann@x.org>\nTo: bob@x.org\n\
         Subject: lunch\nMessage-ID: <e2@x>\nDate: Wed, 7 Oct 2026 10:01:00 +0000\n\nsandwich\n\n"
    );
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{profile}/prefs.js"),
            b"user_pref(\"mail.accountmanager.accounts\", \"account1\");\nuser_pref(\"mail.server.server1.hostname\", \"imap.x.org\");\n".to_vec(),
        ),
        (
            format!("{profile}/secring.gpg"),
            include_bytes!("../../../../crates/forensics-core/testdata/pgp/test.sec.asc").to_vec(),
        ),
        (format!("{profile}/ImapMail/imap.x.org/INBOX"), mbox.into_bytes()),
    ];
    let words = |text: &str, conn: &rusqlite::Connection| {
        fulltext::search(
            conn,
            &Query {
                text: text.into(),
                kinds: vec![Kind::Mail],
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap()
        .1
    };
    for decrypt in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let case =
            Case::create(dir.path(), "IDX", &std::collections::BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let rows: Vec<file_refs::NewFile> = files
            .iter()
            .map(|(path, bytes)| file_refs::NewFile {
                address: format!("a:{path}"),
                name: path.rsplit('/').next().unwrap().into(),
                path: path.clone(),
                size_bytes: Some(bytes.len() as i64),
                ..Default::default()
            })
            .collect();
        let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
        let fs = PathFs(files.iter().cloned().collect());
        forensics_core::case::secrets::add_secret(
            conn,
            "password",
            "correct horse",
            b"correct horse",
        )
        .unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        let file_of = |i: usize| FileForTreatment {
            id: ids[i],
            address: format!("a:{}", files[i].0),
            name: rows[i].name.clone(),
            path: files[i].0.clone(),
            size: files[i].1.len() as u64,
            symlink: false,
            bomb: false,
        };

        // The Mail treatment reads the profile, then the content is indexed.
        let mail = MailArtifacts::default();
        mail.prepare(&lent(&case), source).unwrap();
        for i in [0, 2] {
            let mut outs = Vec::new();
            let last =
                mail.process_parts(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                mail.store(&case, ids[i], out).unwrap();
            }
        }
        let encrypted: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM mail_message WHERE pgp = 'encrypted'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(encrypted, 1);
        // The list shows the real subject, the stored one stays beside it.
        let (stored, clear): (String, Option<String>) = conn
            .query_row(
                "SELECT subject, subject_clear FROM mail_message WHERE pgp = 'encrypted'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (stored.as_str(), clear.as_deref()),
            ("...", Some("protected"))
        );
        let listed: String = conn
            .query_row(
                "SELECT id FROM mail_message WHERE pgp = 'encrypted'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|id| {
                forensics_core::case::mail_query::row(conn, id)
                    .unwrap()
                    .unwrap()
                    .subject
            })
            .unwrap();
        assert_eq!(listed, "protected");

        // A case read before the subject was kept: the index learns it.
        conn.execute("UPDATE mail_message SET subject_clear = NULL", [])
            .unwrap();
        let indexing = indexing::ContentIndexing::new(false, true, false, None).decrypting(decrypt);
        indexing.prepare(&lent(&case), source).unwrap();
        let out = indexing.process(&fs, &file_of(2), &mut buf, &cancel, &mut |_| {});
        indexing.store(&case, ids[2], &out).unwrap();
        let learned: Option<String> = conn
            .query_row(
                "SELECT subject_clear FROM mail_message WHERE pgp = 'encrypted'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            learned.as_deref(),
            decrypt.then_some("protected"),
            "decrypt={decrypt}"
        );

        assert_eq!(words("sandwich", conn), 1, "decrypt={decrypt}");
        let protected = if decrypt { 1 } else { 0 };
        assert_eq!(
            words("protected", conn),
            protected,
            "protected subject, decrypt={decrypt}"
        );
        assert_eq!(
            words("secret", conn),
            protected,
            "decrypted body, decrypt={decrypt}"
        );

        // The Mail treatment asked not to open the encrypted messages: no key
        // is read, the list keeps the envelope's subject.
        let mail = MailArtifacts::default().decrypting(false);
        mail.prepare(&lent(&case), source).unwrap();
        for i in [0, 2] {
            let mut outs = Vec::new();
            let last =
                mail.process_parts(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for out in &outs {
                mail.store(&case, ids[i], out).unwrap();
            }
        }
        let kept: (String, Option<String>) = conn
            .query_row(
                "SELECT subject, subject_clear FROM mail_message
                 WHERE pgp = 'encrypted' AND deleted_on IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((kept.0.as_str(), kept.1), ("...", None), "decrypting off");
    }
}

/// A folder's `.msf` index gives the messages its mailbox does not hold.
#[test]
fn a_folder_index_gives_the_messages_the_mailbox_lacks() {
    let msf = "< <(a=c)> (81=subject)(82=sender)(83=message-id)(86=date)(88=flags)(9D=msgOffset)\n\
        (CD=preview)(80=ns:msg:db:row:scope:msgs:all)>\n\
        <(A3=In both)(A4=Ann <ann@x.org>)(A5=6abfc0c4)(A6=Start of the text)(A7=Removed)\n\
        (A8=<both@x>)(A9=<gone@x>)(AA=<lost@x>)(AB=Lost)(AC=<only@x>)(AD=Only here)>\n\
        {1:^80 {(k^97:c)(s=9)}\n\
        [1C6A(^88=1)(^82^A4)(^81^A3)(^83^A8)(^86^A5)(^CD^A6)]\n\
        [1C6B(^88=1)(^81^A7)(^83^A9)]\n\
        [1C6D(^88=1)(^9D=2a0)(^81^AB)(^83^AA)]\n\
        [1C6E(^88=1)(^81^AD)(^83^AC)(^82^A4)]\n\
        }\n\
        {1:^80 -1C6B }\n";
    // The mailbox has one of the messages (an IMAP folder, its message `both`).
    let mbox = "From - Mon Mar  2 10:00:00 2026\nFrom: <ann@x.org>\nSubject: In both\n\
        Message-ID: <BOTH@x>\nDate: Mon, 02 Mar 2026 10:00:00 +0000\n\nbody\n\n";
    let profile = "/home/u/.thunderbird/x.default";
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{profile}/prefs.js"),
            b"user_pref(\"mail.accountmanager.accounts\", \"account1\");\nuser_pref(\"mail.server.server1.hostname\", \"imap.x.org\");\n".to_vec(),
        ),
        (format!("{profile}/ImapMail/imap.x.org/INBOX"), mbox.as_bytes().to_vec()),
        (format!("{profile}/ImapMail/imap.x.org/INBOX.msf"), msf.as_bytes().to_vec()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "MSF", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = PathFs(files.iter().cloned().collect());
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    // Twice: a second run replaces what the first gave.
    for _ in 0..2 {
        let mail = MailArtifacts::default();
        mail.prepare(&lent(&case), source).unwrap();
        for (i, (path, bytes)) in files.iter().enumerate() {
            let file = FileForTreatment {
                id: ids[i],
                address: format!("a:{path}"),
                name: rows[i].name.clone(),
                path: path.clone(),
                size: bytes.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last = mail.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                outs.push(p)
            });
            outs.push(last);
            for out in &outs {
                mail.store(&case, ids[i], out).unwrap();
            }
        }
        // What `finished` does: the index's rows compared with the mailbox read.
        let done = forensics_core::case::mail::reconcile_folder_indexes(conn, source).unwrap();
        assert_eq!((done.dropped, done.missing), (1, 1), "{done:?}");
        let found: Vec<(String, String)> = conn
            .prepare(
                "SELECT json_extract(data, '$.subject'), json_extract(data, '$.state')
                 FROM windows_artifact WHERE kind = 'thunderbird.index' AND deleted_on IS NULL
                 ORDER BY json_extract(data, '$.subject')",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // "In both" is the mailbox's own row (gone); the others are the index's.
        assert_eq!(
            found,
            [
                (
                    "Lost".into(),
                    "stored in the index, not in the mailbox".into()
                ),
                ("Only here".into(), "header only".into()),
                ("Removed".into(), "removed from the index".into()),
            ]
        );
    }
}

/// The `Autocrypt` headers of a mailbox's messages are its correspondents' keys.
#[test]
fn a_mailbox_gives_the_autocrypt_keys_its_headers_carried() {
    let key = include_str!("../../../../crates/forensics-core/testdata/pgp/test.pub.autocrypt.b64");
    let message = |from: &str, date: &str, with_key: bool| {
        let header = if with_key {
            format!("Autocrypt: addr={from}; prefer-encrypt=mutual; keydata=\n {key}\n")
        } else {
            String::new()
        };
        format!(
            "From - Mon Mar  2 10:00:00 2026\nFrom: <{from}>\nTo: <me@x.org>\nSubject: s\nDate: {date}\nMessage-ID: <{date}@x>\n{header}\nbody\n"
        )
    };
    let mbox = [
        message("ann@x.org", "Mon, 02 Mar 2026 10:00:00 +0000", true),
        message("ann@x.org", "Tue, 05 May 2026 18:30:00 +0000", true),
        message("bob@x.org", "Wed, 06 May 2026 08:00:00 +0000", false),
    ]
    .concat();
    let profile = "/home/u/.thunderbird/x.default";
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{profile}/prefs.js"),
            b"user_pref(\"mail.accountmanager.accounts\", \"account1\");\nuser_pref(\"mail.server.server1.hostname\", \"imap.x.org\");\n".to_vec(),
        ),
        (format!("{profile}/ImapMail/imap.x.org/INBOX"), mbox.into_bytes()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "AC", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = PathFs(files.iter().cloned().collect());
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    for _ in 0..2 {
        let mail = MailArtifacts::default();
        mail.prepare(&lent(&case), source).unwrap();
        for (i, (path, bytes)) in files.iter().enumerate() {
            let file = FileForTreatment {
                id: ids[i],
                address: format!("a:{path}"),
                name: rows[i].name.clone(),
                path: path.clone(),
                size: bytes.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last = mail.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                outs.push(p)
            });
            outs.push(last);
            for out in &outs {
                mail.store(&case, ids[i], out).unwrap();
            }
        }
        let found: Vec<(String, String, i64, String, String)> = conn
            .prepare(
                "SELECT json_extract(data, '$.address'), json_extract(data, '$.fingerprint'),
                        json_extract(data, '$.messages'), json_extract(data, '$.first_seen'),
                        json_extract(data, '$.last_seen')
                 FROM windows_artifact WHERE kind = 'thunderbird.autocrypt' AND deleted_on IS NULL",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            found,
            [(
                "ann@x.org".into(),
                "E5F2B378700E6382F39E9D426A00C15D75C55E92".into(),
                2,
                "2026-03-02 10:00:00".into(),
                "2026-05-05 18:30:00".into()
            )]
        );
    }
}

/// Gossip (written inside an encrypted message) and a setup message (a backup
/// of a secret key) are told in the Autocrypt artefacts of the mailbox.
#[test]
fn a_mailbox_gives_gossip_keys_and_setup_messages() {
    let profile = "/home/ann/.thunderbird/ab12cd34.default";
    let armor = include_str!("../../../../crates/forensics-core/testdata/pgp/inner-gossip.eml.asc");
    let mbox = format!(
        "From - Wed Oct  7 10:00:00 2026\nX-Mozilla-Status: 0001\nFrom: Ann <ann@x.org>\nTo: bob@x.org\n\
         Subject: ...\nMessage-ID: <e1@x>\nDate: Wed, 7 Oct 2026 10:00:00 +0000\nMIME-Version: 1.0\n\
         Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"B\"\n\n\
         --B\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\
         --B\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\n\n{armor}\n--B--\n\n\
         From - Wed Oct  7 10:01:00 2026\nX-Mozilla-Status: 0001\nFrom: Ann <ann@x.org>\nTo: ann@x.org\n\
         Subject: Autocrypt Setup Message\nAutocrypt-Setup-Message: v1\nMessage-ID: <e2@x>\n\
         Date: Wed, 7 Oct 2026 10:01:00 +0000\n\nthe backup is attached\n\n"
    );
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{profile}/prefs.js"),
            b"user_pref(\"mail.accountmanager.accounts\", \"account1\");\nuser_pref(\"mail.server.server1.hostname\", \"imap.x.org\");\n".to_vec(),
        ),
        (
            format!("{profile}/secring.gpg"),
            include_bytes!("../../../../crates/forensics-core/testdata/pgp/test.sec.asc").to_vec(),
        ),
        (format!("{profile}/ImapMail/imap.x.org/INBOX"), mbox.into_bytes()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "GS", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = PathFs(files.iter().cloned().collect());
    forensics_core::case::secrets::add_secret(conn, "password", "correct horse", b"correct horse")
        .unwrap();
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    let mail = MailArtifacts::default();
    mail.prepare(&lent(&case), source).unwrap();
    for (i, (path, bytes)) in files.iter().enumerate() {
        let file = FileForTreatment {
            id: ids[i],
            address: format!("a:{path}"),
            name: rows[i].name.clone(),
            path: path.clone(),
            size: bytes.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = mail.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
            outs.push(p)
        });
        outs.push(last);
        for out in &outs {
            mail.store(&case, ids[i], out).unwrap();
        }
    }
    let found: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT json_extract(data, '$.key_source'), json_extract(data, '$.address'),
                    COALESCE(json_extract(data, '$.fingerprint'), '')
             FROM windows_artifact WHERE kind = 'thunderbird.autocrypt' AND deleted_on IS NULL
             ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        found,
        [
            (
                "gossip".into(),
                "bob@x.org".into(),
                "E5F2B378700E6382F39E9D426A00C15D75C55E92".into()
            ),
            ("setup message".into(), "ann@x.org".into(), String::new()),
        ]
    );
    let subject: Option<String> = conn
        .query_row(
            "SELECT subject_clear FROM mail_message WHERE pgp = 'encrypted'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(subject.as_deref(), Some("gossip subject"));
}

fn whatsapp_store() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ChatStorage.sqlite");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZARCHIVED INTEGER, ZHIDDEN INTEGER, ZREMOVED INTEGER,
           ZSESSIONTYPE INTEGER, ZUNREADCOUNT INTEGER, ZLASTMESSAGEDATE TIMESTAMP, ZCONTACTJID VARCHAR, ZPARTNERNAME VARCHAR);
         CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZISFROMME INTEGER,
           ZMESSAGETYPE INTEGER, ZMESSAGESTATUS INTEGER, ZSTARRED INTEGER, ZGROUPEVENTTYPE INTEGER, ZMESSAGEDATE TIMESTAMP,
           ZFROMJID VARCHAR, ZPUSHNAME VARCHAR, ZSTANZAID VARCHAR, ZTEXT VARCHAR, ZTOJID VARCHAR);
         CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZFILESIZE INTEGER, ZMOVIEDURATION INTEGER,
           ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZMEDIALOCALPATH VARCHAR, ZMEDIAURL VARCHAR, ZTHUMBNAILLOCALPATH VARCHAR,
           ZTITLE VARCHAR, ZVCARDNAME VARCHAR, ZXMPPTHUMBPATH VARCHAR);
         INSERT INTO ZWACHATSESSION VALUES (1, 0, 0, 0, 0, 0, 800000000.0, '33600000001@s.whatsapp.net', 'Ada');
         INSERT INTO ZWAMESSAGE VALUES (1, 1, NULL, 0, 0, NULL, 0, NULL, 800000000.0, '33600000001@s.whatsapp.net', NULL, 'AAA', 'Salut', NULL);
         INSERT INTO ZWAMESSAGE VALUES (2, 1, NULL, 1, 1, 8, 0, NULL, 800000100.0, NULL, NULL, 'BBB', NULL, '33600000001@s.whatsapp.net');
         INSERT INTO ZWAMEDIAITEM VALUES (1, 2, 5, NULL, NULL, NULL, 'Media/ada/a.jpg', NULL, NULL, 'Le chat', NULL, NULL);",
    )
    .unwrap();
    drop(conn);
    std::fs::read(path).unwrap()
}

/// The Messageries treatment on a synthetic WhatsApp container: the store is
/// picked (and the address book left to be read with it), its conversation and
/// messages are written, the picture a message names is linked to the volume's
/// file, and a second run replaces the first.
#[test]
fn messengers_read_a_whatsapp_store_link_its_files_and_a_rerun_replaces_it() {
    let root = "/Users/ann/Library/Group Containers/group.net.whatsapp.WhatsApp.shared";
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{root}/ChatStorage.sqlite"), whatsapp_store()),
        (format!("{root}/Message/Media/ada/a.jpg"), vec![7u8; 5]),
        // Another application's database of the same name.
        (
            "/Users/ann/Library/Application Support/Other/ChatStorage.sqlite".into(),
            vec![0u8; 8],
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "WA", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Mac").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = Messengers::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    assert_eq!(picked, std::collections::HashSet::from([ids[0]]));

    let run = |case: &Case| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        let file = FileForTreatment {
            id: ids[0],
            address: format!("a:{}", files[0].0),
            name: rows[0].name.clone(),
            path: files[0].0.clone(),
            size: files[0].1.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
            outs.push(p)
        });
        outs.push(last);
        for out in &outs {
            treatment.store(case, ids[0], out).unwrap();
        }
        forensics_core::case::messenger::finish_source(
            &forensics_core::case::parts::in_hand(case.connection()),
            source,
        )
        .unwrap();
    };
    run(&case);
    run(&case);

    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        count("SELECT COUNT(*) FROM messenger_account WHERE deleted_on IS NULL"),
        1
    );
    assert_eq!(
        count("SELECT message_count FROM messenger_chat WHERE deleted_on IS NULL"),
        2
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM messenger_message WHERE deleted_on IS NULL"),
        2
    );
    // The picture the second message names is the volume's file.
    assert_eq!(
        count(&format!(
            "SELECT COUNT(*) FROM messenger_message WHERE att_file_id = {} AND deleted_on IS NULL",
            ids[1]
        )),
        1
    );
    // The people met (here the direct chat's), written once by the second run
    // as by the first.
    assert_eq!(
        count("SELECT COUNT(*) FROM messenger_contact WHERE deleted_on IS NULL"),
        1
    );
    assert_eq!(
        count("SELECT chat_count FROM messenger_contact WHERE deleted_on IS NULL"),
        1
    );
}

/// The Messageries treatment on qTox: the history is an account, and the folder's log is read with it as
/// artefacts of qTox (never of Windows), pointing at the log, and replaced by a second run.
#[test]
fn messengers_read_qtoxs_log_with_its_history_and_a_rerun_replaces_it() {
    let tox = "/Users/ann/AppData/Roaming/tox";
    let history = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(
            "CREATE TABLE peers (id INTEGER PRIMARY KEY, public_key TEXT NOT NULL UNIQUE);
             CREATE TABLE aliases (id INTEGER PRIMARY KEY, owner INTEGER, display_name BLOB NOT NULL);
             CREATE TABLE history (id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, chat_id INTEGER NOT NULL, sender_alias INTEGER NOT NULL, message BLOB NOT NULL, file_id INTEGER);
             CREATE TABLE file_transfers (id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, file_restart_id BLOB NOT NULL, file_name BLOB NOT NULL, file_path BLOB NOT NULL, file_hash BLOB NOT NULL, file_size INTEGER NOT NULL, direction INTEGER NOT NULL, file_state INTEGER NOT NULL);
             INSERT INTO peers VALUES (0, 'BB'), (1, 'AA');
             INSERT INTO aliases VALUES (1, 1, CAST('ann' AS BLOB)), (2, 0, CAST('Bob' AS BLOB));
             INSERT INTO history VALUES (1, 1704203460391, 0, 2, CAST('Salut' AS BLOB), NULL);",
        )
        .unwrap();
        drop(con);
        std::fs::read(&path).unwrap()
    };
    let log = "[13:50:00.200 UTC] main.cpp:312 : Debug: commit:  0123abc\n\
               [13:50:20.000 UTC] core/core.cpp:447 : Debug: Connected to the DHT\n\
               [14:00:00.000 UTC] main.cpp:75 : Debug: Cleanup success\n";
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{tox}/ann.db"), history),
        (format!("{tox}/qtox.log"), log.as_bytes().to_vec()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "QT", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = Messengers::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    assert_eq!(picked, std::collections::HashSet::from([ids[0]]));
    let run = |case: &Case| {
        treatment.prepare(&lent(case), source).unwrap();
        let cancel = CancellationToken::new();
        let mut buf = vec![0u8; 1];
        let file = FileForTreatment {
            id: ids[0],
            address: format!("a:{}", files[0].0),
            name: rows[0].name.clone(),
            path: files[0].0.clone(),
            size: files[0].1.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = treatment.process_parts(&fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
            outs.push(p)
        });
        outs.push(last);
        for out in &outs {
            treatment.store(case, ids[0], out).unwrap();
        }
    };
    run(&case);
    run(&case);
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        count("SELECT COUNT(*) FROM messenger_account WHERE app = 'qtox' AND deleted_on IS NULL"),
        1
    );
    // Three events of the log, once, pointing at it.
    assert_eq!(
        count(&format!(
            "SELECT COUNT(*) FROM windows_artifact WHERE kind = 'qtox.log' AND origin_file_id = {} AND deleted_on IS NULL",
            ids[1]
        )),
        3
    );
    // Never one of the kinds "Artefacts Windows" is asked for.
    assert!(
        !forensics_core::artifacts::expand(&["qtox".to_string(), "qtox.log".to_string()])
            .contains(&"qtox.log")
    );
}

/// A Signal Desktop store whose key cannot be found is an account that says so
/// (here: the user's keychain holds no "Signal Safe Storage"), never an empty
/// store or no account at all.
#[test]
fn a_signal_store_that_will_not_open_is_an_account_that_says_why() {
    let home = "/Users/ann";
    let app = format!("{home}/Library/Application Support/Signal");
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{app}/sql/db.sqlite"), vec![9u8; 8192]),
        (
            format!("{app}/config.json"),
            br#"{"encryptedKey":"763130aabbccddeeff00112233445566"}"#.to_vec(),
        ),
        (
            format!("{home}/Library/Keychains/login.keychain-db"),
            include_bytes!("../../../../crates/forensics-core/testdata/keychain/test.keychain-db")
                .to_vec(),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "SG", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Mac").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let treatment = Messengers::default();
    // Only the database is a candidate (the config and the keychain are read with it).
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    assert_eq!(picked, std::collections::HashSet::from([ids[0]]));

    treatment.prepare(&lent(&case), source).unwrap();
    let file = FileForTreatment {
        id: ids[0],
        address: format!("a:{}", files[0].0),
        name: rows[0].name.clone(),
        path: files[0].0.clone(),
        size: files[0].1.len() as u64,
        symlink: false,
        bomb: false,
    };
    let mut outs = Vec::new();
    let last = treatment.process_parts(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
        &mut |p| outs.push(p),
    );
    outs.push(last);
    for out in &outs {
        treatment.store(&case, ids[0], out).unwrap();
    }
    forensics_core::case::messenger::finish_source(
        &forensics_core::case::parts::in_hand(conn),
        source,
    )
    .unwrap();

    let (app_name, details): (String, Option<String>) = conn
        .query_row(
            "SELECT app, details FROM messenger_account WHERE deleted_on IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(app_name, "signal");
    assert!(
        details.unwrap_or_default().contains("noKeychain"),
        "the account says why it is empty"
    );
    let chats: i64 = conn
        .query_row("SELECT COUNT(*) FROM messenger_chat", [], |r| r.get(0))
        .unwrap();
    assert_eq!(chats, 0);
}

/// On Windows the same two applications say why they stay closed: Signal with
/// no `Local State` (so no DPAPI key) and WhatsApp Desktop with no
/// `session.db` -- each an account with its reason, with the Windows routes
/// (not the Mac keychain's) taken.
#[test]
fn windows_messenger_stores_that_will_not_open_say_why() {
    let signal = "/Users/Admin/AppData/Roaming/Signal";
    let wa = "/Users/Admin/AppData/Local/Packages/5319275A.WhatsAppDesktop_cv1g1gvanyjgm/LocalState/sessions/AB12";
    type Files = Vec<(String, Vec<u8>)>;
    let cases: [(Files, &str, &str); 2] = [
        (
            vec![
                (format!("{signal}/sql/db.sqlite"), vec![9u8; 8192]),
                (
                    format!("{signal}/config.json"),
                    br#"{"encryptedKey":"763130aabbccddeeff00112233445566"}"#.to_vec(),
                ),
            ],
            "signal",
            "noMasterKey",
        ),
        (
            vec![(format!("{wa}/genericStorage.db"), vec![9u8; 8192])],
            "whatsapp",
            "noSession",
        ),
    ];
    for (files, app, reason) in cases {
        let dir = tempfile::tempdir().unwrap();
        let case =
            Case::create(dir.path(), "WM", &std::collections::BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let rows: Vec<file_refs::NewFile> = files
            .iter()
            .map(|(path, bytes)| file_refs::NewFile {
                address: format!("a:{path}"),
                name: path.rsplit('/').next().unwrap().into(),
                path: path.clone(),
                size_bytes: Some(bytes.len() as i64),
                ..Default::default()
            })
            .collect();
        let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
        let fs = FilesFs(
            files
                .iter()
                .map(|(p, b)| (format!("a:{p}"), b.clone()))
                .collect(),
        );
        let treatment = Messengers::default();
        let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
        assert_eq!(picked, std::collections::HashSet::from([ids[0]]));
        treatment.prepare(&lent(&case), source).unwrap();
        let file = FileForTreatment {
            id: ids[0],
            address: format!("a:{}", files[0].0),
            name: rows[0].name.clone(),
            path: files[0].0.clone(),
            size: files[0].1.len() as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last = treatment.process_parts(
            &fs,
            &file,
            &mut [0u8; 1],
            &CancellationToken::new(),
            &mut |_| {},
            &mut |p| outs.push(p),
        );
        outs.push(last);
        for out in &outs {
            treatment.store(&case, ids[0], out).unwrap();
        }
        forensics_core::case::messenger::finish_source(
            &forensics_core::case::parts::in_hand(conn),
            source,
        )
        .unwrap();
        let (app_name, details): (String, Option<String>) = conn
            .query_row(
                "SELECT app, details FROM messenger_account WHERE deleted_on IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(app_name, app);
        assert!(
            details.unwrap_or_default().contains(reason),
            "{app} says {reason}"
        );
    }
}

/// A Skype `main.db` found in a volume becomes an account with its people and
/// messages (the whole treatment path: candidate, read, stored).
#[test]
fn a_skype_main_db_is_read_by_the_treatment() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("main.db");
    let con = rusqlite::Connection::open(&db_path).unwrap();
    con.execute_batch(
        "CREATE TABLE Accounts (id INTEGER PRIMARY KEY, skypename TEXT, fullname TEXT);
         INSERT INTO Accounts VALUES (1, 'live:me', 'Moi');
         CREATE TABLE Contacts (id INTEGER PRIMARY KEY, skypename TEXT, fullname TEXT, displayname TEXT, avatar_image BLOB);
         CREATE TABLE Conversations (id INTEGER PRIMARY KEY, identity TEXT, displayname TEXT);
         INSERT INTO Conversations VALUES (10, 'live:ada', 'Ada');
         CREATE TABLE Chats (id INTEGER PRIMARY KEY, name TEXT, participants TEXT);
         CREATE TABLE Messages (id INTEGER PRIMARY KEY, convo_id INTEGER, author TEXT, timestamp INTEGER, type INTEGER, body_xml TEXT);
         INSERT INTO Messages VALUES (1, 10, 'live:ada', 1500000000, 61, 'Bonjour');
         INSERT INTO Messages VALUES (2, 10, 'live:me', 1500000058, 61, 'Salut');",
    )
    .unwrap();
    // Ada's picture, behind the zero byte Skype writes before it.
    let mut avatar = vec![0u8];
    image::RgbImage::from_pixel(8, 8, image::Rgb([200, 30, 30]))
        .write_to(
            &mut std::io::Cursor::new(&mut avatar),
            image::ImageFormat::Png,
        )
        .unwrap();
    con.execute(
        "INSERT INTO Contacts VALUES (2, 'live:ada', 'Ada', 'Ada', ?1)",
        [avatar],
    )
    .unwrap();
    drop(con);
    let bytes = std::fs::read(&db_path).unwrap();
    let path = "/Users/ann/Library/Application Support/Skype/live#me/main.db".to_string();

    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "SK", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Mac").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows = vec![file_refs::NewFile {
        address: format!("a:{path}"),
        name: "main.db".into(),
        path: path.clone(),
        size_bytes: Some(bytes.len() as i64),
        ..Default::default()
    }];
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(std::iter::once((format!("a:{path}"), bytes.clone())).collect());
    let treatment = Messengers::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    assert_eq!(picked, std::collections::HashSet::from([ids[0]]));
    treatment.prepare(&lent(&case), source).unwrap();
    let file = FileForTreatment {
        id: ids[0],
        address: format!("a:{path}"),
        name: "main.db".into(),
        path,
        size: bytes.len() as u64,
        symlink: false,
        bomb: false,
    };
    let mut outs = Vec::new();
    let last = treatment.process_parts(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
        &mut |p| outs.push(p),
    );
    outs.push(last);
    for out in &outs {
        treatment.store(&case, ids[0], out).unwrap();
    }
    forensics_core::case::messenger::finish_source(
        &forensics_core::case::parts::in_hand(conn),
        source,
    )
    .unwrap();
    let (app, name): (String, Option<String>) = conn
        .query_row(
            "SELECT app, name FROM messenger_account WHERE deleted_on IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((app.as_str(), name.as_deref()), ("skype", Some("Moi")));
    let messages: i64 = conn
        .query_row("SELECT COUNT(*) FROM messenger_message", [], |r| r.get(0))
        .unwrap();
    assert_eq!(messages, 2);
    // The picture is kept as a small JPEG, found by its owner.
    let account: i64 = conn
        .query_row("SELECT id FROM messenger_account", [], |r| r.get(0))
        .unwrap();
    let found = forensics_core::case::messenger::pictures_of(
        conn,
        &[(account, "contact".into(), "live:ada".into())],
    )
    .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(&found[0].3[..3], &[0xff, 0xd8, 0xff]);
}

/// A batch whose third result can't be written: none of it is in the case,
/// the error comes back, and the batch is not run again -- not even for an
/// error that looks like a lock: its `store` calls changed the treatment's
/// memory, which the rollback doesn't undo (audit 2026-10-30, A02, and
/// Codex's review of its fix).
#[test]
fn a_batch_that_fails_halfway_leaves_nothing_and_says_so() {
    struct Hosts {
        calls: std::sync::atomic::AtomicUsize,
        busy: bool,
    }
    impl Treatment for Hosts {
        type Out = ();
        fn name(&self) -> &'static str {
            "hosts"
        }
        fn buffer_len(&self) -> usize {
            0
        }
        fn process(
            &self,
            _: &dyn FileSystem,
            _: &FileForTreatment,
            _: &mut [u8],
            _: &CancellationToken,
            _: &mut dyn FnMut(u64),
        ) {
        }
        fn store(&self, case: &Case, file_id: i64, _: &()) -> Result<(), CaseError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if file_id == 3 {
                if self.busy {
                    return Err(CaseError::Sqlite(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                        None,
                    )));
                }
                // A constraint the case refuses.
                case.connection()
                    .execute("INSERT INTO host (id, name) VALUES (NULL, NULL)", [])?;
            }
            forensics_core::case::hosts::create_host(case.connection(), &format!("H{file_id}"))?;
            Ok(())
        }
        fn tally(&self, _: &()) -> String {
            String::new()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new();
    state.replace_current_case(
        Case::create(
            dir.path(),
            "BATCH",
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap(),
    );
    let hosts = || {
        state
            .with_case(|case| {
                case.connection()
                    .query_row("SELECT count(*) FROM host", [], |r| r.get::<_, i64>(0))
                    .unwrap()
            })
            .unwrap()
    };
    for busy in [false, true] {
        let treatment = Hosts {
            calls: Default::default(),
            busy,
        };
        assert!(write_batch(&state, &treatment, &[(1, ()), (2, ()), (3, ())]).is_err());
        assert_eq!(hosts(), 0);
        assert_eq!(treatment.calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }
    // The next batch is written whole.
    let treatment = Hosts {
        calls: Default::default(),
        busy: false,
    };
    write_batch(&state, &treatment, &[(1, ()), (2, ())]).unwrap();
    assert_eq!(hosts(), 2);
}

/// An archive that can't be made (its folder is gone) is an error when the
/// run closes it, never a silent "done" (audit 2026-10-30, A08).
#[test]
fn an_archive_that_cannot_be_finished_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = super::extraction::ExtractionArchive::new(
        dir.path().join("gone").join("out.zip"),
        export::ArchiveKind::parse("zip").unwrap(),
    );
    assert!(missing.finish().is_err());
    let fine = super::extraction::ExtractionArchive::new(
        dir.path().join("out.zip"),
        export::ArchiveKind::parse("zip").unwrap(),
    );
    fine.finish().unwrap();
    assert!(dir.path().join("out.zip").exists());
}

/// The Messageries treatment over real WhatsApp files in a host folder
/// (`FORENSICS_MESSENGER_HOST_DIR`: a folder holding `Users/<user>/Library/Group
/// Containers/group.net.whatsapp.WhatsApp.shared/...`, or Signal's folder and the
/// user's keychain; `FORENSICS_PASSWORDS`): through a filesystem
/// that opens by path, as a real volume does -- the address book is read.
#[test]
#[ignore]
fn real_messengers_on_a_host_folder() {
    let Ok(dir) = std::env::var("FORENSICS_MESSENGER_HOST_DIR") else {
        return;
    };
    // The user's passwords (a file, one per line) open the keychain Signal's key is in.
    if let Ok(file) = std::env::var("FORENSICS_PASSWORDS") {
        let text = std::fs::read_to_string(file).unwrap();
        forensics_core::crypto::document_passwords::set(text.lines().map(String::from).collect());
    }
    let fs =
        forensics_core::filesystem::host::HostFolderFs::open(std::path::Path::new(&dir)).unwrap();
    let mut rows = Vec::new();
    let mut stack = vec![std::path::PathBuf::from(&dir)];
    // More words to keep (comma-separated): "slack", "zoom", "teams"...
    let extra = std::env::var("FORENSICS_MESSENGER_WORDS").unwrap_or_default();
    while let Some(folder) = stack.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if [
                "whatsapp",
                "/signal/",
                "/keychains/",
                "/systemkeys/",
                "telegram",
                "discord",
            ]
            .iter()
            .copied()
            .chain(extra.split(',').filter(|w| !w.is_empty()))
            .any(|w| path.to_string_lossy().to_lowercase().contains(w))
            {
                let below = path
                    .strip_prefix(&dir)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let below = format!("/{below}");
                rows.push(file_refs::NewFile {
                    address: format!("host:{below}"),
                    name: path.file_name().unwrap().to_string_lossy().into_owned(),
                    path: below,
                    size_bytes: Some(entry.metadata().unwrap().len() as i64),
                    ..Default::default()
                });
            }
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "REAL", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Mac").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "dossier",
            backend_kind: "folder",
            ..Default::default()
        },
    )
    .unwrap();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let treatment = Messengers::default();
    let picked = treatment.only(&lent(&case), source).unwrap().unwrap();
    eprintln!("{} files picked of {}", picked.len(), rows.len());
    treatment.prepare(&lent(&case), source).unwrap();
    let cancel = CancellationToken::new();
    for (row, id) in rows.iter().zip(&ids) {
        if !picked.contains(id) {
            continue;
        }
        let file = FileForTreatment {
            id: *id,
            address: row.address.clone(),
            name: row.name.clone(),
            path: row.path.clone(),
            size: row.size_bytes.unwrap_or(0) as u64,
            symlink: false,
            bomb: false,
        };
        let mut outs = Vec::new();
        let last =
            treatment.process_parts(&fs, &file, &mut [0u8; 1], &cancel, &mut |_| {}, &mut |p| {
                outs.push(p)
            });
        outs.push(last);
        for out in &outs {
            if let super::messengers::MessengerOutcome::Failed(why) = out {
                eprintln!("FAILED: {why} ({})", file.path);
            }
            treatment.store(&case, *id, out).unwrap();
        }
    }
    forensics_core::case::messenger::finish_source(
        &forensics_core::case::parts::in_hand(conn),
        source,
    )
    .unwrap();
    // Signal's encrypted attachments: their plain files listed, linked, and read.
    forensics_core::case::messenger::publish_attachment_keys(conn);
    let encrypted = forensics_core::case::messenger::encrypted_attachments(conn, source).unwrap();
    let listed = super::messengers::plain_attachment_rows(&encrypted, &cancel);
    for (file_id, outcome) in &listed {
        super::archives::store_element_rows(&case, *file_id, outcome).unwrap();
    }
    forensics_core::case::messenger::link_plain_attachments(conn, source).unwrap();
    let linked: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messenger_message m JOIN file_ref f ON f.id = m.att_file_id
             WHERE m.att_key IS NOT NULL AND f.address LIKE '%!emb:0'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    eprintln!(
        "{} encrypted attachments in the volume, {linked} messages linked to a plain file",
        encrypted.len()
    );
    // Bodies inside a block file of Chromium's cache (Discord, WhatsApp):
    // their messages point at the block file's element, which reads.
    let in_blocks: Vec<(String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT m.att_title, f.address, p.path FROM messenger_message m
                 JOIN file_ref f ON f.id = m.att_file_id
                 JOIN file_ref p ON p.id = f.parent_file_id
                 WHERE m.att_key LIKE 'block:%' AND f.address LIKE '%!emb:%'",
            )
            .unwrap();
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                r.get(1)?,
                r.get(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    };
    let unlinked: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messenger_message WHERE att_key LIKE 'block:%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    eprintln!(
        "{} messages with a body in a block file, {} linked to its element",
        unlinked,
        in_blocks.len()
    );
    let mut opened = 0;
    for (title, address, path) in &in_blocks {
        let file = fs.open_file(path).unwrap();
        let name = path.rsplit('/').next().unwrap();
        let container = forensics_core::filesystem::embedded::open(Arc::from(file), Some(name))
            .unwrap()
            .expect("a block file with bodies");
        let n: usize = address.rsplit(":").next().unwrap().parse().unwrap();
        let entries = container.read_dir("/").unwrap();
        let src = container
            .open_entry("/x", Some(&entries[n].address))
            .unwrap();
        let head = src.read_range(0..12).unwrap();
        if opened < 8 {
            eprintln!(
                "  {title} -> {} {} bytes, starts {head:02x?}",
                entries[n].name,
                src.len()
            );
        }
        opened += 1;
    }
    eprintln!("{opened} read through their block file");
    let mut by_app = conn
        .prepare(
            "SELECT a.app, COUNT(*), SUM(f.address LIKE '%!emb:%') FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id JOIN messenger_account a ON a.id = c.account_id
             LEFT JOIN file_ref f ON f.id = m.att_file_id
             WHERE m.att_key LIKE 'block:%' GROUP BY a.app",
        )
        .unwrap();
    for r in by_app
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
    {
        eprintln!("  in blocks by app: {:?}", r.unwrap());
    }
    let mut shown = 0;
    for a in encrypted
        .iter()
        .filter(|a| a.entry.block.is_none())
        .take(40)
    {
        let Ok(file) = fs.open_file(&a.path) else {
            continue;
        };
        let Ok(Some(container)) =
            forensics_core::filesystem::embedded::open(Arc::from(file), Some(&a.name))
        else {
            eprintln!("  {} did not open", a.name);
            continue;
        };
        let entries = container.read_dir("/").unwrap();
        let src = container
            .open_entry("/x", Some(&entries[0].address))
            .unwrap();
        let head = src.read_range(0..4).unwrap();
        if shown < 5 {
            eprintln!(
                "  {} -> {} bytes, starts {head:02x?}",
                entries[0].name,
                src.len()
            );
            shown += 1;
        }
    }
    for s in forensics_core::case::messenger::summaries(conn).unwrap() {
        eprintln!(
            "chats {} statuses {} messages {} contacts {} files present {} absent {}",
            s.chats, s.statuses, s.messages, s.contacts, s.files_present, s.files_absent
        );
        let info = forensics_core::case::messenger::account_info(conn, s.account_id)
            .unwrap()
            .unwrap();
        eprintln!("account {:?} {:?}", info.identifier, info.name);
        for f in &info.facts {
            eprintln!("  {} = {}", f.key, f.value);
        }
        let st = &info.stats;
        eprintln!(
            "  {} messages ({} sent, {} received) {:?} .. {:?}; {} direct, {} groups, {} other; {} archived {} hidden {} removed; admin of {}; {} in the address book",
            st.messages, st.sent, st.received, st.first_message, st.last_message, st.direct,
            st.groups, st.other_chats, st.archived, st.hidden, st.removed, st.admin_of, st.address_book
        );
        let files = forensics_core::case::messenger::app_files(conn, &s.app, None, "", 20).unwrap();
        eprintln!("  app files: {} {:?}", files.total, files.counts);
    }
}

/// An iPhone's `sms.db` is read by the phone treatment, with the address book
/// beside it naming the people -- and by it alone: the Messageries run neither
/// takes the file nor replaces what the phone's run wrote, and the reverse.
#[test]
fn the_phone_treatment_reads_the_messages_of_an_iphone_and_leaves_the_messengers_alone() {
    let dir = tempfile::tempdir().unwrap();
    let make = |name: &str, sql: &str| {
        let path = dir.path().join(name);
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(sql).unwrap();
        drop(con);
        std::fs::read(&path).unwrap()
    };
    let sms = make(
        "sms.db",
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, country TEXT, service TEXT);
         CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT, service_name TEXT, account_login TEXT, display_name TEXT, last_addressed_handle TEXT, is_archived INTEGER, is_filtered INTEGER);
         CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
         CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER, message_date INTEGER);
         CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, handle_id INTEGER, date INTEGER, is_from_me INTEGER);
         INSERT INTO handle VALUES (1, '+33600000001', 'fr', 'iMessage');
         INSERT INTO chat VALUES (1, 'iMessage;-;+33600000001', 45, '+33600000001', 'iMessage', 'P:+33700000000', NULL, '+33700000000', 0, 0);
         INSERT INTO chat_handle_join VALUES (1, 1);
         INSERT INTO chat_message_join VALUES (1, 1, 0);
         INSERT INTO chat_message_join VALUES (1, 2, 0);
         INSERT INTO message VALUES (1, 'G1', 'Bonjour', 1, 800000000000000000, 0);
         INSERT INTO message VALUES (2, 'G2', 'Salut', 1, 800000100000000000, 1);",
    );
    let book = make(
        "book.db",
        "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Last TEXT, Organization TEXT);
         CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
         INSERT INTO ABPerson VALUES (1, 'Ada', 'Lovelace', NULL);
         INSERT INTO ABMultiValue VALUES (1, 1, 3, '06 00 00 00 01');",
    );
    let library = "/ext/private/var/mobile/Library";
    let sms_path = format!("{library}/SMS/sms.db");
    let book_path = format!("{library}/AddressBook/AddressBook.sqlitedb");

    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "PH", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "iPhone").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "extraction",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = [
        (&sms_path, "sms.db", sms.len()),
        (&book_path, "AddressBook.sqlitedb", book.len()),
    ]
    .into_iter()
    .map(|(path, name, len)| file_refs::NewFile {
        address: format!("a:{path}"),
        name: name.into(),
        path: path.clone(),
        size_bytes: Some(len as i64),
        ..Default::default()
    })
    .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        [
            (format!("a:{sms_path}"), sms.clone()),
            (format!("a:{book_path}"), book),
        ]
        .into_iter()
        .collect(),
    );

    // The phone's run takes the Messages store; the Messageries run takes nothing.
    let messengers = Messengers::default();
    assert_eq!(
        messengers.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );
    let phone = Messengers::phone();
    assert_eq!(phone.name(), "phone");
    let picked = phone.only(&lent(&case), source).unwrap().unwrap();
    assert_eq!(picked, std::collections::HashSet::from([ids[0]]));
    phone.prepare(&lent(&case), source).unwrap();
    let file = FileForTreatment {
        id: ids[0],
        address: format!("a:{sms_path}"),
        name: "sms.db".into(),
        path: sms_path.clone(),
        size: sms.len() as u64,
        symlink: false,
        bomb: false,
    };
    let mut outs = Vec::new();
    let last = phone.process_parts(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
        &mut |p| outs.push(p),
    );
    outs.push(last);
    for out in &outs {
        phone.store(&case, ids[0], out).unwrap();
    }
    forensics_core::case::messenger::finish_source(
        &forensics_core::case::parts::in_hand(conn),
        source,
    )
    .unwrap();
    let (app, chat, name): (String, String, Option<String>) = conn
        .query_row(
            "SELECT a.app, c.key, c.name FROM messenger_chat c JOIN messenger_account a ON a.id = c.account_id WHERE c.deleted_on IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (app.as_str(), chat.as_str(), name.as_deref()),
        (
            "ios_messages",
            "iMessage;-;+33600000001",
            Some("Ada Lovelace")
        )
    );
    let messages: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messenger_message WHERE deleted_on IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(messages, 2);

    // Each run replaces its own applications only.
    let own = |app: &str| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM messenger_account WHERE app = ?1 AND deleted_on IS NULL",
            [app],
            |r| r.get(0),
        )
        .unwrap()
    };
    forensics_core::case::messenger::add_account(
        conn,
        source,
        &forensics_core::messenger::Account {
            app: "whatsapp",
            id: None,
            name: None,
            ..Default::default()
        },
        ids[1],
        "/x",
    )
    .unwrap();
    phone.prepare(&lent(&case), source).unwrap();
    assert_eq!(
        (own("ios_messages"), own("whatsapp")),
        (0, 1),
        "the phone's run keeps WhatsApp"
    );
    outs.iter()
        .for_each(|out| phone.store(&case, ids[0], out).unwrap());
    messengers.prepare(&lent(&case), source).unwrap();
    assert_eq!(
        (own("ios_messages"), own("whatsapp")),
        (1, 0),
        "the messengers' run keeps the phone's"
    );
}

/// An iPhone's address book is the iOS treatment's, never the macOS one's: each
/// platform's run takes its own files and writes its own catalogue's rows.
#[test]
fn the_ios_treatment_takes_an_iphones_files_and_the_macos_one_leaves_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("AddressBook.sqlitedb");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Middle TEXT, Last TEXT, Organization TEXT, Nickname TEXT, JobTitle TEXT, Department TEXT, Note TEXT, Birthday REAL, CreationDate REAL, ModificationDate REAL, guid TEXT);
         CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, label INTEGER, value TEXT);
         INSERT INTO ABPerson VALUES (1, 'Ada', NULL, 'Lovelace', NULL, NULL, NULL, NULL, NULL, NULL, NULL, 628000000, 'G1');
         INSERT INTO ABMultiValue VALUES (1, 1, 3, 0, '06 00 00 00 01');",
    )
    .unwrap();
    drop(con);
    let bytes = std::fs::read(&path).unwrap();
    let phone = "/ext/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb".to_string();

    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "IOS", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "iPhone").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "extraction",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows = vec![file_refs::NewFile {
        address: format!("a:{phone}"),
        name: "AddressBook.sqlitedb".into(),
        path: phone.clone(),
        size_bytes: Some(bytes.len() as i64),
        ..Default::default()
    }];
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(std::iter::once((format!("a:{phone}"), bytes.clone())).collect());

    let kinds_of = |ids: &[&str], ios: bool| {
        let asked: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
        if ios {
            forensics_core::artifacts::expand_ios(&asked)
        } else {
            forensics_core::artifacts::expand_macos(&asked)
        }
    };
    let ios = WindowsArtifacts {
        kinds: kinds_of(&["ios_communication"], true),
        family: windows::Family::Ios,
        ..Default::default()
    };
    let macos = WindowsArtifacts {
        kinds: kinds_of(&["macos_communication"], false),
        family: windows::Family::Macos,
        ..Default::default()
    };
    assert_eq!(
        (ios.name(), macos.name()),
        ("ios_artifacts", "macos_artifacts")
    );
    assert_eq!(
        ios.only(&lent(&case), source).unwrap(),
        Some(std::collections::HashSet::from([ids[0]]))
    );
    assert_eq!(
        macos.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );

    let file = FileForTreatment {
        id: ids[0],
        address: format!("a:{phone}"),
        name: "AddressBook.sqlitedb".into(),
        path: phone,
        size: bytes.len() as u64,
        symlink: false,
        bomb: false,
    };
    let out = ios.process(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
    );
    let WindowsOutcome::Rows(rows) = out else {
        panic!("the file is read");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "ios.contacts");
    assert_eq!(rows[0].title.as_deref(), Some("Ada Lovelace"));
}

/// A charge begins in one segment of its stream and ends in the next, its levels are in
/// another stream: the reader is given the folders it asks for.
#[test]
fn an_iphones_charge_is_read_across_the_files_of_its_folders() {
    let dir = tempfile::tempdir().unwrap();
    let streams = "private/var/db/biome/streams/restricted";
    // A segment: what the records say, each at a date (seconds since 2001).
    let write = |file: &str, records: &[(f64, &[u8])]| {
        let mut b = vec![0u8; 52];
        b.extend(b"SEGB");
        for (at, data) in records {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            b.extend((data.len() as u32).to_le_bytes());
            b.extend(1u32.to_le_bytes());
            b.extend(at.to_le_bytes());
            b.extend(at.to_le_bytes());
            b.extend(crc.sum().to_le_bytes());
            b.extend([0; 4]);
            b.extend(*data);
            b.resize(b.len().next_multiple_of(8), 0);
        }
        let used = b.len() as u32 - 56;
        b[..4].copy_from_slice(&used.to_le_bytes());
        let path = dir.path().join(streams).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b).unwrap();
    };
    let level = |percent: f64| [&[9][..], &percent.to_le_bytes()].concat();
    write(
        "Device.Power.PluggedIn/local/1",
        &[(628_000_000.0, &[8, 1])],
    );
    write(
        "Device.Power.PluggedIn/local/2",
        &[(628_003_600.0, &[8, 0])],
    );
    write(
        "Device.Power.BatteryLevel/local/1",
        &[(627_999_000.0, &level(14.0)), (628_003_000.0, &level(90.0))],
    );
    let fs = forensics_core::filesystem::host::HostFolderFs::open(dir.path()).unwrap();
    let ios = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_ios(&["ios_system".to_string()]),
        family: windows::Family::Ios,
        ..Default::default()
    };
    let read = |stream: &str, name: &str| {
        let folder = format!("/{streams}/{stream}/local");
        let entry = fs.read_dir(&folder).unwrap();
        let entry = entry.into_iter().find(|e| e.name == name).unwrap();
        let file = FileForTreatment {
            id: 1,
            address: entry.address,
            name: name.into(),
            path: format!("{folder}/{name}"),
            size: 0,
            symlink: false,
            bomb: false,
        };
        let cancel = CancellationToken::new();
        match ios.process(&fs, &file, &mut [0u8; 1], &cancel, &mut |_| {}) {
            WindowsOutcome::Rows(rows) => rows,
            _ => panic!("the file is read"),
        }
    };
    assert_eq!(read("Device.Power.BatteryLevel", "1").len(), 2);
    let charges = read("Device.Power.PluggedIn", "1");
    assert_eq!(charges.len(), 1);
    assert_eq!(
        serde_json::to_value(&charges[0].data).unwrap(),
        serde_json::json!({
            "start": "2020-11-25 12:26:40",
            "end": "2020-11-25 13:26:40",
            "seconds": 3600,
            "level_start": 14,
            "level_end": 90,
            "power_supply": "unknown power supply",
            "stream": "Device.Power.PluggedIn",
        })
    );
    // Told by the segment it begins in, once.
    assert!(read("Device.Power.PluggedIn", "2").is_empty());
}

/// A charge Samsung's logs tell: it begins in one and ends in the next, their dates are those
/// of the zone another file gives. The reader finds them through the volume.
#[test]
fn an_android_phones_charge_is_read_across_the_files_of_its_folder() {
    let dir = tempfile::tempdir().unwrap();
    let write = |file: &str, bytes: &[u8]| {
        let path = dir.path().join("data").join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    write(
        "property/persistent_properties",
        b"\x0a\x24\x0a\x14persist.sys.timezone\x12\x0cEurope/Paris",
    );
    for (name, history) in [
        (
            "newbatterystats260301100000",
            "0 (14) RESET:TIME: 2026-03-01-09-00-00\n 0 (2) 050 status=discharging plug=none\n \
             +30m0s0ms (2) 049 status=charging plug=ac\n +1h0m0s0ms (2) 070",
        ),
        (
            "newbatterystats260301110000",
            "0 (14) RESET:TIME: 2026-03-01-10-00-00\n 0 (2) 070 status=charging plug=ac\n \
             +30m0s0ms (2) 090 status=discharging plug=none",
        ),
    ] {
        let log = format!("Battery History (0% used):\n {history}\n\n");
        write(&format!("log/batterystats/{name}"), log.as_bytes());
    }
    // Huawei's reports are on a partition of their own, mounted beside the data's.
    write(
        "../splash2/charge_monitor/chargeReport-E000000000-2026-03-02-08-00-00",
        br#"{"bigdata": {"CHINT": "2026-03-02 08:00:00", "CHOUTT": "2026-03-02 08:20:00", "CHTP": 0, "SUISOC": 40, "EUISOC": 45}}"#,
    );
    let fs = forensics_core::filesystem::host::HostFolderFs::open(dir.path()).unwrap();
    let android = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_android(&["android_system".to_string()]),
        family: windows::Family::Android,
        ..Default::default()
    };
    let mut charges = Vec::new();
    let folders = ["/data/log/batterystats", "/splash2/charge_monitor"];
    let files = folders.map(|folder| (folder, fs.read_dir(folder).unwrap()));
    let files = files
        .into_iter()
        .flat_map(|(folder, list)| list.into_iter().map(move |entry| (folder, entry)));
    for (folder, entry) in files {
        let file = FileForTreatment {
            id: 1,
            address: entry.address,
            path: format!("{folder}/{}", entry.name),
            name: entry.name,
            size: 0,
            symlink: false,
            bomb: false,
        };
        let cancel = CancellationToken::new();
        match android.process(&fs, &file, &mut [0u8; 1], &cancel, &mut |_| {}) {
            WindowsOutcome::Rows(rows) => {
                charges.extend(
                    rows.into_iter()
                        .filter(|r| r.kind == "android.charge_periods"),
                );
            }
            _ => panic!("the file is read"),
        }
    }
    let told: Vec<_> = charges.iter().map(|c| &c.data).collect();
    assert_eq!(
        serde_json::to_value(told).unwrap(),
        serde_json::json!([
            {
                "start": "2026-03-01 08:30:00",
                "end": "2026-03-01 09:30:00",
                "seconds": 3600,
                "level_start": 49,
                "level_end": 90,
                "power_supply": "AC charger",
                "source": "newbatterystats",
                "dated_by": "local time, in the phone's time zone",
            },
            {
                "start": "2026-03-02 07:00:00",
                "end": "2026-03-02 07:20:00",
                "seconds": 1200,
                "level_start": 40,
                "level_end": 45,
                "power_supply": "USB port",
                "source": "chargeReport",
                "dated_by": "local time, in the phone's time zone",
            },
        ])
    );
}

/// An Android phone's calendar provider is the Android treatment's, never the
/// Windows one's nor the iOS one's.
#[test]
fn the_android_treatment_takes_an_android_phones_files_and_the_others_leave_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("calendar.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE Calendars (_id INTEGER PRIMARY KEY, account_name TEXT, calendar_displayName TEXT);
         CREATE TABLE Events (_id INTEGER PRIMARY KEY, calendar_id INTEGER, title TEXT, dtstart INTEGER, dtend INTEGER,
           allDay INTEGER, eventLocation TEXT, description TEXT, organizer TEXT, rrule TEXT, deleted INTEGER);
         INSERT INTO Calendars VALUES (1, 'Phone', 'Phone');
         INSERT INTO Events VALUES (1, 1, 'Réunion', 1761955200000, 1761958800000, 0, 'Brest', NULL, NULL, NULL, 0);",
    )
    .unwrap();
    drop(con);
    let bytes = std::fs::read(&path).unwrap();
    let phone =
        "/ext/Dump/data/data/com.android.providers.calendar/databases/calendar.db".to_string();

    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(
        tmp.path(),
        "ANDROID",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Android").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "extraction",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows = vec![file_refs::NewFile {
        address: format!("a:{phone}"),
        name: "calendar.db".into(),
        path: phone.clone(),
        size_bytes: Some(bytes.len() as i64),
        ..Default::default()
    }];
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(std::iter::once((format!("a:{phone}"), bytes.clone())).collect());

    let asked = vec!["android_communication".to_string()];
    let android = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_android(&asked),
        family: windows::Family::Android,
        ..Default::default()
    };
    let ios = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_ios(&["ios_communication".to_string()]),
        family: windows::Family::Ios,
        ..Default::default()
    };
    assert_eq!(android.name(), "android_artifacts");
    assert_eq!(
        android.only(&lent(&case), source).unwrap(),
        Some(std::collections::HashSet::from([ids[0]]))
    );
    assert_eq!(
        ios.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );

    let file = FileForTreatment {
        id: ids[0],
        address: format!("a:{phone}"),
        name: "calendar.db".into(),
        path: phone,
        size: bytes.len() as u64,
        symlink: false,
        bomb: false,
    };
    let out = android.process(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
    );
    let WindowsOutcome::Rows(rows) = out else {
        panic!("the file is read");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "android.calendar");
    assert_eq!(rows[0].title.as_deref(), Some("Réunion"));
}

/// A Linux system's trash entry is the Linux treatment's, never the Windows one's
/// nor Android's.
#[test]
fn the_linux_treatment_takes_a_linux_systems_files_and_the_others_leave_them() {
    let phone = "/image/home/marc/.local/share/Trash/info/secret.txt.trashinfo".to_string();
    let bytes = b"[Trash Info]\nPath=/home/marc/Mes%20documents/secret.txt\nDeletionDate=2021-03-04T10:11:12\n".to_vec();

    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(
        tmp.path(),
        "LINUX",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Linux").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "root",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows = vec![file_refs::NewFile {
        address: format!("a:{phone}"),
        name: "secret.txt.trashinfo".into(),
        path: phone.clone(),
        size_bytes: Some(bytes.len() as i64),
        ..Default::default()
    }];
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(std::iter::once((format!("a:{phone}"), bytes.clone())).collect());

    let linux = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_linux(&["linux_files".to_string()]),
        family: windows::Family::Linux,
        ..Default::default()
    };
    let android = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_android(&["android_files".to_string()]),
        family: windows::Family::Android,
        ..Default::default()
    };
    let windows_all = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand(&["recycle_bin".to_string()]),
        ..Default::default()
    };
    assert_eq!(linux.name(), "linux_artifacts");
    assert_eq!(
        linux.only(&lent(&case), source).unwrap(),
        Some(std::collections::HashSet::from([ids[0]]))
    );
    assert_eq!(
        android.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );
    assert_eq!(
        windows_all.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );

    let file = FileForTreatment {
        id: ids[0],
        address: format!("a:{phone}"),
        name: "secret.txt.trashinfo".into(),
        path: phone,
        size: bytes.len() as u64,
        symlink: false,
        bomb: false,
    };
    let out = linux.process(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
    );
    let WindowsOutcome::Rows(rows) = out else {
        panic!("the file is read");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "linux.trash");
    assert_eq!(rows[0].user.as_deref(), Some("marc"));
    assert_eq!(
        rows[0].title.as_deref(),
        Some("/home/marc/Mes documents/secret.txt")
    );
}

/// What a platform's artefacts give in the clear joins the case's secrets -- the
/// Linux treatment's NetworkManager pass phrases like the others' -- once each,
/// and a password the user deleted is not brought back.
#[test]
fn the_passwords_an_artefact_treatment_finds_join_the_cases_secrets() {
    use forensics_core::case::secrets;
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(
        dir.path(),
        "SECRETS",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let state = AppState::new();
    let source = {
        let conn = case.connection();
        let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: "root",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let wifi = |ssid: &str, psk: Option<&str>| {
            let mut a = forensics_core::case::windows_artifacts::NewArtifact {
                kind: "linux.network".into(),
                title: Some(ssid.into()),
                ..Default::default()
            };
            a.data.insert("ssid".into(), ssid.into());
            if let Some(p) = psk {
                a.data.insert("password".into(), p.into());
            }
            a
        };
        forensics_core::case::windows_artifacts::insert(
            conn,
            source,
            &[
                wifi("Maison", Some("linux-wifi")),
                wifi("Other", Some("linux-wifi")),
                wifi("Open", None),
            ],
        )
        .unwrap();
        source
    };
    state.replace_current_case(case);
    let linux = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_linux(&["linux_system".to_string()]),
        family: windows::Family::Linux,
        ..Default::default()
    };
    let known = |state: &AppState| {
        state
            .with_case(|c| secrets::password_candidates(c.connection()).unwrap())
            .unwrap()
    };
    assert!(known(&state).is_empty());
    linux
        .finished(&state, source, &CancellationToken::new())
        .unwrap();
    assert_eq!(known(&state), ["linux-wifi"]);
    // Again: not twice.
    linux
        .finished(&state, source, &CancellationToken::new())
        .unwrap();
    assert_eq!(known(&state), ["linux-wifi"]);
    // Deleted by the user: not brought back.
    state
        .with_case(|c| {
            let id = secrets::list_secrets(c.connection()).unwrap()[0].id;
            secrets::soft_delete_secret(c.connection(), id).unwrap();
        })
        .unwrap();
    linux
        .finished(&state, source, &CancellationToken::new())
        .unwrap();
    assert!(known(&state).is_empty());
    // An artefact that gives no password adds nothing.
    let accounts = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_linux(&["linux.accounts".to_string()]),
        family: windows::Family::Linux,
        ..Default::default()
    };
    accounts
        .finished(&state, source, &CancellationToken::new())
        .unwrap();
    assert!(known(&state).is_empty());
}

/// A memory image's description is the memory treatment's, never the Windows one's.
#[test]
fn the_memory_treatment_takes_a_memory_images_files_and_the_others_leave_them() {
    let path = "/Handles.txt".to_string();
    let bytes =
        b"Handle\tType\tAccess\tName\n0x44\tMutant\t0x1f0001\t\\BaseNamedObjects\\lock\n".to_vec();

    let tmp = tempfile::tempdir().unwrap();
    let case = Case::create(tmp.path(), "MEM", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "Dump").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "dump.dmp",
            backend_kind: "local_file",
            ..Default::default()
        },
    )
    .unwrap();
    let rows = vec![file_refs::NewFile {
        address: "mem:4".into(),
        name: "Handles.txt".into(),
        path: path.clone(),
        size_bytes: Some(bytes.len() as i64),
        ..Default::default()
    }];
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(std::iter::once(("mem:4".to_string(), bytes.clone())).collect());

    let memory = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_memory(&["memory_system".to_string()]),
        family: windows::Family::Memory,
        ..Default::default()
    };
    let linux = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand_linux(&["linux_files".to_string()]),
        family: windows::Family::Linux,
        ..Default::default()
    };
    let windows_all = WindowsArtifacts {
        kinds: forensics_core::artifacts::expand(&[
            "recycle_bin".to_string(),
            "memory_system".to_string(),
        ]),
        ..Default::default()
    };
    assert_eq!(memory.name(), "memory_artifacts");
    assert_eq!(
        memory.only(&lent(&case), source).unwrap(),
        Some(std::collections::HashSet::from([ids[0]]))
    );
    assert_eq!(
        linux.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );
    // A group of the memory catalogue is not asked of the Windows treatment.
    assert_eq!(
        windows_all.only(&lent(&case), source).unwrap(),
        Some(Default::default())
    );

    let file = FileForTreatment {
        id: ids[0],
        address: "mem:4".into(),
        name: "Handles.txt".into(),
        path,
        size: bytes.len() as u64,
        symlink: false,
        bomb: false,
    };
    let out = memory.process(
        &fs,
        &file,
        &mut [0u8; 1],
        &CancellationToken::new(),
        &mut |_| {},
    );
    let WindowsOutcome::Rows(rows) = out else {
        panic!("the file is read");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "memory.handles");
    assert_eq!(rows[0].origin_file_id, Some(ids[0]));
}

/// A file identical to one indexed in another volume (a shadow copy, an
/// older backup) is indexed as it is, not read again -- found as itself,
/// its digest kept with it -- while a file of the same name, path and size
/// but another content is read; one run over both volumes, both prepared
/// before the first is read.
#[test]
fn a_file_identical_to_one_indexed_elsewhere_is_indexed_once() {
    use forensics_core::case::fulltext;
    let note = "/Users/ann/Documents/note.txt";
    let other = "/Users/ann/Documents/autre.txt";
    let picture = "/Users/ann/Documents/blob.txt";
    let binary: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
    let volumes: [Vec<(&str, Vec<u8>)>; 2] = [
        vec![
            (note, b"la reunion secrete a lieu mardi".to_vec()),
            (other, b"premier brouillon du rapport".to_vec()),
            (picture, binary.clone()),
        ],
        vec![
            (note, b"la reunion secrete a lieu mardi".to_vec()),
            (other, b"dernier brouillon du rapport".to_vec()),
            (picture, binary),
        ],
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "SAME", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let mut sources = Vec::new();
    for (i, files) in volumes.iter().enumerate() {
        let source = forensics_core::case::sources::add_source(
            conn,
            &forensics_core::case::sources::NewSource {
                host_id: host,
                display_name: if i == 0 { "vol" } else { "Cliché" },
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        conn.execute(
            "INSERT INTO volume_inventory (source_id, started_on, finished_on) VALUES (?1, 'x', 'y')",
            [source],
        )
        .unwrap();
        let rows: Vec<file_refs::NewFile> = files
            .iter()
            .map(|(path, bytes)| file_refs::NewFile {
                address: format!("a:{path}"),
                name: path.rsplit('/').next().unwrap().into(),
                path: (*path).into(),
                size_bytes: Some(bytes.len() as i64),
                ..Default::default()
            })
            .collect();
        let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
        let fs = FilesFs(
            files
                .iter()
                .map(|(p, b)| (format!("a:{p}"), b.clone()))
                .collect(),
        );
        sources.push((source, ids, fs));
    }
    let treatment = indexing::ContentIndexing::new(true, false, false, None).indexing_copies_once();
    for (source, ..) in &sources {
        treatment.prepare(&lent(&case), *source).unwrap();
    }
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    let mut same = Vec::new();
    for (v, (_, ids, fs)) in sources.iter().enumerate() {
        for (i, id) in ids.iter().enumerate() {
            let (path, bytes) = &volumes[v][i];
            let file = FileForTreatment {
                id: *id,
                address: format!("a:{path}"),
                name: path.rsplit('/').next().unwrap().into(),
                path: (*path).into(),
                size: bytes.len() as u64,
                symlink: false,
                bomb: false,
            };
            let mut outs = Vec::new();
            let last =
                treatment.process_parts(fs, &file, &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            if matches!(last, indexing::IndexOutcome::Same { .. }) {
                same.push(*id);
            }
            outs.push(last);
            for o in &outs {
                treatment.store(&case, *id, o).unwrap();
            }
        }
    }
    let (first, copy) = (&sources[0], &sources[1]);
    // The copy of the note alone, not the other draft nor the binary file.
    assert_eq!(same, vec![copy.1[0]]);
    let found = |source: i64, text: &str| -> Vec<i64> {
        let mut files: Vec<i64> = fulltext::matching(&parts::in_hand(conn), source, text)
            .unwrap()
            .docs
            .into_iter()
            .map(|(_, f, _)| f)
            .collect();
        files.sort();
        files
    };
    assert_eq!(found(first.0, "secrete"), vec![first.1[0]]);
    assert_eq!(found(copy.0, "secrete"), vec![copy.1[0]]);
    assert_eq!(found(copy.0, "dernier"), vec![copy.1[1]]);
    assert_eq!(found(first.0, "dernier"), Vec::<i64>::new());
    // One set of words for the two notes.
    let own: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fulltext_doc WHERE file_id IN (?1, ?2) AND words_of IS NULL",
            [first.1[0], copy.1[0]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(own, 1);
    // Their digest kept with them; the binary file has none (no text).
    let digests: Vec<(i64, String)> = {
        let mut stmt = conn
            .prepare("SELECT file_id, algorithm FROM file_hash ORDER BY file_id")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(
        digests,
        vec![
            (first.1[0], "SHA-256".to_string()),
            (first.1[1], "SHA-256".to_string()),
            (copy.1[0], "SHA-256".to_string()),
            (copy.1[1], "SHA-256".to_string()),
        ]
    );
    // A new run finds the copy indexed: not done again.
    let fresh = indexing::ContentIndexing::new(true, false, false, None).indexing_copies_once();
    assert!(fresh
        .done(&lent(&case), copy.0)
        .unwrap()
        .contains(&copy.1[0]));
    // The first volume reset: the copy keeps its words.
    fulltext::purge_sources(conn, &[first.0]).unwrap();
    assert_eq!(found(copy.0, "secrete"), vec![copy.1[0]]);
}

/// A mailbox's messages are read by several threads, a run at a time: each
/// message gives its document once, whatever thread read it, and each is
/// found by its own word.
#[test]
fn a_mailbox_read_by_several_threads_indexes_each_message_once() {
    use forensics_core::case::fulltext;
    let profile = "/Users/ann/AppData/Roaming/Thunderbird/Profiles/ab12cd34.default";
    let prefs = r#"user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.server.server1.hostname", "imap.x.org");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.directory-rel", "[ProfD]ImapMail/imap.x.org");
"#;
    let count = 300;
    let mut mbox = String::new();
    for i in 0..count {
        mbox.push_str(&format!(
            "From - Wed Oct  7 10:00:00 2026\nFrom: Ann <ann@x.org>\nTo: bob@x.org\n\
             Subject: Message {i}\nMessage-ID: <m{i}@x>\nDate: Wed, 7 Oct 2026 10:00:00 +0000\n\n\
             Le mot du jour est motunique{i}.\n\n"
        ));
    }
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{profile}/prefs.js"), prefs.as_bytes().to_vec()),
        (
            format!("{profile}/ImapMail/imap.x.org/INBOX"),
            mbox.into_bytes(),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "MBOX", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = files
        .iter()
        .map(|(path, bytes)| file_refs::NewFile {
            address: format!("a:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.clone(),
            size_bytes: Some(bytes.len() as i64),
            ..Default::default()
        })
        .collect();
    let ids = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let fs = FilesFs(
        files
            .iter()
            .map(|(p, b)| (format!("a:{p}"), b.clone()))
            .collect(),
    );
    let file_of = |i: usize| FileForTreatment {
        id: ids[i],
        address: format!("a:{}", files[i].0),
        name: rows[i].name.clone(),
        path: files[i].0.clone(),
        size: files[i].1.len() as u64,
        symlink: false,
        bomb: false,
    };
    let cancel = CancellationToken::new();
    let mut buf = vec![0u8; 1];
    let mail = MailArtifacts::default();
    mail.prepare(&lent(&case), source).unwrap();
    let picked = mail.only(&lent(&case), source).unwrap().unwrap();
    for (i, id) in ids.iter().enumerate() {
        if picked.contains(id) {
            let mut outs = Vec::new();
            let last =
                mail.process_parts(&fs, &file_of(i), &mut buf, &cancel, &mut |_| {}, &mut |p| {
                    outs.push(p)
                });
            outs.push(last);
            for o in &outs {
                mail.store(&case, *id, o).unwrap();
            }
        }
    }
    let indexing = indexing::ContentIndexing::new(false, true, false, None);
    indexing.prepare(&lent(&case), source).unwrap();
    let mut outs = Vec::new();
    let mut bytes = 0u64;
    let last = indexing.process_parts(
        &fs,
        &file_of(1),
        &mut buf,
        &cancel,
        &mut |n| bytes += n,
        &mut |p| outs.push(p),
    );
    outs.push(last);
    let mut refs = Vec::new();
    for o in &outs {
        if let indexing::IndexOutcome::Docs(docs, _, _) = o {
            refs.extend(docs.iter().map(|d| d.reference.clone()));
        }
        indexing.store(&case, ids[1], o).unwrap();
    }
    assert_eq!(refs.len(), count);
    refs.sort();
    refs.dedup();
    assert_eq!(refs.len(), count, "a message indexed twice");
    assert!(bytes > 0 && bytes <= files[1].1.len() as u64);
    for i in [0, 63, 64, 177, count - 1] {
        let found = fulltext::matching(&parts::in_hand(conn), source, &format!("motunique{i}"))
            .unwrap()
            .docs;
        assert_eq!(found.len(), 1, "motunique{i}");
    }
}

/// The advanced search reads the artefacts and the messages where the index
/// found the terms, and finds what it finds reading them all: whether the
/// index holds everything, all but the journals, or is out of date. The
/// journals are read only when asked for, which the search says.
#[test]
fn the_search_of_artefacts_finds_the_same_with_the_index() {
    use forensics_core::case::fulltext;
    use forensics_core::case::text_search;
    let state = AppState::new();
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "ROWS", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
    let source = forensics_core::case::sources::add_source(
        conn,
        &forensics_core::case::sources::NewSource {
            host_id: host,
            display_name: "vol",
            backend_kind: "partition",
            ..Default::default()
        },
    )
    .unwrap();
    let rows: Vec<file_refs::NewFile> = ["a.db", "b.db", ".fseventsd/0001"]
        .iter()
        .map(|name| file_refs::NewFile {
            address: format!("a:{name}"),
            name: name.to_string(),
            path: format!("/{name}"),
            size_bytes: Some(1),
            ..Default::default()
        })
        .collect();
    let files = file_refs::upsert_files(conn, source, None, &rows).unwrap();
    let add = |conn: &rusqlite::Connection, kind: &str, file: i64, title: &str| {
        conn.execute(
            "INSERT INTO windows_artifact (source_id, kind, title, data, origin_file_id, created_on)
             VALUES (?1, ?2, ?3, '{}', ?4, 'now')",
            (source, kind, title, file),
        )
        .unwrap();
    };
    for i in 0..5_000 {
        add(conn, "prefetch", files[0], &format!("rien{i}"));
    }
    add(conn, "prefetch", files[1], "le phare");
    add(conn, "browsers.history", files[1], "phare de Brest");
    add(conn, "macos.fsevents", files[2], "/Users/ann/phare.txt");
    state.replace_current_case(case);

    let none = CancellationToken::new();
    let index = |journals: bool| {
        let t = indexing::ContentIndexing::new(false, false, true, None).with_rows(true, journals);
        state
            .with_case(|c| t.prepare(&lent(c), source).unwrap())
            .unwrap();
        t.case_rows(&state, source, &none, &mut || {}).unwrap();
        t.finished(&state, source, &none).unwrap();
        state
            .with_case(|c| fulltext::counts(c.connection(), None).unwrap().artifacts)
            .unwrap()
    };
    let search = |use_index: bool, journals: bool| {
        let t = text_search_treatment::TextSearch::new(
            forensics_core::search::text::parse_terms("phare").unwrap(),
            false,
            false,
            true,
            use_index,
        )
        .with_rows(true, journals);
        state
            .with_case(|c| t.prepare(&lent(c), source).unwrap())
            .unwrap();
        t.case_rows(&state, source, &none, &mut || {}).unwrap();
        t.ended(&state, false, None);
        state
            .with_case(|c| {
                let s = text_search::list(c.connection()).unwrap().remove(0);
                (s.terms[0].items, s.kinds)
            })
            .unwrap()
    };
    let without = (2, "artifact,messenger,no_journal".to_string());
    let with = (3, "artifact,messenger,journal".to_string());
    let check = |what: &str| {
        for use_index in [false, true] {
            assert_eq!(search(use_index, false), without, "{what}, {use_index}");
            assert_eq!(search(use_index, true), with, "{what}, {use_index}");
        }
    };
    check("no index");
    assert_eq!(index(false), 5_002);
    check("without the journals");
    assert_eq!(index(true), 5_003);
    check("with them");
    // A row the index never saw.
    state
        .with_case(|c| add(c.connection(), "prefetch", files[0], "phare"))
        .unwrap();
    assert_eq!(search(true, false).0, 3, "out of date: all are read");
}

/// `FORENSICS_CASE_DB`: `<a COPY of a case>|<source row>|<term>`. The artefacts
/// and messages indexed (the journals aside), then the term looked for in them
/// without and with the index: the times, and the same results.
#[test]
#[ignore]
fn real_case_rows() {
    use forensics_core::case::{fulltext, text_search};
    let Ok(spec) = std::env::var("FORENSICS_CASE_DB") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let source: i64 = p[1].parse().unwrap();
    let state = AppState::new();
    state.replace_current_case(Case::open(std::path::Path::new(p[0])).unwrap());
    let none = CancellationToken::new();
    let at = std::time::Instant::now();
    let n = state
        .with_case(|c| file_refs::treatable_sources(&lent(c)).unwrap())
        .unwrap();
    println!("treatable sources {n:?}: {:?}", at.elapsed());
    let at = std::time::Instant::now();
    let t = indexing::ContentIndexing::new(false, false, true, None).with_rows(true, false);
    state
        .with_case(|c| t.prepare(&lent(c), source).unwrap())
        .unwrap();
    t.case_rows(&state, source, &none, &mut || {}).unwrap();
    t.finished(&state, source, &none).unwrap();
    let (counts, covered) = state
        .with_case(|c| {
            let conn = c.connection();
            (
                fulltext::counts(conn, Some(source)).unwrap(),
                fulltext::covered(conn, source).unwrap(),
            )
        })
        .unwrap();
    println!("indexed: {:?} {counts:?} {covered:?}", at.elapsed());
    let mut found = Vec::new();
    for use_index in [false, true] {
        let at = std::time::Instant::now();
        let t = text_search_treatment::TextSearch::new(
            forensics_core::search::text::parse_terms(p[2]).unwrap(),
            false,
            false,
            true,
            use_index,
        )
        .with_rows(true, false);
        state
            .with_case(|c| t.prepare(&lent(c), source).unwrap())
            .unwrap();
        t.case_rows(&state, source, &none, &mut || {}).unwrap();
        t.ended(&state, false, None);
        let took = at.elapsed();
        let at = std::time::Instant::now();
        let term = state
            .with_case(|c| {
                let term = text_search::list(c.connection()).unwrap().remove(0).terms[0].clone();
                text_search::hits(c.connection(), term.id, 0, 200).unwrap();
                term
            })
            .unwrap();
        println!(
            "index {use_index}: {took:?}, {} items, {} matches; first page {:?}",
            term.items,
            term.matches,
            at.elapsed()
        );
        found.push((term.items, term.matches));
    }
    assert_eq!(found[0], found[1]);
}

/// Removed from the case, a source or a host goes with all that came from it;
/// not while something runs on it, and then nothing of it is touched.
#[test]
fn a_removal_erases_what_came_from_the_source_unless_it_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "REMOVAL", &BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let add = |host_id, display_name, parent_source_id| {
        let source = sources::NewSource {
            host_id,
            display_name,
            backend_kind: "partition",
            parent_source_id,
            ..Default::default()
        };
        let id = sources::add_source(conn, &source).unwrap();
        let file = file_refs::NewFile {
            address: "a".into(),
            name: "a.txt".into(),
            path: "/a.txt".into(),
            ..Default::default()
        };
        file_refs::upsert_files(conn, id, None, &[file]).unwrap();
        id
    };
    let [pc, phone] = ["PC", "Phone"].map(|name| hosts::create_host(conn, name).unwrap());
    let image = add(pc, "disk.dd", None);
    let volume = add(pc, "C:", Some(image));
    add(pc, "usb.dd", None);
    add(phone, "phone.zip", None);
    let state = AppState::new();
    state.replace_current_case(case);
    let left = || {
        state.with_case(|c| {
            [
                "file_ref",
                "source WHERE deleted_on IS NULL",
                "host WHERE deleted_on IS NULL",
            ]
            .map(|what| {
                let sql = format!("SELECT COUNT(*) FROM {what}");
                let n = c.connection().query_row(&sql, [], |r| r.get::<_, i64>(0));
                n.unwrap()
            })
        })
    };

    let busy = [VolumeKey::Case(volume)];
    let (job, _) = state.begin_treatment(&busy).unwrap();
    for what in [Purge::Source(image), Purge::Host(pc)] {
        purge_blocking(None, &state, what).unwrap_err();
    }
    assert_eq!(left().unwrap(), [4, 4, 2]);
    state.end_treatment(&busy, job);

    purge_blocking(None, &state, Purge::Source(image)).unwrap();
    assert_eq!(left().unwrap(), [2, 2, 2]);
    purge_blocking(None, &state, Purge::Host(phone)).unwrap();
    assert_eq!(left().unwrap(), [1, 1, 1]);
    // Free again.
    assert!(state.begin_treatment(&busy).is_ok());
}
