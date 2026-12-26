use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

const MODULES: &str = "Base\tSize\tLinked\tVersion\tName\tPDB\tPDB key\n\
0x00007ff600000000\t0x5000\t2020-01-01 00:00:00\t1.0\tC:\\x\\app.exe\tapp.pdb\tAB1\n\
0x00007ffe00000000\t0x20000\t2021-01-01 00:00:00\t10.0\tC:\\Windows\\System32\\ntdll.dll\tntdll.pdb\tCD2\n";

fn all() -> HashSet<&'static str> {
    STRINGS
        .iter()
        .copied()
        .chain([
            "memory.system",
            "memory.processes",
            "memory.environment",
            "memory.process_sids",
            "memory.handles",
            "memory.network",
            "memory.callbacks",
            "memory.ssdt",
            "memory.modules",
            "memory.threads",
            "memory.handles",
            "memory.regions",
        ])
        .collect()
}

fn rows_with(kind: Kind, path: &str, bytes: &[u8], beside: &[(&str, &str)]) -> Vec<NewArtifact> {
    let siblings: Vec<(String, Vec<u8>)> = beside
        .iter()
        .map(|(n, c)| (n.to_string(), c.as_bytes().to_vec()))
        .collect();
    let find = move |name: &str| -> Option<Arc<dyn DataSource>> {
        siblings
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| Arc::new(BytesSource::new(c.clone())) as Arc<dyn DataSource>)
    };
    let input = Input {
        path,
        source: Arc::new(BytesSource::new(bytes.to_vec())),
        sibling: &find,
    };
    read_parts(kind, &input, &all(), &|| false, &mut |_| {}, &mut |_| {}).unwrap()
}

fn text<'a>(a: &'a NewArtifact, k: &str) -> Option<&'a str> {
    a.data.get(k).and_then(|v| v.as_str())
}

#[test]
fn the_files_of_a_memory_image_are_told_by_name() {
    use super::super::{classify, Role};
    for (path, kind) in [
        ("/Physical memory.bin", Kind::Memory),
        ("/Physical memory (written part).bin", Kind::Memory),
        ("/Memory/0x0000000b82583000.bin", Kind::Memory),
        ("/MEMORY.DMP!mem:x/Dump header.txt", Kind::Header),
        ("/Dump information.txt", Kind::Header),
        ("/Modules.txt", Kind::Modules),
        ("/Unloaded modules.txt", Kind::Unloaded),
        ("/Threads.txt", Kind::Threads),
        ("/Handles.txt", Kind::Handles),
        ("/Memory regions.txt", Kind::Regions),
    ] {
        assert_eq!(identify(path), Some(kind), "{path}");
        assert!(
            matches!(classify(path), Some(Role::Memory(k)) if k == kind),
            "{path}"
        );
    }
    // A folder called Memory holding something else is not a range.
    assert_eq!(identify("/Memory/notes.bin"), None);
    assert_eq!(identify("/Windows/notes.txt"), None);
}

#[test]
fn threads_are_placed_in_the_modules_and_the_stray_ones_flagged() {
    let threads = "Id\tCreated\tStart address\tInstruction\tStack pointer\tSuspend\tPriority class\tPriority\tTEB\tStack\tStack size\n\
7\t2023-11-14 22:13:20\t0x7ff600001000\t0x7ffe00001234\t0xd30000\t0\t0\t8\t0xb4c000\t0xd2f000\t0x2000\n\
8\t\t\t0x1a0000\t0xd40000\t0\t0\t8\t0xb4d000\t0xd3f000\t0x2000\n";
    let rows = rows_with(
        Kind::Threads,
        "/Threads.txt",
        threads.as_bytes(),
        &[("Modules.txt", MODULES)],
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "module"), Some("ntdll.dll"));
    assert_eq!(text(&rows[0], "suspect"), None);
    assert_eq!(rows[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(text(&rows[1], "module"), None);
    assert_eq!(
        text(&rows[1], "suspect"),
        Some("instruction outside every module")
    );
    // Without the module list nothing is said of where the code is.
    let rows = rows_with(Kind::Threads, "/Threads.txt", threads.as_bytes(), &[]);
    assert!(rows.iter().all(|r| text(r, "suspect").is_none()));
}

#[test]
fn modules_regions_and_handles_are_read_back_and_a_foreign_file_is_left_alone() {
    let rows = rows_with(Kind::Modules, "/Modules.txt", MODULES.as_bytes(), &[]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].title.as_deref(), Some("ntdll.dll"));
    assert_eq!(text(&rows[1], "pdb_key"), Some("CD2"));
    assert_eq!(rows[1].data["size"], 0x20000);
    assert_eq!(text(&rows[1], "state"), Some("loaded"));
    let gone = "Base\tSize\tLinked\tName\n0x00007ff700000000\t0x1000\t\tC:\\x\\gone.dll\n";
    let rows = rows_with(
        Kind::Unloaded,
        "/Unloaded modules.txt",
        gone.as_bytes(),
        &[],
    );
    assert_eq!(text(&rows[0], "state"), Some("unloaded"));
    assert_eq!(text(&rows[0], "module"), Some("C:\\x\\gone.dll"));

    let regions = "Base\tSize\tState\tType\tProtection\tExecutable private\n\
0x0000000000000000\t0x10000\tfree\t\tno access\t\n\
0x0000000000020000\t0x1000\tcommit\tprivate\trwx\tyes\n\
0x00007ffe00001000\t0x1000\tcommit\timage\trx\t\n";
    let rows = rows_with(
        Kind::Regions,
        "/Memory regions.txt",
        regions.as_bytes(),
        &[("Modules.txt", MODULES)],
    );
    // The free region is no memory.
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "suspect"), Some("private executable memory"));
    assert_eq!(text(&rows[1], "module"), Some("ntdll.dll"));
    assert_eq!(text(&rows[1], "suspect"), None);

    let handles = "Handle\tType\tAccess\tName\n0x44\tMutant\t0x1f0001\t\\BaseNamedObjects\\lock\n";
    let rows = rows_with(Kind::Handles, "/Handles.txt", handles.as_bytes(), &[]);
    assert_eq!(text(&rows[0], "handle_type"), Some("Mutant"));
    assert_eq!(
        text(&rows[0], "object_name"),
        Some("\\BaseNamedObjects\\lock")
    );

    // A `Handles.txt` of someone's disk is nothing of ours.
    assert!(rows_with(Kind::Handles, "/x/Handles.txt", b"pid 4 System\n", &[]).is_empty());
    assert!(rows_with(Kind::Threads, "/x/Threads.txt", b"a\tb\n", &[]).is_empty());
}

#[test]
fn the_header_gives_its_facts() {
    let text_ = "Windows minidump\n\nFormat version: 0xa793\nProcessor architecture: AMD64\n";
    let rows = rows_with(Kind::Header, "/Dump information.txt", text_.as_bytes(), &[]);
    assert_eq!(rows.len(), 3);
    assert_eq!(text(&rows[0], "item"), Some("Format"));
    assert_eq!(text(&rows[2], "value"), Some("AMD64"));
    assert!(rows_with(Kind::Header, "/Dump header.txt", b"hello\n", &[]).is_empty());
}

#[test]
fn the_memory_gives_its_strings_and_a_password_joins_the_secrets() {
    let mut m = vec![0u8; 0x2000];
    let mut put = |at: usize, s: &[u8]| m[at..at + s.len()].copy_from_slice(s);
    put(0x100, b"GET https://example.org/a HTTP/1.1");
    put(0x300, b"Authorization: Basic YWRtaW46aHVudGVyMg== ");
    let rows = rows_with(Kind::Memory, "/Physical memory.bin", &m, &[]);
    let url = rows.iter().find(|r| r.kind == "memory.urls").unwrap();
    assert_eq!(text(url, "url"), Some("https://example.org/a"));
    assert_eq!(text(url, "address"), Some("0x0000000000000104"));
    assert_eq!(text(url, "encoding"), Some("ASCII"));
    let secret = rows.iter().find(|r| r.kind == "memory.secrets").unwrap();
    assert_eq!(text(secret, "decoded"), Some("admin:hunter2"));
    assert_eq!(text(secret, "password"), Some("hunter2"));

    // A minidump's range: addresses are virtual, from the range's own.
    let rows = rows_with(Kind::Memory, "/Memory/0x00007ff600000000.bin", &m, &[]);
    let url = rows.iter().find(|r| r.kind == "memory.urls").unwrap();
    assert_eq!(text(url, "address"), Some("0x00007ff600000104"));

    // A dump whose writing stopped: the whole is read, what lies after the written
    // part (here, the 0x1000 first bytes) is flagged, the written part is a copy.
    let written = String::from_utf8(vec![b'x'; 0x1000]).unwrap();
    let beside = [("Physical memory (written part).bin", written.as_str())];
    let rows = rows_with(Kind::Memory, "/Physical memory.bin", &m, &beside);
    let url = rows.iter().find(|r| r.kind == "memory.urls").unwrap();
    assert_eq!(text(url, "memory_zone"), None, "inside the written part");
    let mut late = vec![0u8; 0x2000];
    late[0x1800..0x1800 + 21].copy_from_slice(b"see http://late.test/");
    let rows = rows_with(Kind::Memory, "/Physical memory.bin", &late, &beside);
    let url = rows.iter().find(|r| r.kind == "memory.urls").unwrap();
    assert!(text(url, "memory_zone")
        .unwrap()
        .starts_with("after the written part"));
    assert!(rows_with(
        Kind::Memory,
        "/Physical memory (written part).bin",
        &m,
        &[("Physical memory.bin", "x")]
    )
    .is_empty());
}

#[test]
fn mft_records_found_in_memory_are_rows_with_their_folder() {
    use crate::memory::mft::tests::record;
    let mut m = vec![0u8; 0x4000];
    let folder = record(80, "Docs", 3);
    let file = record(81, "secret.docx", 1);
    m[0x400..0x800].copy_from_slice(&folder);
    m[0x1000..0x1400].copy_from_slice(&file);
    // The same file again, elsewhere.
    m[0x2000..0x2400].copy_from_slice(&file);
    // A record not on a 1 024 boundary is not looked at.
    m[0x3200..0x3600].copy_from_slice(&record(82, "off.txt", 1));
    let rows = rows_with(Kind::Memory, "/Physical memory.bin", &m, &[]);
    let files: Vec<&NewArtifact> = rows.iter().filter(|r| r.kind == "memory.mft").collect();
    assert_eq!(files.len(), 2);
    let f = files
        .iter()
        .find(|r| text(r, "name") == Some("secret.docx"))
        .unwrap();
    assert_eq!(f.data["occurrences"], 2);
    assert_eq!(f.data["file_record"], 81);
    assert_eq!(text(f, "state"), Some("in use"));
    assert_eq!(text(f, "address"), Some("0x0000000000001000"));
    assert!(text(f, "si_created").is_some());
    let d = files
        .iter()
        .find(|r| text(r, "name") == Some("Docs"))
        .unwrap();
    assert_eq!(text(d, "entry_type"), Some("Folder"));
}

#[test]
fn onion_names_and_media_are_reported() {
    let mut m = vec![0u8; 0x3000];
    let mut put = |at: usize, s: &[u8]| m[at..at + s.len()].copy_from_slice(s);
    put(0x100, b"visit abcdefgh234567ij.onion/index now");
    put(0x200, b"piece abcdefghi.onion only");
    // A tiny PNG.
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, data) in [
        (&b"IHDR"[..], &[0, 0, 0, 20, 0, 0, 0, 10, 8, 2, 0, 0, 0][..]),
        (b"IDAT", &[1u8; 30][..]),
        (b"IEND", &[][..]),
    ] {
        png.extend((data.len() as u32).to_be_bytes());
        png.extend(kind);
        png.extend(data);
        png.extend([0, 0, 0, 0]);
    }
    let png_len = png.len();
    put(0x1000, &png);
    let rows = rows_with(Kind::Memory, "/Physical memory.bin", &m, &[]);
    let onions: Vec<&NewArtifact> = rows.iter().filter(|r| r.kind == "memory.onions").collect();
    assert_eq!(onions.len(), 2);
    let whole = onions
        .iter()
        .find(|r| text(r, "onion") == Some("abcdefgh234567ij.onion"))
        .expect("the v2 address");
    assert_eq!(text(whole, "onion_version"), Some("v2 (16 characters)"));
    assert!(onions
        .iter()
        .any(|r| text(r, "onion_version").is_some_and(|v| v.starts_with("incomplete"))));
    let media = rows
        .iter()
        .find(|r| r.kind == "memory.media")
        .expect("a picture");
    assert_eq!(text(media, "format"), Some("PNG"));
    assert_eq!(text(media, "dimensions"), Some("20 × 10"));
    assert_eq!(media.data["size"], png_len as i64);
    assert_eq!(media.data["file_offset"], 0x1000);
    assert_eq!(media.title.as_deref(), Some("PNG 0x0000000000001000"));
}

#[test]
fn only_the_artefacts_asked_for_are_searched() {
    let mut m = vec![0u8; 0x1000];
    let s = b"https://example.org/a user@example.org";
    m[0x10..0x10 + s.len()].copy_from_slice(s);
    let find = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let input = Input {
        path: "/Physical memory.bin",
        source: Arc::new(BytesSource::new(m)),
        sibling: &find,
    };
    let wanted: HashSet<&str> = ["memory.emails"].into_iter().collect();
    let rows = read_parts(
        Kind::Memory,
        &input,
        &wanted,
        &|| false,
        &mut |_| {},
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "memory.emails");
}

/// `FORENSICS_MEMORY_DUMP=<file> cargo test -p forensics-core --release --lib --
/// artifacts::memory::tests::real_memory_artifacts --ignored --nocapture`: a real
/// image mounted as a volume, every file of it read by this catalogue.
#[test]
#[ignore]
fn real_memory_artifacts() {
    let Ok(path) = std::env::var("FORENSICS_MEMORY_DUMP") else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(src)
        .unwrap()
        .expect("no volume");
    let mut files: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .filter(|e| !e.is_dir)
        .map(|e| format!("/{}", e.name))
        .collect();
    if let Ok(ranges) = fs.read_dir("/Memory") {
        files.extend(ranges.into_iter().map(|e| format!("/Memory/{}", e.name)));
    }
    let mut totals: std::collections::BTreeMap<String, usize> = Default::default();
    let mut samples: std::collections::BTreeMap<String, Vec<NewArtifact>> = Default::default();
    for f in files {
        let Some(crate::artifacts::Role::Memory(kind)) = crate::artifacts::classify(&f) else {
            continue;
        };
        let started = std::time::Instant::now();
        let source: Arc<dyn DataSource> = Arc::from(fs.open_file(&f).unwrap());
        let dir = f.rsplit_once('/').map_or("", |(d, _)| d).to_string();
        let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
            fs.open_file(&format!("{dir}/{name}"))
                .ok()
                .map(|s| Arc::from(s) as Arc<dyn DataSource>)
        };
        let input = Input {
            path: &f,
            source,
            sibling: &sibling,
        };
        let mut bytes = 0u64;
        let rows = read_parts(
            kind,
            &input,
            &all(),
            &|| false,
            &mut |n| bytes += n,
            &mut |_| {},
        )
        .unwrap();
        if started.elapsed().as_millis() > 500 || !rows.is_empty() {
            println!(
                "{f}: {} rows in {:?} ({} bytes counted)",
                rows.len(),
                started.elapsed(),
                bytes
            );
        }
        for r in rows {
            // Every row, as JSON lines, for a comparison with what the machine says.
            if let Ok(dir) = std::env::var("FORENSICS_MEMORY_ROWS") {
                use std::io::Write;
                let mut out = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(format!("{dir}/{}.jsonl", r.kind))
                    .unwrap();
                writeln!(out, "{}", serde_json::to_string(&r.data).unwrap()).unwrap();
            }
            *totals.entry(r.kind.clone()).or_default() += 1;
            let s = samples.entry(r.kind.clone()).or_default();
            if s.len() < 40 {
                s.push(r);
            }
        }
    }
    // The pictures of the first media found, as the viewers draw them.
    let registry = crate::viewer::ViewerRegistry::with_defaults();
    for r in samples.get("memory.media").into_iter().flatten().take(40) {
        let whole: Arc<dyn DataSource> = Arc::from(fs.open_file("/Physical memory.bin").unwrap());
        let (offset, size) = (
            r.data["file_offset"].as_u64().unwrap(),
            r.data["size"].as_u64().unwrap(),
        );
        let name = format!(
            "media.{}",
            r.data["format"].as_str().unwrap().to_lowercase()
        );
        let part: Arc<dyn DataSource> =
            Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                whole,
                offset,
                size,
                name.clone(),
            ));
        match registry.picture(&part, &name) {
            Ok(Some(p)) => println!("   picture {name}: {} bytes {}", p.data.len(), p.mime_type),
            other => println!("   picture {name}: none ({:?})", other.map(|o| o.is_some())),
        }
    }
    for (kind, n) in &totals {
        println!("== {kind}: {n}");
        for r in &samples[kind] {
            println!(
                "   {:?} {}",
                r.title,
                serde_json::to_string(&r.data)
                    .unwrap()
                    .chars()
                    .take(220)
                    .collect::<String>()
            );
        }
    }
}

#[test]
fn the_reading_says_what_it_is_doing_and_counts_the_bytes_once_per_file() {
    let m = vec![0u8; 0x4000];
    let find = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let input = Input {
        path: "/Physical memory.bin",
        source: Arc::new(BytesSource::new(m)),
        sibling: &find,
    };
    let wanted: HashSet<&str> = ["memory.urls", "memory.processes"].into_iter().collect();
    let (mut bytes, mut phases) = (0u64, Vec::new());
    read_parts(
        Kind::Memory,
        &input,
        &wanted,
        &|| false,
        &mut |n| bytes += n,
        &mut |p| phases.push(p.key),
    )
    .unwrap();
    assert_eq!(phases, vec!["strings", "processes"]);
    // Two passes share the file's bar: never more than the file.
    assert!(bytes <= 0x4000, "{bytes}");
}
