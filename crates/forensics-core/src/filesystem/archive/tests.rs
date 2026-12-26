//! One regression test per format, on real archives: small samples from
//! libarchive's own test suite (BSD-2-Clause, `testdata/archives/
//! LICENSE-libarchive`) made by the original tools (RAR, 7-Zip, Microsoft
//! cabarc, LHa, cpio, mkisofs, rpmbuild), and a XAR made by macOS's `xar`.
//! Every expected (length, CRC-32) was taken from `bsdtar` -- libarchive,
//! an independent implementation -- extracting the same item.

use std::sync::Arc;

use super::open;
use crate::datasource::DataSource;
use crate::filesystem::FileSystem;

fn archive(name: &str) -> Box<dyn FileSystem> {
    let path = format!("{}/testdata/archives/{name}", env!("CARGO_MANIFEST_DIR"));
    let src: Arc<dyn DataSource> =
        Arc::new(crate::datasource::file_source::FileDataSource::open(path.as_ref()).unwrap());
    open(src, Some(name))
        .unwrap()
        .unwrap_or_else(|| panic!("{name} not recognized"))
}

/// `(length, crc32)` of `path` read through `fs`.
fn digest(fs: &dyn FileSystem, path: &str) -> (usize, String) {
    let s = fs.open_file(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let data = s.read_range(0..s.len()).unwrap();
    let mut h = crc32fast::Hasher::new();
    h.update(&data);
    (data.len(), format!("{:08x}", h.finalize()))
}

/// The one item inside a one-item archive (a compressed file, an RPM).
fn nested(fs: &dyn FileSystem) -> Box<dyn FileSystem> {
    let e = fs.read_dir("/").unwrap().remove(0);
    let s: Arc<dyn DataSource> = Arc::from(fs.open_entry("/x", Some(&e.address)).unwrap());
    open(s, Some(&e.name)).unwrap().expect("a nested archive")
}

#[test]
fn every_format_reads_what_bsdtar_reads() {
    for (file, path, len, crc) in [
        (
            "test_read_format_rar5_stored.rar",
            "/helloworld.txt",
            29,
            "95a043b4",
        ),
        ("test_read_format_cab_1.cab", "/dir1/file1", 60, "0fde1daa"),
        ("test_read_format_cab_1.cab", "/dir2/file2", 78, "82049b62"),
        // MSZIP over several blocks: each continues the previous history.
        ("test_read_format_cab_3.cab", "/zero", 33000, "23b8cfb6"),
        // LZX with E8 translation -- an operand of 0 must stay 0 (the
        // upstream `lzxd` bug fixed in `filesystem::lzx`).
        ("test_read_format_cab_lzx_e8.cab", "/e8.bin", 30, "a51eaa9b"),
        (
            "test_read_format_cpio_bin_be.cpio",
            "/file1111222233334444",
            5,
            "8587d865",
        ),
        ("test_read_format_lha_lh6.lzh", "/file1", 60, "0fde1daa"),
        ("test_read_format_lha_lh6.lzh", "/file2", 78, "82049b62"),
        ("test_read_format_lha_lh7.lzh", "/file1", 60, "0fde1daa"),
        ("test_read_format_lha_lh7.lzh", "/file2", 78, "82049b62"),
        ("test_read_format_7zip_lzma2.7z", "/file1", 2844, "ddfc1ce5"),
        ("sample.xar", "/hello.txt", 9, "05e8b4a8"),
        ("sample.xar", "/docs/sample.txt", 36366, "f8169c2f"),
    ] {
        let fs = archive(file);
        assert_eq!(
            digest(fs.as_ref(), path),
            (len, crc.to_string()),
            "{file} {path}"
        );
    }
}

#[test]
fn an_iso_inside_a_z_reads_with_rock_ridge_names() {
    let fs = nested(archive("test_read_format_iso_joliet_rockridge.iso.Z").as_ref());
    let mut names: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "dir",
            "hardlink",
            "long-joliet-file-name.textfile",
            "symlink"
        ]
    );
    assert_eq!(
        digest(fs.as_ref(), "/hardlink"),
        (6, "363a3020".to_string())
    );
}

#[test]
fn an_rpm_opens_down_to_its_files() {
    let rpm = archive("test_read_format_cpio_svr4_gzip_rpm.rpm");
    let row = rpm.read_dir("/").unwrap().remove(0);
    assert_eq!(row.name, "payload.cpio.gz");
    let gz = nested(rpm.as_ref());
    let cpio = nested(gz.as_ref());
    for f in ["file1", "file2", "file3"] {
        assert_eq!(
            digest(cpio.as_ref(), &format!("/etc/{f}")),
            (6, "363a3020".to_string()),
            "{f}"
        );
    }
}

#[test]
fn rar4_lists_everything_and_reads_stored_entries() {
    let fs = archive("test_read_format_rar.rar");
    let root = fs.read_dir("/").unwrap();
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
    for n in ["test.txt", "testlink", "testdir", "testemptydir"] {
        assert!(names.contains(&n), "{names:?}");
    }
    assert_eq!(
        digest(fs.as_ref(), "/test.txt"),
        (20, "bec8a242".to_string())
    );
    assert_eq!(
        digest(fs.as_ref(), "/testdir/test.txt"),
        (20, "bec8a242".to_string())
    );
}

/// A compressed RAR 5 entry decodes (through `rars`) to what bsdtar gets.
#[test]
fn rar5_compressed_entries_decode() {
    let fs = archive("test_read_format_rar5_compressed.rar");
    let row = fs.read_dir("/").unwrap().remove(0);
    assert!(
        row.attributes.contains(&"compressed"),
        "{:?}",
        row.attributes
    );
    assert_eq!(
        digest(fs.as_ref(), "/test.bin"),
        (1200, "7cca70cd".to_string())
    );
}

#[test]
fn lha_utf16_names_decode() {
    let fs = archive("test_read_format_lha_filename_utf16.lzh");
    let root: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(root.iter().any(|n| n == "テスト"), "{root:?}");
    assert!(
        root.iter().any(|n| n.ends_with(".txt") && !n.is_ascii()),
        "{root:?}"
    );
}

/// An ISO added as a disk image mounts as a volume through the ordinary
/// filesystem registry, with its descriptor as "Propriétés".
#[test]
fn an_iso_mounts_as_a_volume() {
    let z = archive("test_read_format_iso_joliet_rockridge.iso.Z");
    let e = z.read_dir("/").unwrap().remove(0);
    let iso: Arc<dyn DataSource> = Arc::from(z.open_entry("/x", Some(&e.address)).unwrap());
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(iso)
        .unwrap()
        .expect("an ISO 9660 volume");
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "ISO 9660");
    assert!(info.total_bytes > 0);
    assert!(info.properties.iter().any(|p| p.key == "isoNames"
        && p.value == crate::filesystem::FsPropertyValue::Text("Rock Ridge".into())));
    let mut names: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "dir",
            "hardlink",
            "long-joliet-file-name.textfile",
            "symlink"
        ]
    );
}

/// A source that *is* an archive (a ZIP added as a file: a phone's
/// file-system extraction) mounts as its volume through the ordinary
/// registry -- browsed, inventoried and treated like any other.
#[test]
fn an_archive_source_mounts_as_its_volume() {
    let path = format!("{}/testdata/zip_sample.zip", env!("CARGO_MANIFEST_DIR"));
    let src: Arc<dyn DataSource> =
        Arc::new(crate::datasource::file_source::FileDataSource::open(path.as_ref()).unwrap());
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(src)
        .unwrap()
        .expect("the archive as a volume");
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "ZIP archive");
    assert!(fs.estimated_entries().is_some());
    let s = fs.open_file("/stored.txt").unwrap();
    assert_eq!(s.read_range(0..s.len()).unwrap(), b"hello zip\n");
}

/// A folder of an archive opens (empty) -- the browser's single-click
/// preview opens folders too; it used to be "no such archive entry".
#[test]
fn an_archive_folder_opens_empty() {
    let fs = archive("sample.xar");
    let docs = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "docs")
        .unwrap();
    assert!(docs.is_dir);
    assert_eq!(
        fs.open_entry("/docs", Some(&docs.address)).unwrap().len(),
        0
    );
    assert_eq!(fs.open_file("/docs").unwrap().len(), 0);
}

/// `FORENSICS_NESTED_PROBE=<image.E01>|<partition offset>|<file of addresses>`:
/// opens each address (archive entries, nested ones included) in order and
/// reads its first 16 bytes, timing the whole -- what a treatment does over
/// an archive's included content.
#[test]
#[ignore]
fn nested_archive_entries_open_fast() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_NESTED_PROBE") else {
        return;
    };
    let parts: Vec<&str> = spec.split('|').collect();
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(parts[0])).unwrap());
    let offset: u64 = parts[1].parse().unwrap();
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
    let mut addresses: Vec<String> = std::fs::read_to_string(parts[2])
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    // In the treatment's order: by place, level by level.
    let place = |a: &str| -> Vec<u64> {
        a.split('!')
            .skip(1)
            .map(|s| {
                s.rsplit(':')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0)
            })
            .collect()
    };
    addresses.sort_by_cached_key(|a| place(a));
    // Every container on the way is included (the browsing allowlist).
    let mut included = std::collections::HashMap::new();
    for a in &addresses {
        let segs: Vec<&str> = a.split('!').collect();
        for k in 1..segs.len() {
            included.insert(
                segs[..k].join("!"),
                crate::filesystem::IncludedElements {
                    archive: 1,
                    embedded: 0,
                },
            );
        }
    }
    fs.set_included_archives(included);
    if let Ok(out) = std::env::var("FORENSICS_NESTED_DUMP") {
        let cab = fs
            .open_entry("/__probe__", Some(addresses[0].split('!').next().unwrap()))
            .unwrap();
        std::fs::write(out, cab.read_range(0..cab.len()).unwrap()).unwrap();
        return;
    }
    let started = std::time::Instant::now();
    let (mut ok, mut failed) = (0u64, 0u64);
    let mut slow: Vec<(std::time::Duration, String)> = Vec::new();
    for (i, a) in addresses.iter().enumerate() {
        let t = std::time::Instant::now();
        match fs.open_entry("/__probe__", Some(a)) {
            Ok(s) => {
                let _ = s.read_range(0..16);
                ok += 1;
            }
            Err(_) => failed += 1,
        }
        slow.push((t.elapsed(), a.clone()));
        if i % 2000 == 0 {
            println!(
                "{i} / {} after {:?}  ({a})",
                addresses.len(),
                started.elapsed()
            );
        }
    }
    slow.sort_by_key(|s| std::cmp::Reverse(s.0));
    let over = slow.iter().filter(|s| s.0.as_millis() >= 5);
    println!(
        "{} opens over 5 ms, {:?} in all; slowest:",
        over.clone().count(),
        over.map(|s| s.0).sum::<std::time::Duration>()
    );
    for (d, a) in slow.iter().take(15) {
        println!("  {d:?} {a}");
    }
    println!("{ok} opened, {failed} failed, in {:?}", started.elapsed());
    assert_eq!(failed, 0, "every entry of the file table opens");
}

/// A stream (`DataSource::sequential`) over some bytes.
struct Stream(crate::datasource::memory::BytesSource);

impl DataSource for Stream {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read_at(offset, buf)
    }
    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        self.0.metadata()
    }
    fn sequential(&self) -> bool {
        true
    }
}

/// Only an archive read at random is copied out of a stream; a TAR (read
/// forward) stays streamed, and so does anything over the size limits.
#[test]
fn only_archives_read_at_random_are_copied_out_of_a_stream() {
    let stream = |bytes: &[u8]| -> Arc<dyn DataSource> {
        Arc::new(Stream(crate::datasource::memory::BytesSource::new(
            bytes.to_vec(),
        )))
    };
    assert!(super::reads_at_random(
        stream(b"PK\x03\x04rest").as_ref(),
        None
    ));
    assert!(super::reads_at_random(
        stream(b"MSCF\0\0\0\0").as_ref(),
        None
    ));
    assert!(super::reads_at_random(
        stream(b"7z\xBC\xAF\x27\x1C").as_ref(),
        None
    ));
    let mut tar = vec![0u8; 1024];
    tar[257..262].copy_from_slice(b"ustar");
    assert!(!super::reads_at_random(
        stream(&tar).as_ref(),
        Some("a.tar")
    ));
    // A small stream is copied to memory: read at random afterwards.
    let copied = super::random_access(stream(b"PK\x03\x04data"));
    assert!(!copied.sequential());
    assert_eq!(copied.read_range(0..4).unwrap(), b"PK\x03\x04");
    // A source that isn't a stream is handed back as is.
    let plain: Arc<dyn DataSource> =
        Arc::new(crate::datasource::memory::BytesSource::new(b"PK".to_vec()));
    assert!(Arc::ptr_eq(
        &super::random_access(Arc::clone(&plain)),
        &plain
    ));
}

/// `FORENSICS_CAB_TIMING=<file.cab>`: reads every entry of a CAB in order,
/// whole, and times it (the folder's decoding speed).
#[test]
#[ignore]
fn cab_decoding_speed() {
    let Ok(path) = std::env::var("FORENSICS_CAB_TIMING") else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let fs = open(src, Some("x.cab")).unwrap().unwrap();
    let started = std::time::Instant::now();
    let mut total = 0u64;
    let mut stack = vec!["/".to_string()];
    let mut files = Vec::new();
    while let Some(d) = stack.pop() {
        for e in fs.read_dir(&d).unwrap() {
            let p = format!("{}/{}", d.trim_end_matches('/'), e.name);
            if e.is_dir {
                stack.push(p);
            } else {
                files.push((e.address.clone(), p));
            }
        }
    }
    files.sort_by_key(|(a, _)| a.rsplit(':').next().and_then(|n| n.parse::<u64>().ok()));
    for (a, p) in &files {
        let s = fs.open_entry(p, Some(a)).unwrap();
        total += s.read_range(0..s.len()).unwrap().len() as u64;
    }
    println!(
        "{} files, {} MB in {:?}",
        files.len(),
        total / 1_000_000,
        started.elapsed()
    );
}

/// A read just behind where the stream was decoded to (a file's head read,
/// then the same file read whole) is served from the bytes kept, never by
/// decoding the stream again from its start.
#[test]
fn a_read_just_behind_the_decoder_does_not_restart_it() {
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let shared = Arc::new(data.clone());
    let s = super::StreamSource::new(
        move || {
            Ok(Box::new(std::io::Cursor::new(shared.as_ref().clone()))
                as Box<dyn std::io::Read + Send>)
        },
        data.len() as u64,
        "s".into(),
    );
    let at = 150_000u64;
    assert_eq!(s.read_range(at..at + 512).unwrap(), data[150_000..150_512]);
    // The same entry read whole from its start: behind the decoder.
    assert_eq!(
        s.read_range(at..at + 40_000).unwrap(),
        data[150_000..190_000]
    );
    assert_eq!(s.read_range(at - 1000..at).unwrap(), data[149_000..150_000]);
    assert_eq!(
        s.opened.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "one decoder for the whole"
    );
    // Further back than what is kept: a new decoder, still right.
    assert_eq!(s.read_range(0..10).unwrap(), data[..10]);
}

/// A stream that counts the bytes read from it.
struct Counted(
    crate::datasource::memory::BytesSource,
    std::sync::atomic::AtomicU64,
);

impl DataSource for Counted {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn sequential(&self) -> bool {
        true
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read_at(offset, buf)?;
        self.1
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        self.0.metadata()
    }
}

/// `open` on a decompressed stream reads what the format needs, not what
/// every probe could: a TAR's headers only -- no ZIP directory looked for at
/// its end, no self-extractor's 4 MiB searched by 7z and RAR (each was a
/// decoding pass over the stream) -- and a ZIP behind something else than a
/// program is still found, last.
#[test]
fn a_stream_is_probed_by_its_head() {
    let mut tar = vec![0u8; 512];
    tar[..5].copy_from_slice(b"a.bin");
    tar[100..107].copy_from_slice(b"0000644");
    tar[124..135].copy_from_slice(format!("{:011o}", 1 << 20).as_bytes());
    tar[136..147].copy_from_slice(b"00000000000");
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[263..265].copy_from_slice(b"00");
    tar[148..156].copy_from_slice(b"        ");
    let sum: u32 = tar.iter().map(|&b| u32::from(b)).sum();
    tar[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    tar.resize(512 + (1 << 20) + 1024, 0);
    let read = |bytes: Vec<u8>, name: &str| {
        let s = Arc::new(Counted(
            crate::datasource::memory::BytesSource::new(bytes),
            Default::default(),
        ));
        let fs = open(s.clone(), Some(name)).unwrap();
        (fs, s.1.load(std::sync::atomic::Ordering::Relaxed))
    };
    let (fs, n) = read(tar, "a.tar");
    assert_eq!(fs.unwrap().read_dir("/").unwrap()[0].name, "a.bin");
    assert!(n < 16 * 1024, "{n} bytes read to list a 1 MiB TAR");

    let zip = std::fs::read(format!(
        "{}/testdata/zip_sample.zip",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut prefixed = b"#!/bin/sh\nexit 0\n".to_vec();
    prefixed.extend(&zip);
    let (fs, _) = read(prefixed, "installer.run");
    assert!(fs.is_some(), "a ZIP behind a script, in a stream");
}

/// A cabinet of one MSZIP folder: `blocks` blocks of 32 KiB declared, each
/// holding only four bytes (the listing never decodes them), one file.
fn zero_cab(blocks: u32) -> Vec<u8> {
    let body = b"CK\x03\x00".to_vec();
    let size = blocks as u64 * 32 * 1024;
    let data_at = 64u32;
    let total = data_at + blocks * (8 + body.len() as u32);
    let mut c = b"MSCF\0\0\0\0".to_vec();
    c.extend(total.to_le_bytes());
    c.extend([0; 4]);
    c.extend(44u32.to_le_bytes());
    c.extend([0; 4]);
    c.extend([3, 1]);
    c.extend(1u16.to_le_bytes());
    c.extend(1u16.to_le_bytes());
    c.extend([0; 6]);
    c.extend(data_at.to_le_bytes());
    c.extend((blocks as u16).to_le_bytes());
    c.extend(1u16.to_le_bytes());
    c.extend((size as u32).to_le_bytes());
    c.extend([0; 4]);
    c.extend([0; 8]);
    c.extend(b"big\0");
    assert_eq!(c.len() as u32, data_at);
    for _ in 0..blocks {
        c.extend([0; 4]);
        c.extend((body.len() as u16).to_le_bytes());
        c.extend(32768u16.to_le_bytes());
        c.extend(&body);
    }
    c
}

/// A cabinet folder that inflates a thousandfold or more is flagged like a
/// ZIP entry; a small one is not.
#[test]
fn a_cab_folder_of_zeros_is_flagged_as_a_bomb() {
    let flagged = |blocks: u32| {
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            zero_cab(blocks),
        ));
        let fs = open(src, Some("a.cab")).unwrap().unwrap();
        let rows = fs.read_dir("/").unwrap();
        rows[0].attributes.contains(&super::BOMB_ATTRIBUTE)
    };
    // 1 GiB (32 768 blocks of 32 KiB) held in 4 bytes a block.
    assert!(flagged(32 * 1024));
    // Far under the size threshold: never flagged.
    assert!(!flagged(16));
}

/// A decoder far from the offset asked for stops once the job is cancelled.
#[test]
fn a_cancelled_job_stops_a_stream_being_decoded() {
    use crate::filesystem::archive::StreamSource;
    use crate::job::{with_cancel, CancellationToken};
    let src = StreamSource::new(
        || Ok(Box::new(std::io::repeat(0)) as Box<dyn std::io::Read + Send>),
        u64::MAX / 2,
        "endless".into(),
    );
    let token = CancellationToken::new();
    let t = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        t.cancel();
    });
    let started = std::time::Instant::now();
    let err = with_cancel(&token, || src.read_at(1 << 50, &mut [0u8; 16])).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    assert!(started.elapsed().as_secs() < 10);
}

/// A ustar header of `kind` for `name` declaring `size`, checksummed.
fn tar_header(name: &str, kind: u8, size: u64) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = kind;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h
}

/// A member whose size only PAX gives (its ustar field 0): the next header is
/// after its data, and the member after it is listed too (as `tarfile` does).
#[test]
fn a_pax_size_moves_the_next_header() {
    let record = "13 size=1024\n";
    let mut tar = tar_header("PaxHeader", b'x', record.len() as u64);
    let mut body = record.as_bytes().to_vec();
    body.resize(512, 0);
    tar.extend(body);
    tar.extend(tar_header("big.bin", b'0', 0));
    tar.extend(vec![7u8; 1024]);
    tar.extend(tar_header("after.txt", b'0', 2));
    let mut two = b"hi".to_vec();
    two.resize(512, 0);
    tar.extend(two);
    tar.extend(vec![0u8; 1024]);
    let fs = crate::filesystem::archive::tar::open(Arc::new(
        crate::datasource::memory::BytesSource::new(tar),
    ))
    .unwrap()
    .unwrap();
    let mut names: Vec<(String, u64)> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.logical_size))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [("after.txt".to_string(), 2), ("big.bin".to_string(), 1024)]
    );
}
