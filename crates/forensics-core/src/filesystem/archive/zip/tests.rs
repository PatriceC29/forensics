use std::sync::Arc;

use std::io;

use super::*;
use crate::datasource::{DataSource, SourceMetadata};
use crate::filesystem::DirEntry;

/// Bytes as a `DataSource` (the archive itself).
struct Bytes(Vec<u8>, crate::datasource::SourceMetadata);

/// `bytes` as a file named `name` (what a compressed file's inner name is
/// derived from).
pub(crate) fn source(bytes: Vec<u8>, name: &str) -> Arc<dyn DataSource> {
    let len = bytes.len() as u64;
    Arc::new(Bytes(
        bytes,
        SourceMetadata {
            display_name: name.into(),
            backend_kind: crate::datasource::BackendKind::FsFile,
            origin_path: None,
            size: len,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        },
    ))
}

impl DataSource for Bytes {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let Some(rest) = self.0.get(offset as usize..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        &self.1
    }
}

/// A ZIP of stored entries (`name`, content), made on a Unix, each with the extra fields `extra`.
pub(crate) fn stored(entries: &[(&str, &[u8])], extra: &[u8]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let at = out.len() as u32;
        let mut common = Vec::new();
        common.extend([20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x5C]);
        common.extend(0u32.to_le_bytes());
        common.extend((data.len() as u32).to_le_bytes());
        common.extend((data.len() as u32).to_le_bytes());
        common.extend((name.len() as u16).to_le_bytes());
        common.extend(b"PK\x03\x04");
        out.extend(b"PK\x03\x04");
        out.extend(&common[..common.len() - 4]);
        out.extend(0u16.to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(*data);
        directory.extend(b"PK\x01\x02");
        directory.extend([10, 3]);
        directory.extend(&common[..common.len() - 4]);
        directory.extend((extra.len() as u16).to_le_bytes());
        directory.extend([0; 6]);
        directory.extend((0o100644u32 << 16).to_le_bytes());
        directory.extend(at.to_le_bytes());
        directory.extend(name.as_bytes());
        directory.extend(extra);
    }
    let at = out.len() as u32;
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((directory.len() as u32).to_le_bytes());
    out.extend(at.to_le_bytes());
    out.extend([0; 2]);
    out
}

/// Made by macOS's own `zip` (see `testdata/README.md`).
pub(crate) const SAMPLE: &[u8] = include_bytes!("../../../../testdata/zip_sample.zip");
const ZIP64: &[u8] = include_bytes!("../../../../testdata/zip_zip64.zip");

fn mount(bytes: &[u8]) -> Box<dyn FileSystem> {
    open(source(bytes.to_vec(), "test.zip"))
        .unwrap()
        .expect("a ZIP")
}

fn names(entries: &[DirEntry]) -> Vec<String> {
    let mut n: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    n.sort();
    n
}

fn read_all(s: &dyn DataSource) -> Vec<u8> {
    s.read_range(0..s.len()).unwrap()
}

fn crc(data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(data);
    h.finalize()
}

#[test]
fn lists_folders_explicit_and_implicit_and_utf8_names() {
    let fs = mount(SAMPLE);
    let root = fs.read_dir("/").unwrap();
    assert_eq!(
        names(&root),
        [
            "a",
            "docs",
            "emptydir",
            "inner.zip",
            "secret.txt",
            "stored.txt",
            "été.txt"
        ]
    );
    assert!(root.iter().find(|e| e.name == "a").unwrap().is_dir);
    // `a/b/c.txt` was added with no folder records at all.
    assert_eq!(names(&fs.read_dir("/a").unwrap()), ["b"]);
    assert_eq!(names(&fs.read_dir("/a/b").unwrap()), ["c.txt"]);
    assert!(fs.read_dir("/emptydir").unwrap().is_empty());
    // A file's path is not a folder.
    assert!(fs.read_dir("/stored.txt").is_err());
}

#[test]
fn a_stored_entry_reads_as_is_with_its_utc_time() {
    let fs = mount(SAMPLE);
    let row = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "stored.txt")
        .unwrap();
    // `touch -t 202401021530.45` in UTC: the extended timestamp, not the
    // DOS field (the writer's local time).
    assert_eq!(row.modified.as_deref(), Some("2024-01-02 15:30:45"));
    assert!(row
        .filesystem_metadata
        .iter()
        .any(|f| f.label == "Modified (DOS, local time)"));
    assert!(!row.attributes.contains(&"compressed"));
    let by_path = fs.open_file("/stored.txt").unwrap();
    assert_eq!(read_all(by_path.as_ref()), b"hello zip\n");
    let by_address = fs.open_entry("/x", Some(&row.address)).unwrap();
    assert_eq!(read_all(by_address.as_ref()), b"hello zip\n");
    assert!(fs.raw_streams("/stored.txt", None).unwrap().is_empty());
}

/// An extended timestamp that gives its three times in the central record (UFED's), and one that says the time is
/// not known: no other date is put in its place.
#[test]
fn an_extended_timestamp_gives_every_time_it_has() {
    let field = |times: [u32; 3]| {
        let mut f = b"UT\x0d\0\x07".to_vec();
        f.extend(times.iter().flat_map(|t| t.to_le_bytes()));
        f
    };
    let row = |times| {
        let fs = mount(&stored(&[("a", b"a")], &field(times)));
        let e = fs.read_dir("/").unwrap().remove(0);
        assert_eq!(e.time_basis, Some(crate::filesystem::TimeBasis::Utc));
        (e.modified, e.accessed, e.created)
    };
    let at = |s: &str| Some(format!("2026-01-02 03:04:0{s}"));
    assert_eq!(
        row([1_767_323_045, 1_767_323_046, 1_767_323_044]),
        (at("5"), at("6"), at("4"))
    );
    assert_eq!(row([0, 1_767_323_046, 0]), (None, at("6"), None));
}

/// The usual central record: a timestamp that announces its three times and has the first. What the NTFS field
/// before it says stays; a time of 0 leaves the entry its DOS date.
#[test]
fn an_extended_timestamp_takes_no_date_away() {
    let (unix, ntfs) = (1_767_323_045u32, |t: u32| {
        (u64::from(t) + 11_644_473_600) * 10_000_000
    });
    let mut extra = [&[0x0a, 0, 32, 0][..], &[0; 4], &[1, 0, 24, 0]].concat();
    for t in [unix, unix + 1, unix - 1] {
        extra.extend(ntfs(t).to_le_bytes());
    }
    extra.extend(b"UT\x05\0\x07");
    extra.extend(unix.to_le_bytes());
    let row = |extra: &[u8]| {
        let fs = mount(&stored(&[("a", b"a")], extra));
        fs.read_dir("/").unwrap().remove(0)
    };
    let at = |s: &str| Some(format!("2026-01-02 03:04:0{s}"));
    let e = row(&extra);
    assert_eq!(
        (e.modified, e.accessed, e.created),
        (at("5"), at("6"), at("4"))
    );
    let e = row(b"UT\x05\0\x01\0\0\0\0");
    assert_eq!(e.modified.as_deref(), Some("2026-01-01 00:00:00"));
    assert_eq!(e.time_basis, Some(TimeBasis::Local));
}

#[test]
fn a_deflated_entry_decompresses_and_seeks_both_ways() {
    let fs = mount(SAMPLE);
    let row = fs
        .read_dir("/docs")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "big.txt")
        .unwrap();
    assert!(row.attributes.contains(&"compressed"));
    let big = fs.open_file("/docs/big.txt").unwrap();
    assert_eq!(big.len(), 79_500);
    let all = read_all(big.as_ref());
    // The stored CRC proves the whole stream decompressed right.
    let stored_crc = row
        .filesystem_metadata
        .iter()
        .find(|f| f.label == "CRC-32")
        .unwrap()
        .value
        .clone();
    assert_eq!(format!("{:08x}", crc(&all)), stored_crc);
    assert!(all.starts_with(b"line 000000 "));
    // Forward, then backward (the decoder restarts), then forward again.
    for offset in [50_000u64, 10, 70_000] {
        let mut buf = vec![0u8; 300];
        let n = big.read_at(offset, &mut buf).unwrap();
        assert_eq!(&buf[..n], &all[offset as usize..offset as usize + n]);
    }
    let raw = fs.raw_streams("/docs/big.txt", None).unwrap();
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].source.len(), row.physical_size);
}

#[test]
fn an_encrypted_entry_is_listed_but_refused() {
    let _guard = crate::crypto::document_passwords::test_guard();
    crate::crypto::document_passwords::set(Vec::new());
    let fs = mount(SAMPLE);
    let row = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "secret.txt")
        .unwrap();
    assert!(row.attributes.contains(&"encrypted"));
    let err = fs.open_file("/secret.txt").err().unwrap().to_string();
    assert!(err.contains("encrypted"), "{err}");
}

#[test]
fn zip64_records_are_followed() {
    let fs = mount(ZIP64);
    let big = fs.open_file("/docs/big.txt").unwrap();
    let plain = mount(SAMPLE).open_file("/docs/big.txt").unwrap();
    assert_eq!(read_all(big.as_ref()), read_all(plain.as_ref()));
    assert_eq!(
        read_all(fs.open_file("/stored.txt").unwrap().as_ref()),
        b"hello zip\n"
    );
}

#[test]
fn data_before_the_archive_is_skipped() {
    // A self-extracting executable: a stub, then the archive, offsets
    // still relative to the archive's own start.
    let mut bytes = b"MZ".repeat(1000);
    bytes.extend_from_slice(SAMPLE);
    let fs = mount(&bytes);
    assert_eq!(
        read_all(fs.open_file("/stored.txt").unwrap().as_ref()),
        b"hello zip\n"
    );
    assert_eq!(fs.open_file("/docs/big.txt").unwrap().len(), 79_500);
}

#[test]
fn anything_else_is_not_a_zip_and_damage_never_panics() {
    assert!(open(source(
        b"just some text, no archive here".to_vec(),
        "test.zip"
    ))
    .unwrap()
    .is_none());
    assert!(open(source(Vec::new(), "test.zip")).unwrap().is_none());
    // Cut anywhere: no EOCD (not a ZIP), or a clean error -- never a panic.
    for cut in [
        10usize,
        1000,
        SAMPLE.len() / 2,
        SAMPLE.len() - 30,
        SAMPLE.len() - 1,
    ] {
        let _ = open(source(SAMPLE[..cut].to_vec(), "test.zip"));
    }
    // Garbage written over the central directory: an error, not a panic.
    let mut bytes = SAMPLE.to_vec();
    let eocd = bytes.len() - 22;
    let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    for b in &mut bytes[cd..cd + 60] {
        *b = 0xA5;
    }
    assert!(open(source(bytes, "test.zip")).is_err());
}

#[test]
fn a_header_claiming_an_impossible_size_is_refused() {
    // The central record of docs/big.txt now claims 4 GiB from ~33 KiB of
    // deflate -- more than deflate can produce: refused, never inflated.
    let mut bytes = SAMPLE.to_vec();
    let eocd = bytes.len() - 22;
    let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let name = b"docs/big.txt";
    let at = cd
        + bytes[cd..]
            .windows(name.len())
            .position(|w| w == name)
            .unwrap()
        - 46;
    bytes[at + 24..at + 28].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    let fs = mount(&bytes);
    let err = fs.open_file("/docs/big.txt").err().unwrap().to_string();
    assert!(err.contains("impossible"), "{err}");
}

#[test]
fn cp437_names_still_decode() {
    // 0x82 is 'é' in code page 437, and not valid UTF-8 on its own.
    assert_eq!(decode_name(b"caf\x82.txt", 0), "café.txt");
    assert_eq!(decode_name("café.txt".as_bytes(), 0), "café.txt");
    assert_eq!(decode_name("café.txt".as_bytes(), FLAG_UTF8), "café.txt");
}

#[test]
fn hints_follow_the_extension() {
    for name in [
        "a.zip",
        "Report.DOCX",
        "app.apk",
        "x.tar.gz",
        "y.tgz",
        "z.tar",
    ] {
        assert!(super::super::looks_like_archive(name), "{name}");
    }
    for name in ["zip", ".zip", "notes.txt", "photo.jpg"] {
        assert!(!super::super::looks_like_archive(name), "{name}");
    }
}

/// The central record of `name` in `bytes` (offset of its signature).
fn central_record(bytes: &[u8], name: &[u8]) -> usize {
    let eocd = bytes.len() - 22;
    let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    cd + bytes[cd..]
        .windows(name.len())
        .position(|w| w == name)
        .unwrap()
        - 46
}

/// Without a UTC extra field (most ZIPs made on Windows), the row shows the
/// DOS date -- flagged as the writer's local time, whatever the volume's
/// own basis; with one, the UTC date. DOS attribute bits are decoded.
#[test]
fn dates_carry_their_own_basis_and_dos_attributes_are_decoded() {
    let mut bytes = SAMPLE.to_vec();
    // Hide big.txt's extended timestamp (rename its extra field id).
    let at = central_record(&bytes, b"docs/big.txt");
    let name_len = u16::from_le_bytes([bytes[at + 28], bytes[at + 29]]) as usize;
    let extra = at + 46 + name_len;
    assert_eq!(&bytes[extra..extra + 2], &0x5455u16.to_le_bytes());
    bytes[extra..extra + 2].copy_from_slice(&0xBEEFu16.to_le_bytes());
    // Read-only + archive on stored.txt.
    let at = central_record(&bytes, b"stored.txt");
    bytes[at + 38] = 0x21;

    let fs = mount(&bytes);
    let big = fs
        .read_dir("/docs")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "big.txt")
        .unwrap();
    assert_eq!(big.time_basis, Some(TimeBasis::Local));
    assert!(big
        .modified
        .as_deref()
        .is_some_and(|m| m.starts_with("2024-01-02 ")));
    let stored = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "stored.txt")
        .unwrap();
    assert_eq!(stored.time_basis, Some(TimeBasis::Utc));
    assert_eq!(stored.modified.as_deref(), Some("2024-01-02 15:30:45"));
    assert!(
        stored.attributes.contains(&"read-only"),
        "{:?}",
        stored.attributes
    );
    assert!(
        stored.attributes.contains(&"archive"),
        "{:?}",
        stored.attributes
    );
}

/// Entries laid end to end are honest; one starting inside another's data
/// (the overlapping zip bomb) marks both.
#[test]
fn overlapping_entries_are_found() {
    // Three entries end to end: nothing.
    assert!(overlapping_entries(&[(0, 100), (130, 50), (210, 10)]).is_empty());
    // The third starts inside the first one's data (and the second, past
    // it, is fine).
    let o = overlapping_entries(&[(0, 100), (200, 10), (60, 10)]);
    assert_eq!(o, [0usize, 2].into());
    // Every entry pointing at the same bytes.
    let o = overlapping_entries(&[(0, 1000), (0, 1000), (0, 1000)]);
    assert_eq!(o.len(), 3);
    assert!(overlapping_entries(&[]).is_empty());
}

#[test]
fn a_huge_expansion_of_few_bytes_is_flagged() {
    use crate::filesystem::archive::looks_like_bomb;
    let gib = 1u64 << 30;
    assert!(looks_like_bomb(4 * gib, 1 << 20));
    // Large but ordinary (about 3:1), small, or of unknown stored size.
    assert!(!looks_like_bomb(4 * gib, gib));
    assert!(!looks_like_bomb(10 << 20, 1));
    assert!(!looks_like_bomb(4 * gib, 0));
}

/// Encrypted entries (PKWARE's, WinZip's AES-128 and AES-256; made by `zip -P`
/// and libarchive) open with a password of the case, never without one.
#[test]
fn encrypted_entries_open_with_a_password_of_the_case() {
    let _guard = crate::crypto::document_passwords::test_guard();
    let expected: Vec<u8> = "Le texte secret de la preuve.\n".repeat(40).into_bytes();
    let read = |name: &str| -> Vec<Result<Vec<u8>, String>> {
        let bytes = std::fs::read(format!(
            "{}/testdata/archives/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let fs = open(source(bytes, name)).unwrap().unwrap();
        let mut entries: Vec<DirEntry> = fs.read_dir("/").unwrap();
        entries.sort_by(|a, b| b.name.cmp(&a.name));
        entries
            .iter()
            .map(|e| {
                fs.open_file(&format!("/{}", e.name))
                    .map_err(|e| e.to_string())
                    .and_then(|f| f.read_range(0..f.len()).map_err(|e| e.to_string()))
            })
            .collect()
    };
    for name in ["zip_zipcrypto.zip", "zip_aes256.zip", "zip_aes128.zip"] {
        // No password of the case: the entry says so, nothing is guessed.
        crate::crypto::document_passwords::set(Vec::new());
        let got = read(name);
        assert!(
            got[0]
                .as_ref()
                .is_err_and(|e| e.contains("no password of the case")),
            "{name}: {:?}",
            got[0]
        );
        // A wrong one, then the right one: the right one opens it.
        crate::crypto::document_passwords::set(vec!["autre".into(), "motdepasse".into()]);
        let got = read(name);
        assert_eq!(got[0].as_deref(), Ok(&expected[..]), "{name}");
        if got.len() > 1 {
            assert_eq!(got[1].as_deref(), Ok(&b"court"[..]), "{name}");
        }
    }
    // A thousand wrong ones first: a few pass PKWARE's check of one byte, none is kept
    // (the first entry is above `MAX_CHECKED`, the second below).
    let wrong = (0..1000).map(|n| format!("faux{n}"));
    crate::crypto::document_passwords::set(wrong.chain(["motdepasse".into()]).collect());
    let got = read("zip_zipcrypto.zip");
    assert_eq!(got[0].as_deref(), Ok(&expected[..]));
    assert_eq!(got[1].as_deref(), Ok(&b"court"[..]));
    crate::crypto::document_passwords::set(Vec::new());
}
