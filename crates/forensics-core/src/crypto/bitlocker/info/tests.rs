use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;

struct FakeVolume {
    bytes: Vec<u8>,
}

impl FakeVolume {
    fn new(len: usize) -> Self {
        Self {
            bytes: vec![0u8; len],
        }
    }

    fn put(&mut self, offset: usize, data: &[u8]) {
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    fn open(self) -> (tempfile::TempDir, Arc<dyn DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volume.dd");
        std::fs::write(&path, &self.bytes).unwrap();
        let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        (dir, source)
    }
}

#[test]
fn describe_reads_the_volume_identifier_encryption_method_and_creation_time() {
    let mut vol = FakeVolume::new(0x20000);

    // Volume header (Windows 7+ NTFS variant).
    vol.put(0, b"\xeb\x58\x90");
    vol.put(3, b"-FVE-FS-");
    vol.put(11, &512u16.to_le_bytes());
    vol.put(176, &0x10000u64.to_le_bytes()); // metadata block 1 offset

    // FVE metadata block at 0x10000.
    let mut block = vec![0u8; 64];
    block[0..8].copy_from_slice(b"-FVE-FS-");
    block[10..12].copy_from_slice(&2u16.to_le_bytes());

    let volume_identifier: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    // 2026-01-01 00:00:00 UTC as a FILETIME, computed the same way
    // `text_of_filetime` converts back: EPOCH_DIFFERENCE_100NS + seconds*1e7.
    let creation_time: u64 = 116_444_736_000_000_000 + 1_767_225_600 * 10_000_000;

    let mut meta_header = vec![0u8; 48];
    meta_header[0..4].copy_from_slice(&(48u32).to_le_bytes());
    meta_header[16..32].copy_from_slice(&volume_identifier);
    meta_header[36..40].copy_from_slice(&0x8005u32.to_le_bytes()); // AES-256-XTS
    meta_header[40..48].copy_from_slice(&creation_time.to_le_bytes());

    block.extend_from_slice(&meta_header);
    vol.put(0x10000, &block);

    let (_dir, source) = vol.open();

    let info = describe(source.as_ref()).unwrap();

    assert_eq!(
        info.volume_identifier,
        "44332211-6655-8877-99aa-bbccddeeff01"
    );
    assert_eq!(info.encryption_method, "AES-256-XTS");
    assert_eq!(info.creation_time.as_deref(), Some("2026-01-01 00:00:00"));
}

#[test]
fn describe_shows_none_for_a_genuinely_unset_creation_time() {
    let mut vol = FakeVolume::new(0x20000);
    vol.put(0, b"\xeb\x58\x90");
    vol.put(3, b"-FVE-FS-");
    vol.put(11, &512u16.to_le_bytes());
    vol.put(176, &0x10000u64.to_le_bytes());

    let mut block = vec![0u8; 64];
    block[0..8].copy_from_slice(b"-FVE-FS-");
    block[10..12].copy_from_slice(&2u16.to_le_bytes());
    let mut meta_header = vec![0u8; 48];
    meta_header[0..4].copy_from_slice(&(48u32).to_le_bytes());
    meta_header[36..40].copy_from_slice(&0x8002u32.to_le_bytes()); // AES-128-CBC
    block.extend_from_slice(&meta_header);
    vol.put(0x10000, &block);

    let (_dir, source) = vol.open();

    let info = describe(source.as_ref()).unwrap();

    assert_eq!(info.encryption_method, "AES-128-CBC");
    assert_eq!(info.creation_time, None);
}

/// Set `FORENSICS_BITLOCKER_E01_FIXTURE` to a real BitLocker-encrypted E01
/// (`BitLockerTest`'s own fixture, `forensics-test-fixtures/
/// BitLocker.E01`, a Windows 7+ NTFS-host volume at partition offset
/// 1 048 576) to run this. Caught live (2026-09-23): this real volume's
/// metadata header has `0x80028002` in the "encryption method" field, not
/// the documented `0x8002` (AES-128-CBC) -- `libbde` notes the upper 16
/// bits are a separate, undocumented flag area, so `parse_fve_metadata_
/// block` must mask them off. Unmasked, this same value also breaks
/// `cipher::SectorCipher::from_fvek`'s dispatch (it reuses this field),
/// not just this display -- a real decrypt failure, not only a cosmetic
/// one.
#[test]
#[ignore]
fn a_real_volumes_encryption_method_is_masked_to_its_lower_16_bits() {
    let Ok(path) = std::env::var("FORENSICS_BITLOCKER_E01_FIXTURE") else {
        eprintln!("skipping: set FORENSICS_BITLOCKER_E01_FIXTURE to a real BitLocker E01 image");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }
    let source: Arc<dyn DataSource> =
        Arc::new(crate::datasource::ewf_image::EwfDataSource::open(path).unwrap());
    let partition_offset: u64 = 1_048_576;
    let mut sector = [0u8; 512];
    source.read_at(partition_offset, &mut sector).unwrap();
    let header = crate::crypto::bitlocker::format::parse_volume_header(&sector).unwrap();
    let block_offset = header
        .metadata_block_offsets
        .iter()
        .find(|&&o| o != 0)
        .unwrap();
    let mut buf = vec![0u8; 1024];
    source
        .read_at(partition_offset + block_offset, &mut buf)
        .unwrap();
    let metadata = crate::crypto::bitlocker::format::parse_fve_metadata_block(&buf).unwrap();
    assert_eq!(metadata.encryption_method, 0x8002);
    assert_eq!(
        encryption_method_name(metadata.encryption_method),
        "AES-128-CBC"
    );
}

/// Same real fixture as above, but through `describe()` end-to-end and
/// checked field-for-field against X-Ways' own report on this exact image
/// (pasted by the user, 2026-09-23): version 2, AES-128-CBC, 3.8 GB /
/// 7 890 936 sectors at 512 bytes each, two key protectors (password +
/// recovery key) each with their own GUID and timestamp, distinct from
/// the volume's own creation time.
#[test]
#[ignore]
fn describe_matches_x_ways_own_report_on_the_real_fixture() {
    let Ok(path) = std::env::var("FORENSICS_BITLOCKER_E01_FIXTURE") else {
        eprintln!("skipping: set FORENSICS_BITLOCKER_E01_FIXTURE to a real BitLocker E01 image");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }
    let image: Arc<dyn DataSource> =
        Arc::new(crate::datasource::ewf_image::EwfDataSource::open(path).unwrap());
    let partition = crate::datasource::partition_view::PartitionViewSource::new(
        image,
        1_048_576,
        4_040_159_232,
        "test".to_string(),
    );

    let info = describe(&partition).unwrap();

    assert_eq!(info.version, 2);
    assert_eq!(info.encryption_method, "AES-128-CBC");
    assert_eq!(info.bytes_per_sector, 512);
    assert_eq!(info.sector_count, 7_890_936);
    assert_eq!(info.key_protectors.len(), 2);
    assert!(info
        .key_protectors
        .iter()
        .any(|p| p.identifier == "fb3abc0c-b670-419f-b588-d4dcfef8fac7"
            && p.protection_type == "Mot de passe"));
    assert!(info
        .key_protectors
        .iter()
        .any(|p| p.identifier == "3a2f4f6b-fd65-4c97-96d8-7bf4de4f5dce"
            && p.protection_type == "Clé de récupération"));
}

/// `FORENSICS_BITLOCKER_PROBE=<image.E01>` `FORENSICS_BITLOCKER_OFFSET=<bytes>`:
/// what the volume at that offset is (its first sector, and BitLocker's
/// description of it when it is one) -- a probe, never run by default.
#[test]
#[ignore]
fn real_probe_a_volume() {
    let (Ok(path), Ok(offset)) = (
        std::env::var("FORENSICS_BITLOCKER_PROBE"),
        std::env::var("FORENSICS_BITLOCKER_OFFSET"),
    ) else {
        return;
    };
    let offset: u64 = offset.parse().unwrap();
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let mut sector = [0u8; 512];
    image.read_at(offset, &mut sector).unwrap();
    println!("oem {:?}", String::from_utf8_lossy(&sector[3..11]));
    println!("bytes 0..16 {:02x?}", &sector[..16]);
    println!("bytes 160..176 {:02x?}", &sector[160..176]);
    println!(
        "signature {}",
        crate::crypto::bitlocker::format::is_bitlocker_signature(&sector)
    );
    println!(
        "header {:?}",
        crate::crypto::bitlocker::format::parse_volume_header(&sector)
            .map(|h| h.metadata_block_offsets)
    );
    let len = std::env::var("FORENSICS_BITLOCKER_LEN")
        .ok()
        .and_then(|l| l.parse().ok())
        .unwrap_or(image.len() - offset);
    let partition = crate::datasource::partition_view::PartitionViewSource::new(
        image,
        offset,
        len,
        "probe".to_string(),
    );
    match describe(&partition) {
        Ok(i) => println!(
            "describe: version {} {} sectors {} protectors {:?}",
            i.version,
            i.encryption_method,
            i.sector_count,
            i.key_protectors
                .iter()
                .map(|p| p.protection_type.clone())
                .collect::<Vec<_>>()
        ),
        Err(e) => println!("describe error: {e}"),
    }
    // With no secret: the clear key, when the volume has one (BitLocker suspended).
    use crate::crypto::{DecryptionProvider, Secret};
    let started = std::time::Instant::now();
    match crate::crypto::bitlocker::BitLockerProvider
        .unlock(Arc::new(partition), &Secret::clear_key())
    {
        Ok(open) => {
            let mut boot = [0u8; 512];
            open.read_at(0, &mut boot).unwrap();
            println!(
                "clear key opens it in {:?}: oem {:?}",
                started.elapsed(),
                String::from_utf8_lossy(&boot[3..11])
            );
            match crate::filesystem::FileSystemRegistry::with_defaults().mount(open) {
                Ok(Some(fs)) => {
                    let root = fs.read_dir("/").unwrap();
                    println!(
                        "mounted: {} entries at the root: {:?}",
                        root.len(),
                        root.iter()
                            .take(12)
                            .map(|e| e.name.clone())
                            .collect::<Vec<_>>()
                    );
                }
                other => println!("mount: {:?}", other.map(|o| o.is_some())),
            }
        }
        Err(e) => println!("clear key: {e}"),
    }
}

/// `FORENSICS_BITLOCKER_PROBE`, `..._OFFSET`, `..._LEN` as above, and
/// `FORENSICS_BITLOCKER_LIST=<folder>[,<folder>...]`: the folders of the
/// volume, opened with its clear key, listed (names, sizes) -- a probe.
#[test]
#[ignore]
fn real_probe_list_folders() {
    let (Ok(path), Ok(offset), Ok(len), Ok(list)) = (
        std::env::var("FORENSICS_BITLOCKER_PROBE"),
        std::env::var("FORENSICS_BITLOCKER_OFFSET"),
        std::env::var("FORENSICS_BITLOCKER_LEN"),
        std::env::var("FORENSICS_BITLOCKER_LIST"),
    ) else {
        return;
    };
    use crate::crypto::{DecryptionProvider, Secret};
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let part = crate::datasource::partition_view::PartitionViewSource::new(
        image,
        offset.parse().unwrap(),
        len.parse().unwrap(),
        "probe".to_string(),
    );
    let open = crate::crypto::bitlocker::BitLockerProvider
        .unlock(Arc::new(part), &Secret::clear_key())
        .unwrap();
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(open)
        .unwrap()
        .unwrap();
    for folder in list.split(',') {
        match fs.read_dir(folder) {
            Ok(entries) => {
                println!("== {folder} ({} entries)", entries.len());
                for e in entries.iter().take(60) {
                    println!(
                        "  {}{} {}",
                        e.name,
                        if e.is_dir { "/" } else { "" },
                        e.logical_size
                    );
                }
            }
            Err(e) => println!("== {folder}: {e}"),
        }
    }
}

/// `FORENSICS_BITLOCKER_EXTRACT=<folder>|<out dir>`, with the probe's
/// variables: the files of the volume's folder (not its subfolders) copied out.
#[test]
#[ignore]
fn real_probe_extract_folder() {
    let (Ok(path), Ok(offset), Ok(len), Ok(spec)) = (
        std::env::var("FORENSICS_BITLOCKER_PROBE"),
        std::env::var("FORENSICS_BITLOCKER_OFFSET"),
        std::env::var("FORENSICS_BITLOCKER_LEN"),
        std::env::var("FORENSICS_BITLOCKER_EXTRACT"),
    ) else {
        return;
    };
    let Some((folder, out)) = spec.split_once('|') else {
        return;
    };
    use crate::crypto::{DecryptionProvider, Secret};
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let part = crate::datasource::partition_view::PartitionViewSource::new(
        image,
        offset.parse().unwrap(),
        len.parse().unwrap(),
        "probe".to_string(),
    );
    let open = crate::crypto::bitlocker::BitLockerProvider
        .unlock(Arc::new(part), &Secret::clear_key())
        .unwrap();
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(open)
        .unwrap()
        .unwrap();
    std::fs::create_dir_all(out).unwrap();
    let mut n = 0;
    for e in fs.read_dir(folder).unwrap() {
        if e.is_dir || e.name == "." || e.name == ".." {
            continue;
        }
        let file = fs.open_file(&format!("{folder}/{}", e.name)).unwrap();
        let mut bytes = Vec::new();
        let mut at = 0u64;
        while at < file.len() {
            let chunk = file
                .read_range(at..(at + (8 << 20)).min(file.len()))
                .unwrap();
            at += chunk.len() as u64;
            bytes.extend(chunk);
        }
        std::fs::write(std::path::Path::new(out).join(&e.name), bytes).unwrap();
        n += 1;
    }
    println!("{n} files copied");
}
