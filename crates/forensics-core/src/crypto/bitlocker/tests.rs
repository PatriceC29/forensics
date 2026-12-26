use std::sync::Arc;

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeEncrypt, InnerIvInit, KeyInit};
use aes::Aes256;

use super::*;
use crate::datasource::file_source::FileDataSource;

/// A synthetic BitLocker volume built entirely in memory, byte-poked at
/// whatever offsets a test needs then backed by a real file `DataSource`
/// -- same "write bytes, read them back through a real file-backed
/// `DataSource`" approach `vss::tests`'s own `FakeVolume` uses.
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

fn fve_entry(entry_type: u16, value_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let size = 8 + data.len();
    out.extend_from_slice(&(size as u16).to_le_bytes());
    out.extend_from_slice(&entry_type.to_le_bytes());
    out.extend_from_slice(&value_type.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn ccm_wrap(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    use ccm::aead::array::Array;
    use ccm::aead::{AeadInOut, KeyInit as _};
    use ccm::consts::{U12, U16};
    type TestCcm = ccm::Ccm<Aes256, U16, U12>;

    let cipher = TestCcm::new(&Array::<u8, _>::try_from(key.as_slice()).unwrap());
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(
            &Array::<u8, U12>::try_from(nonce.as_slice()).unwrap(),
            b"",
            buf.as_mut_slice().into(),
        )
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&buf);
    out
}

fn unencrypted_data_blob(encryption_method: u32, key_data: &[u8]) -> Vec<u8> {
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&0u32.to_le_bytes());
    plaintext.extend_from_slice(&1u16.to_le_bytes());
    plaintext.extend_from_slice(&0u16.to_le_bytes());
    plaintext.extend_from_slice(&encryption_method.to_le_bytes());
    plaintext.extend_from_slice(key_data);
    plaintext
}

/// Encrypts one 512-byte sector exactly as `libbde` documents for
/// AES-CBC: IV = AES-ECB(FVEK, LE(logical_offset)), then AES-CBC(FVEK).
fn encrypt_sector_cbc(fvek: &[u8; 32], logical_offset: u64, plaintext: &[u8; 512]) -> [u8; 512] {
    let mut iv = [0u8; 16];
    iv[0..8].copy_from_slice(&logical_offset.to_le_bytes());
    let ecb = Aes256::new(fvek.into());
    let mut iv_block = iv.into();
    aes::cipher::BlockCipherEncrypt::encrypt_block(&ecb, &mut iv_block);
    let iv_bytes: [u8; 16] = iv_block.into();

    let mut buf = *plaintext;
    let encryptor = <cbc::Encryptor<Aes256> as InnerIvInit>::inner_iv_init(ecb, &iv_bytes.into());
    encryptor
        .encrypt_padded::<NoPadding>(&mut buf, plaintext.len())
        .unwrap();
    buf
}

/// Builds a full synthetic BitLocker volume (Windows 7-style NTFS
/// variant, AES-256-CBC, clear-key VMK) with:
/// - a relocated, still-per-sector-encrypted copy of the real "volume
///   header" region (the first `HEADER_SECTORS` sectors) at
///   `HEADER_RELOCATED_OFFSET`, each sector keyed by its own *physical*
///   offset (where the copy is stored, verified against a real volume) -- exercises `BitLockerSource`'s virtual-sector
///   substitution;
/// - one ordinary content sector past that region, encrypted in place
///   (logical == physical offset there) -- exercises the plain path.
struct SyntheticVolume {
    vmk: [u8; 32],
    fvek: [u8; 32],
}

const HEADER_SECTORS: u32 = 16;
const HEADER_RELOCATED_OFFSET: u64 = 0x20000;
const METADATA_BLOCK_OFFSET: u64 = 0x10000;
const CONTENT_OFFSET: u64 = 0x9000; // past the 8192-byte header region

impl SyntheticVolume {
    fn build(self) -> (FakeVolume, [u8; 512], [u8; 512]) {
        let mut vol = FakeVolume::new(0x30000);

        // Volume header (Windows 7+ NTFS variant).
        vol.put(0, b"\xeb\x58\x90");
        vol.put(3, b"-FVE-FS-");
        vol.put(11, &512u16.to_le_bytes());
        vol.put(160, &[0xAAu8; 16]); // identifier, unused by the unlock path
        vol.put(176, &METADATA_BLOCK_OFFSET.to_le_bytes());
        vol.put(184, &0u64.to_le_bytes());
        vol.put(192, &0u64.to_le_bytes());

        // VMK entry, clear-key protected (a suspended BitLocker): a Key
        // (0x0001) property carrying a key in the clear, which opens the
        // VMK's own AES-CCM (0x0005) property beside it.
        let clear = [0x5Au8; 32];
        let mut key_entry_data = Vec::new();
        key_entry_data.extend_from_slice(&0x2002u32.to_le_bytes());
        key_entry_data.extend_from_slice(&clear);
        let key_entry = fve_entry(0x0000, 0x0001, &key_entry_data);
        let vmk_ccm = ccm_wrap(
            &clear,
            &[0x07u8; 12],
            &unencrypted_data_blob(0x2000, &self.vmk),
        );
        let mut vmk_data = vec![0u8; 28];
        vmk_data[26..28].copy_from_slice(&0x0000u16.to_le_bytes()); // clear key
        vmk_data.extend_from_slice(&key_entry);
        vmk_data.extend_from_slice(&fve_entry(0x0000, 0x0005, &vmk_ccm));
        let vmk_entry = fve_entry(0x0002, 0x0008, &vmk_data);

        // FVEK entry, AES-CCM-wrapped with the VMK.
        let fvek_plaintext = unencrypted_data_blob(0x8003, &self.fvek);
        let fvek_ccm = ccm_wrap(&self.vmk, &[0x09u8; 12], &fvek_plaintext);
        let fvek_entry = fve_entry(0x0003, 0x0005, &fvek_ccm);

        let mut entries = vmk_entry;
        entries.extend_from_slice(&fvek_entry);

        let mut block = vec![0u8; 64];
        block[0..8].copy_from_slice(b"-FVE-FS-");
        block[10..12].copy_from_slice(&2u16.to_le_bytes());
        block[28..32].copy_from_slice(&HEADER_SECTORS.to_le_bytes());
        block[56..64].copy_from_slice(&HEADER_RELOCATED_OFFSET.to_le_bytes());
        let mut meta_header = vec![0u8; 48];
        let metadata_size = 48 + entries.len();
        meta_header[0..4].copy_from_slice(&(metadata_size as u32).to_le_bytes());
        meta_header[4..8].copy_from_slice(&1u32.to_le_bytes());
        meta_header[8..12].copy_from_slice(&48u32.to_le_bytes());
        meta_header[36..40].copy_from_slice(&0x8003u32.to_le_bytes());
        block.extend_from_slice(&meta_header);
        block.extend_from_slice(&entries);
        vol.put(METADATA_BLOCK_OFFSET as usize, &block);

        // Relocated, per-sector-encrypted copy of the real volume header
        // region -- sector 0 carries a recognizable plaintext pattern.
        let mut header_sector0 = [0u8; 512];
        header_sector0[0..16].copy_from_slice(b"REAL-NTFS-HEADER");
        for i in 0..HEADER_SECTORS as u64 {
            let logical_offset = i * 512;
            let plaintext = if i == 0 { header_sector0 } else { [0u8; 512] };
            let ciphertext = encrypt_sector_cbc(
                &self.fvek,
                HEADER_RELOCATED_OFFSET + logical_offset,
                &plaintext,
            );
            vol.put(
                (HEADER_RELOCATED_OFFSET + logical_offset) as usize,
                &ciphertext,
            );
        }

        // One ordinary content sector, encrypted in place.
        let mut content_plaintext = [0u8; 512];
        content_plaintext[0..17].copy_from_slice(b"REGULAR-FILE-DATA");
        let content_ciphertext = encrypt_sector_cbc(&self.fvek, CONTENT_OFFSET, &content_plaintext);
        vol.put(CONTENT_OFFSET as usize, &content_ciphertext);

        (vol, header_sector0, content_plaintext)
    }
}

#[test]
fn detect_recognizes_a_windows_7_style_bitlocker_volume() {
    let (vol, _, _) = SyntheticVolume {
        vmk: [0x11; 32],
        fvek: [0x22; 32],
    }
    .build();
    let (_dir, source) = vol.open();

    assert_eq!(
        BitLockerProvider.detect(source.as_ref()),
        Some(EncryptionKind::BitLocker)
    );
}

#[test]
fn detect_returns_none_for_an_ordinary_ntfs_volume() {
    let mut vol = FakeVolume::new(512);
    vol.put(3, b"NTFS    ");
    let (_dir, source) = vol.open();

    assert_eq!(BitLockerProvider.detect(source.as_ref()), None);
}

#[test]
fn unlock_with_the_clear_key_reconstructs_the_real_header_and_ordinary_content() {
    let (vol, header_sector0, content_plaintext) = SyntheticVolume {
        vmk: [0x33; 32],
        fvek: [0x44; 32],
    }
    .build();
    let (_dir, source) = vol.open();

    let unlocked = BitLockerProvider
        .unlock(source, &Secret::clear_key())
        .unwrap();

    let mut buf = [0u8; 512];
    unlocked.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, header_sector0, "virtual-sector substitution");

    let mut buf = [0u8; 512];
    unlocked.read_at(CONTENT_OFFSET, &mut buf).unwrap();
    assert_eq!(buf, content_plaintext, "ordinary in-place sector");
}

#[test]
fn unlock_with_the_wrong_secret_fails_clearly() {
    let (vol, _, _) = SyntheticVolume {
        vmk: [0x55; 32],
        fvek: [0x66; 32],
    }
    .build();
    let (_dir, source) = vol.open();

    let result = BitLockerProvider.unlock(
        source,
        &Secret::password("not the right secret".to_string()),
    );
    let Err(err) = result else {
        panic!("expected the wrong secret to fail unlocking");
    };
    assert!(err.to_string().contains("VMK"));
}

/// Set `FORENSICS_BITLOCKER_E01_FIXTURE` to the real BitLocker E01 image
/// (`BitLockerTest`'s own fixture) to run this. Regression test for a hang
/// reported live (2026-09-23) reloading a still-*locked* volume: mounting
/// a raw locked BitLocker partition as a filesystem must fail cleanly and
/// fast, never hang or misrecognize it (bounded by this test's own
/// timeout, since a real infinite loop would otherwise hang `cargo test`
/// itself forever instead of failing it). Investigating this live also
/// disproved the first hypothesis -- that `FatParser` mistakes BitLocker's
/// own boot sector for FAT's BPB and wanders into ciphertext pretending to
/// be a cluster chain: mounting the raw locked partition was already
/// clean and sub-10ms here. The real fix (`src-tauri`'s `mount_volume`/
/// `get_filesystem_info`, now both refusing a locked BitLocker source
/// before ever calling a parser's `detect()`) is defense-in-depth for
/// every *other* parser, not a fix to this specific one -- kept as a
/// regression test regardless, since "never hang" is worth pinning down
/// for its own sake.
#[test]
#[ignore]
fn mounting_the_raw_locked_partition_as_a_filesystem_never_hangs() {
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
    let partition: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            image,
            1_048_576,
            4_040_159_232,
            "test".to_string(),
        ));

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let registry = crate::filesystem::FileSystemRegistry::with_defaults();
        let result = registry.mount(partition);
        let _ = tx.send(result.map(|fs| fs.is_some()));
    });
    match rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Ok(recognized)) => assert!(!recognized, "a locked BitLocker volume is not a filesystem"),
        Ok(Err(e)) => panic!("mount errored unexpectedly: {e}"),
        Err(_) => panic!("mounting the raw locked partition did not return within 30s"),
    }
}

/// Set `FORENSICS_BITLOCKER_E01_FIXTURE` (and optionally
/// `FORENSICS_BITLOCKER_E01_PASSWORD`, default "Test_CléUSB") to unlock the
/// real BitLocker image end to end. Regression test: the VMK's AES-CCM
/// entry to unwrap is the *sibling* of its stretch-key property, not the
/// one nested inside it -- unlocking never worked on a real volume until
/// that was fixed, while synthetic tests (built the same wrong way) passed.
#[test]
#[ignore]
fn the_real_fixture_unlocks_with_its_real_password() {
    let Ok(path) = std::env::var("FORENSICS_BITLOCKER_E01_FIXTURE") else {
        eprintln!("skipping: set FORENSICS_BITLOCKER_E01_FIXTURE to a real BitLocker E01 image");
        return;
    };
    let password = std::env::var("FORENSICS_BITLOCKER_E01_PASSWORD")
        .unwrap_or_else(|_| "Test_CléUSB".to_string());
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let partition: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            image,
            1_048_576,
            4_040_159_232,
            "test".to_string(),
        ));
    let unlocked = BitLockerProvider
        .unlock(partition, &Secret::password(password))
        .expect("the real password must unlock the real volume");
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(unlocked)
        .unwrap()
        .expect("the decrypted volume is a recognized filesystem");
    assert!(!fs.read_dir("/").unwrap().is_empty());
}
