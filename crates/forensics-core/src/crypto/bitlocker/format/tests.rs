use super::*;

fn win7_volume_header(identifier: [u8; 16], offsets: [u64; 3]) -> [u8; 512] {
    let mut sector = [0u8; 512];
    sector[0..3].copy_from_slice(b"\xeb\x58\x90");
    sector[3..11].copy_from_slice(b"-FVE-FS-");
    sector[11..13].copy_from_slice(&512u16.to_le_bytes());
    sector[160..176].copy_from_slice(&identifier);
    for (i, off) in offsets.iter().enumerate() {
        sector[176 + i * 8..176 + i * 8 + 8].copy_from_slice(&off.to_le_bytes());
    }
    sector
}

#[test]
fn a_windows_7_volume_header_parses_its_identifier_and_metadata_offsets() {
    let identifier = [0x11u8; 16];
    let offsets = [0x40000u64, 0x80000, 0xC0000];
    let sector = win7_volume_header(identifier, offsets);

    let header = parse_volume_header(&sector).unwrap();

    assert_eq!(header.bytes_per_sector, 512);
    assert_eq!(header.identifier, identifier);
    assert_eq!(header.metadata_block_offsets, offsets);
}

#[test]
fn a_bitlocker_to_go_fat_volume_header_parses_from_its_own_offsets() {
    let mut sector = [0u8; 512];
    sector[0..3].copy_from_slice(b"\xeb\x58\x90");
    sector[3..11].copy_from_slice(b"MSWIN4.1");
    sector[11..13].copy_from_slice(&512u16.to_le_bytes());
    let identifier = [0x22u8; 16];
    sector[424..440].copy_from_slice(&identifier);
    let offsets = [0x10000u64, 0x20000, 0x30000];
    for (i, off) in offsets.iter().enumerate() {
        sector[440 + i * 8..440 + i * 8 + 8].copy_from_slice(&off.to_le_bytes());
    }

    let header = parse_volume_header(&sector).unwrap();

    assert_eq!(header.identifier, identifier);
    assert_eq!(header.metadata_block_offsets, offsets);
}

#[test]
fn a_windows_vista_volume_header_is_rejected_explicitly() {
    let mut sector = [0u8; 512];
    sector[0..3].copy_from_slice(b"\xeb\x52\x90");
    sector[3..11].copy_from_slice(b"-FVE-FS-");

    let err = parse_volume_header(&sector).unwrap_err();

    assert!(err.to_string().contains("Vista"));
}

#[test]
fn a_plain_fat_volume_named_mswin41_is_not_bitlocker() {
    let mut sector = [0u8; 512];
    sector[0..3].copy_from_slice(b"\xeb\x58\x90");
    sector[3..11].copy_from_slice(b"MSWIN4.1");
    sector[510..512].copy_from_slice(&[0x55, 0xaa]);
    assert!(!is_bitlocker_signature(&sector));
    sector[424..440].copy_from_slice(&BITLOCKER_IDENTIFIER);
    assert!(is_bitlocker_signature(&sector));
}

#[test]
fn a_sector_without_any_bitlocker_signature_is_not_detected() {
    let sector = [0u8; 512];
    assert!(!is_bitlocker_signature(&sector));
    assert!(parse_volume_header(&sector).is_err());
}

fn fve_entry(entry_type: u16, value_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let size = 8 + data.len();
    out.extend_from_slice(&(size as u16).to_le_bytes());
    out.extend_from_slice(&entry_type.to_le_bytes());
    out.extend_from_slice(&value_type.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // version
    out.extend_from_slice(data);
    out
}

#[test]
fn metadata_entries_round_trip_type_value_and_data() {
    let e1 = fve_entry(0x0002, 0x0008, &[0xAA; 10]);
    let e2 = fve_entry(0x0003, 0x0005, &[0xBB; 4]);
    let mut buf = e1.clone();
    buf.extend_from_slice(&e2);

    let entries = parse_metadata_entries(&buf);

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].entry_type, 0x0002);
    assert_eq!(entries[0].value_type, 0x0008);
    assert_eq!(entries[0].data, vec![0xAA; 10]);
    assert_eq!(entries[1].entry_type, 0x0003);
    assert_eq!(entries[1].data, vec![0xBB; 4]);
}

#[test]
fn metadata_entries_stop_cleanly_at_zero_byte_padding() {
    let e1 = fve_entry(0x0002, 0x0008, &[0x01; 4]);
    let mut buf = e1;
    buf.extend_from_slice(&[0u8; 64]); // Windows 8-style trailing padding

    let entries = parse_metadata_entries(&buf);

    assert_eq!(entries.len(), 1);
}

fn fve_metadata_block(
    entries: &[u8],
    encryption_method: u32,
    header_sectors: u32,
    header_offset: u64,
) -> Vec<u8> {
    let mut block = vec![0u8; 64];
    block[0..8].copy_from_slice(b"-FVE-FS-");
    block[10..12].copy_from_slice(&2u16.to_le_bytes()); // version 2
    block[28..32].copy_from_slice(&header_sectors.to_le_bytes());
    block[56..64].copy_from_slice(&header_offset.to_le_bytes());

    let mut meta_header = vec![0u8; 48];
    let metadata_size = 48 + entries.len();
    meta_header[0..4].copy_from_slice(&(metadata_size as u32).to_le_bytes());
    meta_header[4..8].copy_from_slice(&1u32.to_le_bytes()); // version
    meta_header[8..12].copy_from_slice(&48u32.to_le_bytes()); // metadata header size
    meta_header[36..40].copy_from_slice(&encryption_method.to_le_bytes());

    block.extend_from_slice(&meta_header);
    block.extend_from_slice(entries);
    block
}

#[test]
fn a_fve_metadata_block_parses_its_header_fields_and_entries() {
    let entry = fve_entry(0x0002, 0x0008, &[0x01; 8]);
    let block = fve_metadata_block(&entry, 0x8005, 16, 0x2000);

    let parsed = parse_fve_metadata_block(&block).unwrap();

    assert_eq!(parsed.encryption_method, 0x8005);
    assert_eq!(parsed.number_of_volume_header_sectors, 16);
    assert_eq!(parsed.volume_header_offset, 0x2000);
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.entries[0].entry_type, 0x0002);
}

#[test]
fn a_version_1_fve_metadata_block_header_is_rejected() {
    let mut block = fve_metadata_block(&[], 0x8003, 16, 0x2000);
    block[10..12].copy_from_slice(&1u16.to_le_bytes());

    let err = parse_fve_metadata_block(&block).unwrap_err();

    assert!(err.to_string().contains("version"));
}

/// The BEK file format: 48-byte header, then a `0x0009` (External Key)
/// entry whose own data is identifier(16) + last_modification(8) +
/// properties, one of which is a `0x0001` (Key) entry holding
/// encryption_method(4) + the raw key bytes.
#[test]
fn a_bek_file_yields_its_raw_external_key_bytes() {
    let raw_key = [0x42u8; 32];
    let mut key_entry_data = Vec::new();
    key_entry_data.extend_from_slice(&0u32.to_le_bytes()); // encryption_method (unused)
    key_entry_data.extend_from_slice(&raw_key);
    let key_entry = fve_entry(0x0000, 0x0001, &key_entry_data);

    let mut external_key_data = vec![0u8; 24]; // identifier(16) + last_mod(8)
    external_key_data.extend_from_slice(&key_entry);
    let external_key_entry = fve_entry(0x0006, 0x0009, &external_key_data);

    let mut header = vec![0u8; 48];
    let metadata_size = 48 + external_key_entry.len();
    header[0..4].copy_from_slice(&(metadata_size as u32).to_le_bytes());

    let mut bek_file = header;
    bek_file.extend_from_slice(&external_key_entry);

    let key = parse_bek_file(&bek_file).unwrap();

    assert_eq!(key, raw_key);
}

#[test]
fn an_impossible_sector_size_is_rejected_instead_of_panicking_on_every_read() {
    let mut sector = win7_volume_header([1; 16], [0; 3]);
    sector[11..13].copy_from_slice(&100u16.to_le_bytes());
    assert!(parse_volume_header(&sector).is_err());
    sector[11..13].copy_from_slice(&4096u16.to_le_bytes());
    assert!(parse_volume_header(&sector).is_ok());
}

/// Real Windows volumes carry BitLocker's constant identifier GUID in
/// their volume header (what [`is_bitlocker_signature`] requires).
#[test]
#[ignore]
fn the_real_fixture_carries_the_bitlocker_identifier() {
    use crate::datasource::DataSource;
    let Ok(path) = std::env::var("FORENSICS_BITLOCKER_E01_FIXTURE") else {
        eprintln!("skipping: set FORENSICS_BITLOCKER_E01_FIXTURE to a real BitLocker E01 image");
        return;
    };
    let image =
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap();
    let mut sector = [0u8; 512];
    image.read_at(1_048_576, &mut sector).unwrap();
    assert_eq!(&sector[3..11], b"-FVE-FS-");
    assert_eq!(sector[160..176], BITLOCKER_IDENTIFIER);
    assert!(is_bitlocker_signature(&sector));
}
