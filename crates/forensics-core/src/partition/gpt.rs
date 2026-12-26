//! GPT (GUID Partition Table) parsing. Every field offset below follows the
//! UEFI specification's GPT header/entry layout.

use super::{detect_filesystem, PartitionEntry, PartitionScheme};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const SIGNATURE: &[u8; 8] = b"EFI PART";
const HEADER_CRC_OFFSET: usize = 16;
const HEADER_CRC_LEN: usize = 4;
// Only used by test fixtures today; `locate_header` identifies primary vs.
// backup by which LBA it *read* the header from, not by validating this
// field against that read.
#[cfg(test)]
const MY_LBA_OFFSET: usize = 24;
const ALTERNATE_LBA_OFFSET: usize = 32;
const PARTITION_ENTRY_LBA_OFFSET: usize = 72;
const NUM_ENTRIES_OFFSET: usize = 80;
const ENTRY_SIZE_OFFSET: usize = 84;
const HEADER_SIZE_OFFSET: usize = 12;
const MIN_HEADER_SIZE: usize = 92;

// Defensive cap against a corrupted header claiming an absurd entry count
// -- real GPT tables use 128 entries almost universally; this just guards
// the allocation before any data has been validated.
const MAX_ENTRIES: u32 = 16 * 1024;
// Same for the size of one entry: 128 bytes in every table ever written (the
// spec allows any multiple of 128). With the count it sizes the array read,
// whose length is otherwise bounded only by the source's (a 100 GB disk).
const MAX_ENTRY_SIZE: u64 = 1024;

const TYPE_GUID_OFFSET: usize = 0;
const UNIQUE_GUID_OFFSET: usize = 16;
const FIRST_LBA_OFFSET: usize = 32;
const LAST_LBA_OFFSET: usize = 40;
const ATTRIBUTES_OFFSET: usize = 48;
const NAME_OFFSET: usize = 56;
const DISK_GUID_OFFSET: usize = 56;
const NAME_UTF16_UNITS: usize = 36;

pub struct GptScheme;

/// Candidate LBA unit sizes to try when locating the primary header, in
/// order: 512 (the near-universal case), 4096 (a native-4Kn disk, whatever
/// holds it: an E01's `block_size_hint` is its chunk size, not the disk's
/// sector), then `source.block_size_hint()` when it is another plausible
/// sector size (a device reporting its own).
fn candidate_sector_sizes(source: &dyn DataSource) -> Vec<u64> {
    let mut sizes = vec![512, 4096];
    let hint = source.block_size_hint() as u64;
    if hint.is_power_of_two() && (512..=65536).contains(&hint) && !sizes.contains(&hint) {
        sizes.push(hint);
    }
    sizes
}

/// Reads one `sector_size`-byte sector at the given LBA.
fn read_sector(
    source: &dyn DataSource,
    lba: u64,
    sector_size: u64,
) -> Result<Vec<u8>, ForensicsError> {
    // An LBA from an untrusted header (`AlternateLBA = u64::MAX`): past
    // the end, not an overflow.
    let Some(start) = lba.checked_mul(sector_size) else {
        return Err(ForensicsError::FileSystem(format!(
            "GPT: LBA {lba} out of range"
        )));
    };
    Ok(source.read_range(start..start.saturating_add(sector_size))?)
}

fn has_signature(sector: &[u8]) -> bool {
    sector.len() >= SIGNATURE.len() && &sector[..SIGNATURE.len()] == SIGNATURE
}

/// Hand-rolled CRC-32 (IEEE 802.3 / zlib polynomial, reflected). No table
/// (a 92-byte header is nowhere near hot-path territory) and no new
/// dependency, consistent with this codebase's existing style of avoiding
/// a crate for something this small.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// `true` if `header`'s stored `HeaderCRC32` matches a recomputation over
/// the header with that field zeroed, per the GPT spec's CRC procedure.
/// Uses the header's own declared `HeaderSize`, clamped to at least the
/// fields this parser reads and at most the sector itself, so a corrupted
/// size field can't drive an out-of-bounds slice.
fn header_crc_valid(sector: &[u8]) -> bool {
    if sector.len() < MIN_HEADER_SIZE {
        return false;
    }
    let declared_size = u32::from_le_bytes(
        sector[HEADER_SIZE_OFFSET..HEADER_SIZE_OFFSET + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let header_len = declared_size.clamp(MIN_HEADER_SIZE, sector.len());

    let stored_crc = u32::from_le_bytes(
        sector[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN]
            .try_into()
            .unwrap(),
    );

    let mut zeroed = sector[..header_len].to_vec();
    zeroed[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN].fill(0);
    crc32(&zeroed) == stored_crc
}

/// Locates a structurally valid ("EFI PART" signature present) header,
/// preferring the primary (LBA 1) over the backup (`AlternateLBA`, read
/// from whichever header was found) when both are readable, and preferring
/// a CRC-valid header over a structurally-present-but-corrupt one. Never
/// hard-fails on a bad CRC -- this tool is explicitly meant to be pointed
/// at damaged disks, so a best-effort header (structurally present, CRC
/// mismatch and all) is still returned rather than nothing.
fn locate_header(source: &dyn DataSource, sector_size: u64) -> Option<Vec<u8>> {
    let primary = read_sector(source, 1, sector_size).ok()?;
    if !has_signature(&primary) {
        return None;
    }
    if header_crc_valid(&primary) {
        return Some(primary);
    }

    let alternate_lba = u64::from_le_bytes(
        primary[ALTERNATE_LBA_OFFSET..ALTERNATE_LBA_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    if let Ok(backup) = read_sector(source, alternate_lba, sector_size) {
        if has_signature(&backup) && header_crc_valid(&backup) {
            return Some(backup);
        }
    }

    // Neither header passed CRC (or the backup wasn't reachable) -- fall
    // back to the structurally-present primary rather than nothing.
    Some(primary)
}

fn decode_guid(bytes: &[u8]) -> String {
    let d1 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
    let d4a = &bytes[8..10];
    let d4b = &bytes[10..16];
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{}",
        d4a[0],
        d4a[1],
        d4b.iter().map(|b| format!("{b:02X}")).collect::<String>()
    )
}

fn decode_name(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

pub(crate) fn type_label(type_guid: &str) -> String {
    match type_guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft Basic Data",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple APFS",
        "53746F72-6167-11AA-AA11-00306543ECAC" => "Apple Core Storage",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery",
        "21686148-6449-6E6F-744E-656564454649" => "BIOS Boot",
        "516E7CB4-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD data",
        "516E7CB5-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD swap",
        "516E7CB6-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD UFS",
        "516E7CB8-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD Vinum",
        "516E7CBA-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD ZFS",
        "83BD6B9D-7F41-11DC-BE0B-001560B84F0F" => "FreeBSD boot",
        "49F48D5A-B10E-11DC-B99B-0019D1879648" => "NetBSD FFS",
        "49F48D32-B10E-11DC-B99B-0019D1879648" => "NetBSD swap",
        "824CC7A0-36A8-11E3-890A-952519AD3F61" => "OpenBSD data",
        // A PlayStation 4's internal disk (`crypto::ps4`): every one encrypted.
        "C638477A-E002-4B57-A454-A27FB63A33A8" => "PS4 user",
        "21E4DFB4-0040-4934-A037-EA9DC058EEA6" => "PS4 eap_user",
        "A71FF62D-1421-4DD9-935D-25DABD81BEC5" => "PS4 system_data",
        "757A614B-6179-5361-6B61-6B6968617261" => "PS4 system",
        "DC85025F-A694-4109-BE44-FA0C063E8B81" => "PS4 system_ex",
        "FDB5EDE1-73C3-4C43-8C5B-2D3DCFCDDFF8" => "PS4 update",
        "6E0C5310-8445-4066-B571-9B65FDB75935" => "PS4 eap_vsh",
        "145268BF-63AD-47C1-9378-9AACD9BEED7C" => "PS4 eap_kernel",
        "17800F17-B9E1-425D-B937-0119A0813172" => "PS4 preinst",
        "CCB52E94-EBEF-48C4-A195-9E2DA5B0292C" => "PS4 preinst2",
        "76A9A5B4-44B0-472A-BDE3-3107472ADEE2" => "PS4 swap",
        "80DD49E3-A985-4887-81DE-1DACA47AED90" => "PS4 app_tmp",
        "3EF7290A-DE81-4887-A11F-46FBA765C71C" => "PS4 app_reserved",
        "EABBF00B-C299-4488-9DE9-B2839BCE7546" => "PS4 (EABBF00B)",
        other => return other.to_string(),
    }
    .to_string()
}

/// What a GPT says of the disk itself, beyond its entries.
#[derive(Debug, Clone, PartialEq)]
pub struct GptDisk {
    /// The disk's own identifier (a time-based one says when and by which
    /// machine the table was written).
    pub disk_guid: String,
    /// Whether the backup table at the disk's end has the same identifier and
    /// the same entries as the primary one: a table changed by hand often
    /// differs. `None` when the backup cannot be read (an image cut short).
    pub backup_matches: Option<bool>,
}

/// [`GptDisk`] of `source`, when its LBA 1 holds a GPT header.
pub fn disk(source: &dyn DataSource) -> Option<GptDisk> {
    let (header, sector_size) = candidate_sector_sizes(source)
        .into_iter()
        .find_map(|size| {
            let h = read_sector(source, 1, size).ok()?;
            has_signature(&h).then_some((h, size))
        })?;
    let disk_guid = decode_guid(&header[DISK_GUID_OFFSET..DISK_GUID_OFFSET + 16]);
    let entries = |h: &[u8]| -> Option<Vec<u8>> {
        let field = |at: usize, len: usize| h.get(at..at + len);
        let lba = u64::from_le_bytes(field(PARTITION_ENTRY_LBA_OFFSET, 8)?.try_into().ok()?);
        let count =
            u32::from_le_bytes(field(NUM_ENTRIES_OFFSET, 4)?.try_into().ok()?).min(MAX_ENTRIES);
        let size = u64::from(u32::from_le_bytes(
            field(ENTRY_SIZE_OFFSET, 4)?.try_into().ok()?,
        ))
        .min(MAX_ENTRY_SIZE);
        let start = lba.checked_mul(sector_size)?;
        let len = u64::from(count) * size;
        let bytes = source.read_range(start..start.saturating_add(len)).ok()?;
        (bytes.len() as u64 == len).then_some(bytes)
    };
    let alternate = u64::from_le_bytes(
        header[ALTERNATE_LBA_OFFSET..ALTERNATE_LBA_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    let backup_matches = (|| {
        let backup = read_sector(source, alternate, sector_size).ok()?;
        if (backup.len() as u64) < sector_size {
            return None;
        }
        if !has_signature(&backup) {
            return Some(false);
        }
        let same_guid = backup[DISK_GUID_OFFSET..DISK_GUID_OFFSET + 16]
            == header[DISK_GUID_OFFSET..DISK_GUID_OFFSET + 16];
        Some(same_guid && entries(&header)? == entries(&backup)?)
    })();
    Some(GptDisk {
        disk_guid,
        backup_matches,
    })
}

impl PartitionScheme for GptScheme {
    fn name(&self) -> &'static str {
        "GPT"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        candidate_sector_sizes(source)
            .into_iter()
            .any(|size| locate_header(source, size).is_some())
    }

    fn parse(&self, source: &dyn DataSource) -> Result<Vec<PartitionEntry>, ForensicsError> {
        let Some((header, sector_size)) = candidate_sector_sizes(source)
            .into_iter()
            .find_map(|size| locate_header(source, size).map(|h| (h, size)))
        else {
            return Ok(Vec::new());
        };

        let entry_lba = u64::from_le_bytes(
            header[PARTITION_ENTRY_LBA_OFFSET..PARTITION_ENTRY_LBA_OFFSET + 8]
                .try_into()
                .unwrap(),
        );
        let num_entries = u32::from_le_bytes(
            header[NUM_ENTRIES_OFFSET..NUM_ENTRIES_OFFSET + 4]
                .try_into()
                .unwrap(),
        )
        .min(MAX_ENTRIES);
        let entry_size = u32::from_le_bytes(
            header[ENTRY_SIZE_OFFSET..ENTRY_SIZE_OFFSET + 4]
                .try_into()
                .unwrap(),
        ) as u64;
        if entry_size < (NAME_OFFSET + NAME_UTF16_UNITS * 2) as u64 || entry_size > MAX_ENTRY_SIZE {
            // Too small to hold the fields this parser reads, or too large to
            // be a real table -- treat as unparseable rather than reading out
            // of bounds or allocating gigabytes.
            return Ok(Vec::new());
        }

        let Some(array_start) = entry_lba.checked_mul(sector_size) else {
            return Ok(Vec::new());
        };
        // At most MAX_ENTRIES * MAX_ENTRY_SIZE = 16 MiB.
        let array_len = num_entries as u64 * entry_size;
        let array_bytes = source.read_range(array_start..array_start.saturating_add(array_len))?;

        let mut entries = Vec::new();
        for i in 0..num_entries as usize {
            let base = i * entry_size as usize;
            if base + entry_size as usize > array_bytes.len() {
                break; // short read (e.g. truncated image) -- stop, don't panic
            }
            let entry = &array_bytes[base..base + entry_size as usize];
            let type_guid_bytes = &entry[TYPE_GUID_OFFSET..TYPE_GUID_OFFSET + 16];
            if type_guid_bytes.iter().all(|&b| b == 0) {
                continue; // unused slot
            }
            let first_lba = u64::from_le_bytes(
                entry[FIRST_LBA_OFFSET..FIRST_LBA_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            );
            let last_lba = u64::from_le_bytes(
                entry[LAST_LBA_OFFSET..LAST_LBA_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            );
            // GPT's LastLBA is inclusive; this codebase's PartitionEntry
            // uses an exclusive `end` (matching Range<u64> everywhere
            // else), hence the +1 -- the classic GPT off-by-one to avoid.
            // An entry whose bounds overflow or run backwards is damage:
            // skipped, not its whole table.
            let (Some(start), Some(end)) = (
                first_lba.checked_mul(sector_size),
                last_lba
                    .checked_add(1)
                    .and_then(|l| l.checked_mul(sector_size)),
            ) else {
                continue;
            };
            if end < start {
                continue;
            }

            let attributes = u64::from_le_bytes(
                entry[ATTRIBUTES_OFFSET..ATTRIBUTES_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            );
            let boot_sector_info = detect_filesystem(source, start);
            entries.push(PartitionEntry {
                start,
                end,
                size: end - start,
                partition_type: type_label(&decode_guid(type_guid_bytes)),
                identifier: Some(decode_guid(
                    &entry[UNIQUE_GUID_OFFSET..UNIQUE_GUID_OFFSET + 16],
                )),
                detected_filesystem: boot_sector_info.as_ref().map(|i| i.filesystem.clone()),
                name: decode_name(&entry[NAME_OFFSET..NAME_OFFSET + NAME_UTF16_UNITS * 2]),
                volume_label: boot_sector_info.and_then(|i| i.volume_label),
                attributes: Some(attributes),
            });
        }
        Ok(entries)
    }
}

/// Exposed to `partition::tests` so the registry-ordering test doesn't
/// have to duplicate GPT/MBR byte-layout knowledge that already lives
/// here.
#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    /// A disk image with a genuine protective MBR (boot signature + one
    /// `0xEE` entry spanning the disk, exactly like a real GPT disk's
    /// LBA0) *and* a valid GPT header/entry array -- the case that proves
    /// the registry must try GPT before MBR.
    pub fn protective_mbr_and_valid_gpt() -> Vec<u8> {
        const SECTOR: usize = 512;
        const DISK_SECTORS: u64 = 4096;
        let mut image = vec![0u8; DISK_SECTORS as usize * SECTOR];

        // Protective MBR: one 0xEE entry covering the whole (truncated to
        // u32) disk, plus the boot signature.
        let mbr_entry_base = 446;
        image[mbr_entry_base + 4] = 0xEE;
        image[mbr_entry_base + 8..mbr_entry_base + 12].copy_from_slice(&1u32.to_le_bytes());
        let covered = (DISK_SECTORS - 1) as u32;
        image[mbr_entry_base + 12..mbr_entry_base + 16].copy_from_slice(&covered.to_le_bytes());
        image[510] = 0x55;
        image[511] = 0xAA;

        // One real GPT partition entry.
        let entry_size = 128usize;
        let entry_array_lba = 2u64;
        let mut entry_array = vec![0u8; entry_size];
        entry_array[0..16].copy_from_slice(&super::tests::parse_guid_for_test(
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        ));
        entry_array[32..40].copy_from_slice(&34u64.to_le_bytes());
        entry_array[40..48].copy_from_slice(&2047u64.to_le_bytes());
        image[entry_array_lba as usize * SECTOR
            ..entry_array_lba as usize * SECTOR + entry_array.len()]
            .copy_from_slice(&entry_array);
        let entry_array_crc = crc32(&entry_array);

        let mut header = vec![0u8; SECTOR];
        header[0..8].copy_from_slice(SIGNATURE);
        header[HEADER_SIZE_OFFSET..HEADER_SIZE_OFFSET + 4]
            .copy_from_slice(&(MIN_HEADER_SIZE as u32).to_le_bytes());
        header[MY_LBA_OFFSET..MY_LBA_OFFSET + 8].copy_from_slice(&1u64.to_le_bytes());
        header[ALTERNATE_LBA_OFFSET..ALTERNATE_LBA_OFFSET + 8]
            .copy_from_slice(&(DISK_SECTORS - 1).to_le_bytes());
        header[PARTITION_ENTRY_LBA_OFFSET..PARTITION_ENTRY_LBA_OFFSET + 8]
            .copy_from_slice(&entry_array_lba.to_le_bytes());
        header[NUM_ENTRIES_OFFSET..NUM_ENTRIES_OFFSET + 4].copy_from_slice(&1u32.to_le_bytes());
        header[ENTRY_SIZE_OFFSET..ENTRY_SIZE_OFFSET + 4]
            .copy_from_slice(&(entry_size as u32).to_le_bytes());
        header[88..92].copy_from_slice(&entry_array_crc.to_le_bytes());
        let header_crc = crc32(&header[..MIN_HEADER_SIZE]);
        header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN]
            .copy_from_slice(&header_crc.to_le_bytes());
        image[SECTOR..SECTOR + SECTOR].copy_from_slice(&header);

        image
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    pub(super) fn write_fixture(
        bytes: &[u8],
    ) -> (
        tempfile::TempDir,
        crate::datasource::file_source::FileDataSource,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.img");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        drop(file); // Windows: FileDataSource opens without FILE_SHARE_WRITE.
        let source = crate::datasource::file_source::FileDataSource::open(&path).unwrap();
        (dir, source)
    }

    #[test]
    fn crc32_matches_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    /// Builds a minimal-but-valid disk image: protective MBR at LBA0,
    /// primary GPT header at LBA1 (CRC-correct), one partition entry array
    /// at LBA2 with `entries`. `disk_sectors` sizes the whole image.
    fn build_gpt_image(entries: &[(&str, u64, u64, &str)], disk_sectors: u64) -> Vec<u8> {
        build_gpt_image_of(entries, disk_sectors, 512)
    }

    /// [`build_gpt_image`] with sectors of `sector` bytes (4096: a 4Kn disk).
    pub(crate) fn build_gpt_image_of(
        entries: &[(&str, u64, u64, &str)],
        disk_sectors: u64,
        sector: usize,
    ) -> Vec<u8> {
        #[allow(non_snake_case)]
        let SECTOR = sector;
        let mut image = vec![0u8; disk_sectors as usize * SECTOR];

        // Protective MBR (not exercised by these tests, but present for
        // realism -- a real GPT disk always has one).
        image[510] = 0x55;
        image[511] = 0xAA;

        let entry_size = 128usize;
        let num_entries = entries.len().max(1) as u32; // spec minimum is 128, but keep fixtures small
        let entry_array_lba = 2u64;
        let mut entry_array = vec![0u8; num_entries as usize * entry_size];
        for (i, (type_guid, first_lba, last_lba, name)) in entries.iter().enumerate() {
            let base = i * entry_size;
            entry_array[base..base + 16].copy_from_slice(&parse_guid_for_test(type_guid));
            entry_array[base + 16..base + 32]
                .copy_from_slice(&parse_guid_for_test("11111111-1111-1111-1111-111111111111"));
            entry_array[base + 32..base + 40].copy_from_slice(&first_lba.to_le_bytes());
            entry_array[base + 40..base + 48].copy_from_slice(&last_lba.to_le_bytes());
            let name_utf16: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            entry_array[base + 56..base + 56 + name_utf16.len()].copy_from_slice(&name_utf16);
        }
        image[entry_array_lba as usize * SECTOR
            ..entry_array_lba as usize * SECTOR + entry_array.len()]
            .copy_from_slice(&entry_array);
        let entry_array_crc = crc32(&entry_array);

        let mut header = vec![0u8; SECTOR];
        header[0..8].copy_from_slice(SIGNATURE);
        header[HEADER_SIZE_OFFSET..HEADER_SIZE_OFFSET + 4]
            .copy_from_slice(&(MIN_HEADER_SIZE as u32).to_le_bytes());
        header[MY_LBA_OFFSET..MY_LBA_OFFSET + 8].copy_from_slice(&1u64.to_le_bytes());
        header[ALTERNATE_LBA_OFFSET..ALTERNATE_LBA_OFFSET + 8]
            .copy_from_slice(&(disk_sectors - 1).to_le_bytes());
        header[PARTITION_ENTRY_LBA_OFFSET..PARTITION_ENTRY_LBA_OFFSET + 8]
            .copy_from_slice(&entry_array_lba.to_le_bytes());
        header[NUM_ENTRIES_OFFSET..NUM_ENTRIES_OFFSET + 4]
            .copy_from_slice(&num_entries.to_le_bytes());
        header[ENTRY_SIZE_OFFSET..ENTRY_SIZE_OFFSET + 4]
            .copy_from_slice(&(entry_size as u32).to_le_bytes());
        header[88..92].copy_from_slice(&entry_array_crc.to_le_bytes());
        let header_crc = crc32(&header[..MIN_HEADER_SIZE]);
        header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN]
            .copy_from_slice(&header_crc.to_le_bytes());

        // The GPT header lives at LBA 1, right after the protective MBR.
        let header_lba = SECTOR;
        image[header_lba..header_lba + SECTOR].copy_from_slice(&header);
        image
    }

    pub(crate) fn parse_guid_for_test(guid: &str) -> [u8; 16] {
        let hex: String = guid.chars().filter(|c| *c != '-').collect();
        let bytes: Vec<u8> = (0..32)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&[bytes[3], bytes[2], bytes[1], bytes[0]]);
        out[4..6].copy_from_slice(&[bytes[5], bytes[4]]);
        out[6..8].copy_from_slice(&[bytes[7], bytes[6]]);
        out[8..16].copy_from_slice(&bytes[8..16]);
        out
    }

    /// A 4Kn disk in an E01: the image's block hint is its chunk size (32 KiB),
    /// not the disk's sector -- the header at 4096 is still found.
    #[test]
    fn a_4kn_disk_is_found_whatever_its_container_hints() {
        struct Chunked(crate::datasource::memory::BytesSource);
        impl DataSource for Chunked {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.0.len()
            }
            fn metadata(&self) -> &crate::datasource::SourceMetadata {
                self.0.metadata()
            }
            fn block_size_hint(&self) -> u32 {
                32768
            }
        }
        let image = build_gpt_image_of(
            &[("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 6, 200, "Data")],
            512,
            4096,
        );
        let source = Chunked(crate::datasource::memory::BytesSource::new(image));
        assert!(GptScheme.detect(&source));
        let entries = GptScheme.parse(&source).unwrap();
        assert_eq!(entries[0].name.as_deref(), Some("Data"));
        assert_eq!(entries[0].start, 6 * 4096);
    }

    /// The disk's identifier, the entries' attribute bits, and the backup table
    /// compared with the primary one: missing, identical, changed, cut off.
    #[test]
    fn the_disk_identifier_attributes_and_backup_table_are_read() {
        use crate::datasource::memory::BytesSource;
        const DISK: &str = "896E5812-2D0C-11EA-9234-001A2B3C4D5E";
        let sectors = 128u64;
        let mut image = build_gpt_image(
            &[("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 34, 63, "a")],
            sectors,
        );
        image[512 + DISK_GUID_OFFSET..512 + DISK_GUID_OFFSET + 16]
            .copy_from_slice(&parse_guid_for_test(DISK));
        image[2 * 512 + ATTRIBUTES_OFFSET + 6] = 0x80;
        // The header's CRC no longer matters to what is read here.
        let entries = GptScheme.parse(&BytesSource::new(image.clone())).unwrap();
        assert_eq!(entries[0].attributes, Some(0x0080_0000_0000_0000));

        // No backup at the last LBA.
        let disk_of = |img: &Vec<u8>| disk(&BytesSource::new(img.clone())).unwrap();
        assert_eq!(disk_of(&image).disk_guid, DISK);
        assert_eq!(disk_of(&image).backup_matches, Some(false));

        // A backup: header at the last LBA, entries just before it.
        let last = (sectors - 1) as usize;
        let backup_entries = last - 1;
        let mut header = image[512..1024].to_vec();
        header[PARTITION_ENTRY_LBA_OFFSET..PARTITION_ENTRY_LBA_OFFSET + 8]
            .copy_from_slice(&(backup_entries as u64).to_le_bytes());
        image[last * 512..(last + 1) * 512].copy_from_slice(&header);
        let array = image[2 * 512..3 * 512].to_vec();
        image[backup_entries * 512..(backup_entries + 1) * 512].copy_from_slice(&array);
        assert_eq!(disk_of(&image).backup_matches, Some(true));

        // One byte changed in the backup's entries.
        let mut changed = image.clone();
        changed[backup_entries * 512 + 40] ^= 1;
        assert_eq!(disk_of(&changed).backup_matches, Some(false));

        // An image cut before its last LBA: nothing said.
        let mut cut = image.clone();
        cut.truncate(last * 512 + 100);
        assert_eq!(disk_of(&cut).backup_matches, None);
        assert!(disk(&BytesSource::new(vec![0; 4096])).is_none());
    }

    #[test]
    fn detects_and_parses_a_valid_gpt() {
        let image = build_gpt_image(
            &[
                ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", 34, 2081, "EFI"),
                (
                    "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
                    2082,
                    204800,
                    "Linux Root",
                ),
            ],
            409600,
        );
        let (_dir, source) = write_fixture(&image);
        let scheme = GptScheme;
        assert!(scheme.detect(&source));

        let entries = scheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].partition_type, "EFI System");
        assert_eq!(entries[0].name.as_deref(), Some("EFI"));
        assert_eq!(entries[0].start, 34 * 512);
        assert_eq!(entries[0].end, 2082 * 512); // last_lba + 1
        assert_eq!(entries[1].partition_type, "Linux filesystem");
        assert_eq!(entries[1].name.as_deref(), Some("Linux Root"));
    }

    /// An entry whose bounds overflow or run backwards is skipped, the
    /// others kept (found by the readers' fuzz test: `LastLBA = u64::MAX`).
    #[test]
    fn an_entry_with_impossible_bounds_is_skipped() {
        let image = build_gpt_image(
            &[
                ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", 34, 2081, "EFI"),
                ("0FC63DAF-8483-4772-8E79-3D69D8477DE4", 40, u64::MAX, "huge"),
                (
                    "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
                    900,
                    100,
                    "backwards",
                ),
            ],
            4096,
        );
        let (_dir, source) = write_fixture(&image);
        let entries = GptScheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_deref(), Some("EFI"));
    }

    #[test]
    fn unknown_guid_falls_back_to_raw_guid_string() {
        let image = build_gpt_image(
            &[("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", 34, 100, "Mystery")],
            4096,
        );
        let (_dir, source) = write_fixture(&image);
        let entries = GptScheme.parse(&source).unwrap();
        assert_eq!(
            entries[0].partition_type,
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        );
    }

    #[test]
    fn falls_back_to_backup_header_when_primary_crc_is_corrupt() {
        let mut image = build_gpt_image(
            &[("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 34, 2081, "Data")],
            8192,
        );

        // Build a correct backup header at the last LBA (AlternateLBA),
        // pointing at the same entry array, before corrupting the primary.
        let backup_lba = 8192usize - 1;
        let mut backup_header = image[512..1024].to_vec(); // copy of primary
        backup_header[MY_LBA_OFFSET..MY_LBA_OFFSET + 8]
            .copy_from_slice(&(backup_lba as u64).to_le_bytes());
        backup_header[ALTERNATE_LBA_OFFSET..ALTERNATE_LBA_OFFSET + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        backup_header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN].fill(0);
        let crc = crc32(&backup_header[..MIN_HEADER_SIZE]);
        backup_header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN]
            .copy_from_slice(&crc.to_le_bytes());
        image[backup_lba * 512..backup_lba * 512 + 512].copy_from_slice(&backup_header);

        // Corrupt the primary header's CRC without touching the backup.
        image[512 + HEADER_CRC_OFFSET] ^= 0xFF;

        let (_dir, source) = write_fixture(&image);
        let entries = GptScheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].partition_type, "Microsoft Basic Data");
    }

    #[test]
    fn utf16_name_trims_trailing_nuls() {
        let image = build_gpt_image(
            &[("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 34, 100, "Café")],
            4096,
        );
        let (_dir, source) = write_fixture(&image);
        let entries = GptScheme.parse(&source).unwrap();
        assert_eq!(entries[0].name.as_deref(), Some("Café"));
    }
    /// A primary header with a bad checksum pointing at a backup at
    /// `u64::MAX`: no backup, no overflow -- the table is read as damaged,
    /// not a panic (Codex's review of the audit fixes).
    #[test]
    fn a_backup_header_lba_past_any_disk_is_no_backup() {
        let mut image = build_gpt_image(
            &[("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 34, 100, "Data")],
            4096,
        );
        image[512 + ALTERNATE_LBA_OFFSET..512 + ALTERNATE_LBA_OFFSET + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        image[512 + HEADER_CRC_OFFSET] ^= 0xFF;
        let (_dir, source) = write_fixture(&image);
        assert!(GptScheme.parse(&source).is_ok());
    }

    /// A large disk whose GPT header claims 16 384 entries of 4 GiB each
    /// (checksum valid): the array read stays bounded, not sized by the
    /// disk (100 GiB, found by the audit of 2026-10-30, A05).
    #[test]
    fn an_absurd_entry_size_does_not_size_the_read() {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct Huge {
            bytes: Vec<u8>,
            largest_read: AtomicU64,
            meta: crate::datasource::SourceMetadata,
        }
        impl DataSource for Huge {
            fn len(&self) -> u64 {
                100 << 30
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(0);
                let start = (offset as usize).min(self.bytes.len());
                let n = (self.bytes.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&self.bytes[start..start + n]);
                Ok(buf.len())
            }
            fn read_range(&self, range: std::ops::Range<u64>) -> std::io::Result<Vec<u8>> {
                let len = range.end.saturating_sub(range.start);
                self.largest_read.fetch_max(len, Ordering::Relaxed);
                assert!(len <= 64 << 20, "a read of {len} bytes");
                let mut buf = vec![0; len as usize];
                self.read_at(range.start, &mut buf)?;
                Ok(buf)
            }
            fn metadata(&self) -> &crate::datasource::SourceMetadata {
                &self.meta
            }
        }
        let mut image = build_gpt_image(
            &[("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 34, 100, "Data")],
            4096,
        );
        let header = &mut image[512..1024];
        header[NUM_ENTRIES_OFFSET..NUM_ENTRIES_OFFSET + 4]
            .copy_from_slice(&(16u32 * 1024).to_le_bytes());
        header[ENTRY_SIZE_OFFSET..ENTRY_SIZE_OFFSET + 4]
            .copy_from_slice(&0xffff_fff8u32.to_le_bytes());
        header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN].fill(0);
        let crc = crc32(&header[..MIN_HEADER_SIZE]);
        header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + HEADER_CRC_LEN]
            .copy_from_slice(&crc.to_le_bytes());
        let source = Huge {
            bytes: image,
            largest_read: AtomicU64::new(0),
            meta: crate::datasource::SourceMetadata {
                display_name: "huge".into(),
                backend_kind: crate::datasource::BackendKind::RawImage,
                origin_path: None,
                size: 100 << 30,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            },
        };
        assert!(GptScheme.parse(&source).unwrap().is_empty());
        assert!(source.largest_read.load(Ordering::Relaxed) <= 64 << 20);
    }
}
