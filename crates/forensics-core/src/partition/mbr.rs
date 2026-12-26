//! MBR (Master Boot Record) partition table parsing — the classic 512-byte
//! boot sector layout, present at LBA 0 on both true MBR-partitioned disks
//! and (as a single "protective" entry) on every GPT disk.

use super::{boot_sector_filesystem, detect_filesystem, PartitionEntry, PartitionScheme};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// MBR's on-disk sector size is a fixed, universal 512 bytes by
/// convention — never `DataSource::block_size_hint()`, which is an I/O
/// buffering hint for plain files with no natural block size, not a
/// partition-table unit. Confusing the two would silently corrupt every
/// LBA-to-byte conversion when reading a raw/dd image of the overwhelmingly
/// common 512-byte-sector case.
const SECTOR_SIZE: u64 = 512;
const ENTRY_TABLE_OFFSET: usize = 446;
const ENTRY_SIZE: usize = 16;
const ENTRY_COUNT: usize = 4;
const BOOT_SIGNATURE_OFFSET: usize = 510;
const BOOT_SIGNATURE: [u8; 2] = [0x55, 0xAA];

/// Every x86 boot sector ends in `0x55AA` -- not just a real MBR's, but
/// also a FAT/exFAT/NTFS volume's own boot sector (its BPB). Opening a
/// volume directly (as opposed to its whole physical disk) puts that
/// volume's own boot sector at LBA0, which the signature check alone can't
/// tell apart from a real MBR -- misreading the BPB's bytes as four bogus
/// partition entries. `boot_sector_filesystem` (shared with `parse()`'s own
/// per-partition filesystem detection, see its doc comment) recognizes any
/// of the three BPB families first, which rules this case out directly.
pub struct MbrScheme;

fn type_label(type_byte: u8) -> String {
    match type_byte {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x0B | 0x0C => "FAT32",
        0x07 => "NTFS/exFAT",
        0x05 | 0x0F | 0x85 => "Extended",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xA6 => "OpenBSD",
        0xA9 => "NetBSD",
        0xAF => "Apple HFS",
        0xEE => "GPT Protective",
        0xEF => "EFI System",
        0xFD => "Linux RAID",
        other => return format!("Type MBR 0x{other:02X}"),
    }
    .to_string()
}

fn is_extended(type_byte: u8) -> bool {
    matches!(type_byte, 0x05 | 0x0F | 0x85)
}

fn entry_at(source: &dyn DataSource, type_byte: u8, start: u64, size: u64) -> PartitionEntry {
    let info = detect_filesystem(source, start);
    PartitionEntry {
        start,
        end: start.saturating_add(size),
        size,
        partition_type: type_label(type_byte),
        identifier: None,
        detected_filesystem: info.as_ref().map(|i| i.filesystem.clone()),
        name: None,
        volume_label: info.and_then(|i| i.volume_label),
        attributes: None,
    }
}

/// The most logical partitions followed in one extended partition: a chain that
/// long is a loop or a damaged table.
const MAX_LOGICAL: usize = 256;

/// The logical partitions of the extended partition at `base` (`size` bytes): a
/// chain of EBRs (extended boot records), each a boot sector with two entries --
/// the logical partition, whose start is relative to *this* EBR, and the link to
/// the next EBR, relative to the *extended partition's start*. A link that goes
/// back, leaves the extended partition or the source ends the chain.
fn logical_partitions(source: &dyn DataSource, base: u64, size: u64) -> Vec<PartitionEntry> {
    let mut out = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut ebr = base;
    let end = base.saturating_add(size);
    while out.len() < MAX_LOGICAL && ebr >= base && ebr < end && visited.insert(ebr) {
        let Ok(sector) = source.read_range(ebr..ebr + SECTOR_SIZE) else {
            break;
        };
        if sector.len() < SECTOR_SIZE as usize
            || sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2] != BOOT_SIGNATURE
        {
            break;
        }
        let field = |slot: usize, at: usize| {
            let base = ENTRY_TABLE_OFFSET + slot * ENTRY_SIZE;
            u32::from_le_bytes(sector[base + at..base + at + 4].try_into().unwrap()) as u64
        };
        let (kind, start, count) = (sector[ENTRY_TABLE_OFFSET + 4], field(0, 8), field(0, 12));
        if kind != 0 && !is_extended(kind) && count > 0 {
            let start = ebr.saturating_add(start * SECTOR_SIZE);
            out.push(entry_at(source, kind, start, count * SECTOR_SIZE));
        }
        let (link_kind, link) = (sector[ENTRY_TABLE_OFFSET + ENTRY_SIZE + 4], field(1, 8));
        if !is_extended(link_kind) || link == 0 {
            break;
        }
        ebr = base.saturating_add(link * SECTOR_SIZE);
    }
    out
}

impl PartitionScheme for MbrScheme {
    fn name(&self) -> &'static str {
        "MBR"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        let Ok(sector) = source.read_range(0..SECTOR_SIZE) else {
            return false;
        };
        if sector.len() != SECTOR_SIZE as usize
            || sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2] != BOOT_SIGNATURE
        {
            return false;
        }
        if boot_sector_filesystem(&sector).is_some() {
            return false; // a filesystem's own boot sector, not a real MBR
        }
        true
    }

    fn parse(&self, source: &dyn DataSource) -> Result<Vec<PartitionEntry>, ForensicsError> {
        let sector = source.read_range(0..SECTOR_SIZE)?;
        if sector.len() < SECTOR_SIZE as usize {
            return Ok(Vec::new());
        }

        let mut entries = Vec::with_capacity(ENTRY_COUNT);
        for i in 0..ENTRY_COUNT {
            let base = ENTRY_TABLE_OFFSET + i * ENTRY_SIZE;
            let entry = &sector[base..base + ENTRY_SIZE];
            let type_byte = entry[4];
            if type_byte == 0x00 {
                continue; // unused slot
            }
            let start_lba = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as u64;
            let sector_count = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as u64;

            let start = start_lba * SECTOR_SIZE;
            let size = sector_count * SECTOR_SIZE;
            // An extended partition is a container: its logical partitions are
            // what holds data. They replace it when the chain can be followed (a
            // damaged one stays listed as it is).
            if is_extended(type_byte) {
                let logicals = logical_partitions(source, start, size);
                if !logicals.is_empty() {
                    entries.extend(logicals);
                    continue;
                }
            }
            // A BSD slice is a container too: the partitions of its disklabel.
            if super::bsd::is_bsd_slice(type_byte) {
                let inner = super::bsd::slice_partitions(source, start, size, type_byte);
                if !inner.is_empty() {
                    entries.extend(inner);
                    continue;
                }
            }
            entries.push(entry_at(source, type_byte, start, size));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_fixture(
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

    fn mbr_entry(buf: &mut [u8], index: usize, type_byte: u8, start_lba: u32, sector_count: u32) {
        let base = ENTRY_TABLE_OFFSET + index * ENTRY_SIZE;
        buf[base + 4] = type_byte;
        buf[base + 8..base + 12].copy_from_slice(&start_lba.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&sector_count.to_le_bytes());
    }

    #[test]
    fn detects_and_parses_a_valid_mbr() {
        let mut sector = vec![0u8; 512];
        mbr_entry(&mut sector, 0, 0x0C, 2048, 204800); // FAT32, common ESP-adjacent layout
        mbr_entry(&mut sector, 1, 0x83, 206848, 2048000); // Linux
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);

        let (_dir, source) = write_fixture(&sector);
        let scheme = MbrScheme;
        assert!(scheme.detect(&source));

        let entries = scheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].start, 2048 * 512);
        assert_eq!(entries[0].size, 204800 * 512);
        assert_eq!(entries[0].partition_type, "FAT32");
        assert_eq!(entries[1].partition_type, "Linux");
    }

    // MBR type 0x07 ("NTFS/exFAT") can't tell the two apart -- this checks
    // that `detected_filesystem` resolves the ambiguity by reading each
    // partition's own boot sector.
    #[test]
    fn distinguishes_exfat_from_ntfs_via_bpb() {
        let mut image = vec![0u8; 512 * 3];
        mbr_entry(&mut image, 0, 0x07, 1, 1);
        mbr_entry(&mut image, 1, 0x07, 2, 1);
        image[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);

        image[512 + 3..512 + 11].copy_from_slice(b"EXFAT   ");
        image[512 + 510..512 + 512].copy_from_slice(&BOOT_SIGNATURE);

        image[1024 + 3..1024 + 11].copy_from_slice(b"NTFS    ");
        image[1024 + 510..1024 + 512].copy_from_slice(&BOOT_SIGNATURE);

        let (_dir, source) = write_fixture(&image);
        let entries = MbrScheme.parse(&source).unwrap();
        assert_eq!(entries[0].partition_type, "NTFS/exFAT");
        assert_eq!(entries[0].detected_filesystem.as_deref(), Some("exFAT"));
        assert_eq!(entries[1].detected_filesystem.as_deref(), Some("NTFS"));
    }

    /// An extended partition (0x05) at LBA 100 holding two logical partitions: the
    /// first EBR at 100 (logical at +63, link to 1100 relative to 100), the second
    /// EBR at 1200 (logical at +63, no link).
    fn extended_disk() -> Vec<u8> {
        let mut image = vec![0u8; 512 * 2000];
        mbr_entry(&mut image, 0, 0x83, 10, 50);
        mbr_entry(&mut image, 1, 0x05, 100, 1800);
        image[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let ebr = |image: &mut Vec<u8>,
                   at_lba: usize,
                   kind: u8,
                   logical: (u32, u32),
                   link: Option<u32>| {
            let o = at_lba * 512;
            mbr_entry(&mut image[o..o + 512], 0, kind, logical.0, logical.1);
            if let Some(l) = link {
                mbr_entry(&mut image[o..o + 512], 1, 0x05, l, 500);
            }
            image[o + 510..o + 512].copy_from_slice(&BOOT_SIGNATURE);
        };
        ebr(&mut image, 100, 0x83, (63, 500), Some(1100));
        ebr(&mut image, 1200, 0x8E, (63, 400), None);
        image
    }

    #[test]
    fn the_logical_partitions_of_an_extended_one_replace_it() {
        let (_dir, source) = write_fixture(&extended_disk());
        let entries = MbrScheme.parse(&source).unwrap();
        let got: Vec<_> = entries
            .iter()
            .map(|e| (e.start / 512, e.size / 512, e.partition_type.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (10, 50, "Linux"),
                (163, 500, "Linux"),
                (1263, 400, "Linux LVM")
            ]
        );
    }

    #[test]
    fn an_extended_partition_whose_chain_is_broken_stays_as_it_is() {
        let mut image = extended_disk();
        image[100 * 512 + 510] = 0; // no signature on the first EBR
        let (_dir, source) = write_fixture(&image);
        let entries = MbrScheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].partition_type, "Extended");
        // A link back to the first EBR is a loop, not a chain.
        let mut looped = extended_disk();
        mbr_entry(&mut looped[1200 * 512..1201 * 512], 1, 0x05, 0, 500);
        let (_dir, source) = write_fixture(&looped);
        assert_eq!(MbrScheme.parse(&source).unwrap().len(), 3);
        // Cut short, or garbage: never a panic.
        for cut in (0..extended_disk().len()).step_by(997) {
            let (_dir, source) = write_fixture(&extended_disk()[..cut.max(512)]);
            let _ = MbrScheme.parse(&source);
        }
    }

    #[test]
    fn rejects_missing_boot_signature() {
        let sector = vec![0u8; 512];
        let (_dir, source) = write_fixture(&sector);
        assert!(!MbrScheme.detect(&source));
    }

    // Regression test: opening an exFAT volume directly (not its whole
    // physical disk) puts the volume's own boot sector at LBA0. Its BPB's
    // OEM-name field is the "EXFAT   " signature and, being a real x86
    // boot sector, it also ends in 0x55AA -- the signature-only check used
    // to misread whatever bytes happened to sit at the partition-table
    // offset as bogus partition entries.
    #[test]
    fn rejects_an_exfat_boot_sector() {
        let mut sector = vec![0u8; 512];
        sector[3..11].copy_from_slice(b"EXFAT   ");
        // Arbitrary non-zero byte simulating actual exFAT reserved-region
        // data landing in what would be the partition-table region of a
        // real MBR -- detect() must reject on the signature alone, before
        // ever looking at this region.
        sector[ENTRY_TABLE_OFFSET] = 0x42;
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let (_dir, source) = write_fixture(&sector);
        assert!(!MbrScheme.detect(&source));
    }

    #[test]
    fn rejects_an_ntfs_boot_sector() {
        let mut sector = vec![0u8; 512];
        sector[3..11].copy_from_slice(b"NTFS    ");
        sector[ENTRY_TABLE_OFFSET] = 0x42;
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let (_dir, source) = write_fixture(&sector);
        assert!(!MbrScheme.detect(&source));
    }

    // Regression test: a FAT boot sector has no fixed-offset name
    // signature reliable enough to check directly (unlike exFAT/NTFS), so
    // this exercises the BPB-field check instead. Its unused bootstrap
    // region is zero-padded in this fixture, same as a real FAT boot
    // sector's typically is -- deliberately not distinguishing this case
    // from `all_zero_entries_parse_to_empty` below by boot-indicator bytes
    // alone, since that was the earlier (insufficient) approach.
    #[test]
    fn rejects_a_fat_boot_sector() {
        let mut sector = vec![0u8; 512];
        sector[11..13].copy_from_slice(&512u16.to_le_bytes());
        sector[13] = 4;
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let (_dir, source) = write_fixture(&sector);
        assert!(!MbrScheme.detect(&source));
    }

    #[test]
    fn accepts_an_mbr_whose_unused_region_happens_to_be_zero() {
        // A real MBR's own unused space being zero (as in
        // `all_zero_entries_parse_to_empty`) must not be mistaken for a
        // FAT BPB just because bytes-per-sector/sectors-per-cluster also
        // read as zero there -- zero is not a valid BPB value for either
        // field, so this stays classified as MBR.
        let mut sector = vec![0u8; 512];
        mbr_entry(&mut sector, 0, 0x83, 2048, 204800);
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let (_dir, source) = write_fixture(&sector);
        assert!(MbrScheme.detect(&source));
    }

    #[test]
    fn all_zero_entries_parse_to_empty() {
        let mut sector = vec![0u8; 512];
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let (_dir, source) = write_fixture(&sector);
        assert!(MbrScheme.detect(&source));
        assert!(MbrScheme.parse(&source).unwrap().is_empty());
    }

    #[test]
    fn unknown_type_byte_falls_back_to_hex_label() {
        let mut sector = vec![0u8; 512];
        mbr_entry(&mut sector, 0, 0x77, 1, 1);
        sector[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2].copy_from_slice(&BOOT_SIGNATURE);
        let (_dir, source) = write_fixture(&sector);
        let entries = MbrScheme.parse(&source).unwrap();
        assert_eq!(entries[0].partition_type, "Type MBR 0x77");
    }
}
