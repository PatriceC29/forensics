//! Apple Partition Map (APM) parsing -- the classic (pre-GPT, pre-2006)
//! Macintosh partitioning scheme, still found on real "vintage" media (old
//! Mac hard disk images, most Mac OS/hybrid CD-ROMs). Byte layout verified
//! against `libyal/libvsapm`'s own format documentation, the same
//! reference this project already leans on for VSS/LVM. Every field is
//! big-endian, like every other Apple on-disk format here (HFS+, APFS).
//!
//! Block 0 is a "Driver Descriptor Record" ("ER" signature) naming the
//! media's own block size -- **not always 512**: a real Mac OS CD-ROM's
//! partition map sits in 2048-byte blocks, matching the disc's own sector
//! size, so every offset below is computed in that block size, read from
//! the disk itself, never assumed. Partition map entries ("PM" signature)
//! follow one per block, starting at block 1; the first entry's own
//! `pmMapBlkCnt` says how many blocks (blocks, not entries -- one entry is
//! exactly one block) the whole map spans.

use super::{detect_filesystem, PartitionEntry, PartitionScheme};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const DDR_SIGNATURE: u16 = 0x4552; // "ER"
const DDR_BLOCK_SIZE: usize = 2;
const DEFAULT_BLOCK_SIZE: u64 = 512;

const PM_SIGNATURE: u16 = 0x504D; // "PM"
const PM_MAP_ENTRIES: usize = 4;
const PM_START_SECTOR: usize = 8;
const PM_SECTOR_COUNT: usize = 12;
const PM_NAME: usize = 16;
const PM_NAME_LEN: usize = 32;
const PM_TYPE: usize = 48;
const PM_TYPE_LEN: usize = 32;
const PM_STATUS: usize = 88;
const PM_ENTRY_SIZE: usize = 512;

const STATUS_VALID: u32 = 0x1;

/// Defensive cap against a corrupt first entry claiming an absurd map size
/// -- a real map is a handful of entries; this just bounds the read before
/// anything has been validated, same role as `gpt::MAX_ENTRIES`.
const MAX_MAP_ENTRIES: u32 = 4096;

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// The block size the partition map itself was written in, read from the
/// Driver Descriptor Record at block 0 -- 512 for a hard disk image, 2048
/// for a CD-ROM. `None` when block 0 isn't a DDR at all (no APM here).
fn block_size(source: &dyn DataSource) -> Option<u64> {
    let head = source.read_range(0..DEFAULT_BLOCK_SIZE).ok()?;
    if read_u16(&head, 0)? != DDR_SIGNATURE {
        return None;
    }
    let size = read_u16(&head, DDR_BLOCK_SIZE)? as u64;
    // A real DDR's block size is always a plausible disk/CD sector size; a
    // implausible value (0, or wildly large) is treated as "not really a
    // DDR" rather than driving every later read at a bogus stride.
    if size == 0 || !size.is_power_of_two() || size > 8192 {
        return None;
    }
    Some(size)
}

/// Reads the trimmed ASCII text out of a fixed-width, NUL/space-padded
/// field (`pmPartName`/`pmParType`/`pmProcessor` are all this shape).
fn fixed_ascii(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
        .trim_end()
        .to_string()
}

fn type_label(raw_type: &str) -> String {
    match raw_type {
        "Apple_partition_map" => "Apple Partition Map",
        "Apple_Driver" | "Apple_Driver43" | "Apple_Driver43_CD" | "Apple_Driver_ATA"
        | "Apple_Driver_ATAPI" | "Apple_Patches" => "Apple Driver",
        "Apple_HFS" => "Apple HFS",
        "Apple_UFS" => "Apple UFS",
        "Apple_MFS" => "Apple MFS",
        other => return other.to_string(),
    }
    .to_string()
}

pub struct ApmScheme;

impl PartitionScheme for ApmScheme {
    fn name(&self) -> &'static str {
        "APM"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        let Some(bs) = block_size(source) else {
            return false;
        };
        let Ok(first) = source.read_range(bs..bs + PM_ENTRY_SIZE.max(bs as usize) as u64) else {
            return false;
        };
        read_u16(&first, 0) == Some(PM_SIGNATURE)
    }

    fn parse(&self, source: &dyn DataSource) -> Result<Vec<PartitionEntry>, ForensicsError> {
        let Some(bs) = block_size(source) else {
            return Ok(Vec::new());
        };
        // A map entry is a whole block, `PM_ENTRY_SIZE` (512) at minimum --
        // a CD-ROM's 2048-byte blocks hold one entry each too, just with
        // 1536 bytes of trailing padding this reader never looks at.
        let entry_size = bs.max(PM_ENTRY_SIZE as u64);
        let Ok(first) = source.read_range(bs..bs + entry_size) else {
            return Ok(Vec::new());
        };
        if read_u16(&first, 0) != Some(PM_SIGNATURE) {
            return Ok(Vec::new());
        }
        let Some(map_entries) = read_u32(&first, PM_MAP_ENTRIES) else {
            return Ok(Vec::new());
        };
        let map_entries = map_entries.min(MAX_MAP_ENTRIES);

        let mut entries = Vec::new();
        for i in 0..map_entries as u64 {
            let block_off = bs + i * entry_size;
            // `read_range` stops at the end of the image: a truncated last
            // entry comes back short -- stop, rather than rely on the order
            // the fixed-offset fields below happen to be read in (today the
            // status field, read first, already implies type and name fit).
            let Ok(entry) = source.read_range(block_off..block_off + entry_size) else {
                break;
            };
            if entry.len() < PM_ENTRY_SIZE {
                break;
            }
            if read_u16(&entry, 0) != Some(PM_SIGNATURE) {
                break; // the map is exactly `map_entries` blocks long, per its own first entry
            }
            let (Some(status), Some(start_block), Some(block_count)) = (
                read_u32(&entry, PM_STATUS),
                read_u32(&entry, PM_START_SECTOR),
                read_u32(&entry, PM_SECTOR_COUNT),
            ) else {
                continue;
            };
            if status & STATUS_VALID == 0 {
                continue;
            }
            let raw_type = fixed_ascii(&entry[PM_TYPE..PM_TYPE + PM_TYPE_LEN]);
            // Unallocated space between real partitions -- not a partition
            // of its own, any more than GPT/MBR ever emit one: the shared
            // `layout_with_gaps` already synthesizes an "Unallocated" row
            // for whatever a scheme's entries don't cover.
            if raw_type == "Apple_Free" {
                continue;
            }
            let start = start_block as u64 * bs;
            let end = start + block_count as u64 * bs;
            let name = fixed_ascii(&entry[PM_NAME..PM_NAME + PM_NAME_LEN]);
            let boot_sector_info = detect_filesystem(source, start);
            entries.push(PartitionEntry {
                start,
                end,
                size: end - start,
                partition_type: type_label(&raw_type),
                identifier: None,
                detected_filesystem: boot_sector_info.as_ref().map(|i| i.filesystem.clone()),
                name: (!name.is_empty()).then_some(name),
                volume_label: boot_sector_info.and_then(|i| i.volume_label),
                attributes: None,
            });
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::file_source::FileDataSource;
    use std::io::Write;

    fn write_fixture(bytes: &[u8]) -> (tempfile::TempDir, FileDataSource) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.img");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        drop(file);
        let source = FileDataSource::open(&path).unwrap();
        (dir, source)
    }

    /// A minimal, valid APM image: DDR at block 0, then `entries` (each
    /// `(name, type, start_block, block_count)`) as consecutive "PM"
    /// blocks -- `pmMapBlkCnt` on every one of them is `entries.len()`,
    /// matching a real map (every entry restates the map's own total size).
    fn build_apm_image(
        entries: &[(&str, &str, u32, u32)],
        block_size: u64,
        disk_blocks: u64,
    ) -> Vec<u8> {
        let mut image = vec![0u8; (disk_blocks * block_size) as usize];
        image[0..2].copy_from_slice(&DDR_SIGNATURE.to_be_bytes());
        image[DDR_BLOCK_SIZE..DDR_BLOCK_SIZE + 2]
            .copy_from_slice(&(block_size as u16).to_be_bytes());

        for (i, (name, ptype, start_block, block_count)) in entries.iter().enumerate() {
            let base = ((1 + i) as u64 * block_size) as usize;
            let entry = &mut image[base..base + block_size.max(PM_ENTRY_SIZE as u64) as usize];
            entry[0..2].copy_from_slice(&PM_SIGNATURE.to_be_bytes());
            entry[PM_MAP_ENTRIES..PM_MAP_ENTRIES + 4]
                .copy_from_slice(&(entries.len() as u32).to_be_bytes());
            entry[PM_START_SECTOR..PM_START_SECTOR + 4].copy_from_slice(&start_block.to_be_bytes());
            entry[PM_SECTOR_COUNT..PM_SECTOR_COUNT + 4].copy_from_slice(&block_count.to_be_bytes());
            entry[PM_NAME..PM_NAME + name.len()].copy_from_slice(name.as_bytes());
            entry[PM_TYPE..PM_TYPE + ptype.len()].copy_from_slice(ptype.as_bytes());
            entry[PM_STATUS..PM_STATUS + 4].copy_from_slice(&STATUS_VALID.to_be_bytes());
        }
        image
    }

    #[test]
    fn detects_and_parses_a_512_byte_map() {
        let image = build_apm_image(
            &[
                ("Apple", "Apple_partition_map", 1, 63),
                ("Macintosh_HD", "Apple_HFS", 64, 200_000),
            ],
            512,
            300_000,
        );
        let (_dir, source) = write_fixture(&image);
        let scheme = ApmScheme;
        assert!(scheme.detect(&source));

        let entries = scheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].partition_type, "Apple Partition Map");
        assert_eq!(entries[1].partition_type, "Apple HFS");
        assert_eq!(entries[1].name.as_deref(), Some("Macintosh_HD"));
        assert_eq!(entries[1].start, 64 * 512);
        assert_eq!(entries[1].size, 200_000 * 512);
    }

    /// A real Mac OS CD-ROM's partition map lives in 2048-byte blocks,
    /// matching the disc's own sector size -- read from the DDR, not
    /// assumed to be 512 the way a naive reader might.
    #[test]
    fn a_cd_roms_2048_byte_block_map_is_read_at_its_own_stride() {
        let image = build_apm_image(&[("CD", "Apple_HFS", 1, 1000)], 2048, 2000);
        let (_dir, source) = write_fixture(&image);
        let entries = ApmScheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].start, 2048);
        assert_eq!(entries[0].size, 1000 * 2048);
    }

    #[test]
    fn apple_free_entries_are_skipped_as_unallocated_space_not_partitions() {
        let image = build_apm_image(
            &[
                ("Apple", "Apple_partition_map", 1, 63),
                ("Extra", "Apple_Free", 64, 1000),
                ("Macintosh_HD", "Apple_HFS", 1064, 200_000),
            ],
            512,
            300_000,
        );
        let (_dir, source) = write_fixture(&image);
        let entries = ApmScheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.partition_type != "Apple_Free"));
    }

    #[test]
    fn an_invalid_entry_is_skipped() {
        let mut image = build_apm_image(
            &[
                ("Apple", "Apple_partition_map", 1, 63),
                ("Ghost", "Apple_HFS", 64, 1000),
            ],
            512,
            300_000,
        );
        // Clear the "valid" bit on the second entry.
        let base = 2 * 512 + PM_STATUS;
        image[base..base + 4].copy_from_slice(&0u32.to_be_bytes());
        let (_dir, source) = write_fixture(&image);
        let entries = ApmScheme.parse(&source).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_deref(), Some("Apple"));
    }

    #[test]
    fn a_gpt_disk_is_not_mistaken_for_apm() {
        let mut image = vec![0u8; 4096 * 512];
        image[0..8].copy_from_slice(b"EFI PART"); // not "ER"
        let (_dir, source) = write_fixture(&image);
        assert!(!ApmScheme.detect(&source));
    }

    #[test]
    fn garbage_is_not_detected() {
        let image = vec![0u8; 4096];
        let (_dir, source) = write_fixture(&image);
        assert!(!ApmScheme.detect(&source));
    }
}
