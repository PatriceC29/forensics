//! SGI disk volume header ("DVH"): the partition table of IRIX disks (Indy,
//! Indigo, Indigo2, Octane, O2...). Sector 0, big-endian, 512 bytes:
//!
//! | offset | size | field |
//! |---|---|---|
//! | 0 | 4 | magic `0x0BE5A941` |
//! | 4 | 2+2 | root and swap partition numbers |
//! | 8 | 16 | boot file name |
//! | 24 | 48 | device parameters (geometry) |
//! | 72 | 15 x 16 | volume directory: name\[8\], first block, byte length |
//! | 312 | 16 x 12 | partition table: block count, first block, type |
//! | 504 | 4 | checksum: the 128 words sum to zero |
//!
//! Partition 8 is conventionally the volume header itself (the boot programs
//! `sash`, `ide`, the PROM images, kept in the directory above), partition 10
//! the whole disk -- not a partition of its own, so it is left out, as GPT's
//! protective MBR is. Sizes and starts are in 512-byte blocks.

use super::{detect_filesystem, PartitionEntry, PartitionScheme};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const MAGIC: u32 = 0x0BE5_A941;
const SECTOR: u64 = 512;
const PARTITIONS_AT: usize = 312;
const PARTITIONS: usize = 16;
const TYPE_WHOLE_DISK: u32 = 6;

fn be32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn type_label(t: u32) -> String {
    match t {
        0 => "SGI volume header",
        1 => "SGI track replacement",
        2 => "SGI sector replacement",
        3 => "SGI swap",
        4 => "SGI BSD",
        5 => "SGI System V",
        7 => "SGI EFS",
        8 => "SGI logical volume",
        9 => "SGI raw logical volume",
        10 => "SGI XFS",
        11 => "SGI XFS log",
        12 => "SGI XLV volume",
        13 => "SGI XVM volume",
        n => return format!("SGI type {n}"),
    }
    .to_string()
}

pub struct DvhScheme;

impl DvhScheme {
    fn header(source: &dyn DataSource) -> Option<Vec<u8>> {
        let b = source.read_range(0..SECTOR).ok()?;
        if b.len() < SECTOR as usize || be32(&b, 0) != MAGIC {
            return None;
        }
        // The checksum word makes the sum of the sector's 128 words zero.
        let sum = (0..128).fold(0u32, |s, i| s.wrapping_add(be32(&b, i * 4)));
        (sum == 0).then_some(b)
    }
}

impl PartitionScheme for DvhScheme {
    fn name(&self) -> &'static str {
        "SGI DVH"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Self::header(source).is_some()
    }

    fn parse(&self, source: &dyn DataSource) -> Result<Vec<PartitionEntry>, ForensicsError> {
        let Some(b) = Self::header(source) else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for i in 0..PARTITIONS {
            let at = PARTITIONS_AT + i * 12;
            let blocks = u64::from(be32(&b, at));
            let first = u64::from(be32(&b, at + 4));
            let kind = be32(&b, at + 8);
            if blocks == 0 || kind == TYPE_WHOLE_DISK {
                continue;
            }
            let start = first * SECTOR;
            let size = blocks * SECTOR;
            let info = detect_filesystem(source, start);
            entries.push(PartitionEntry {
                start,
                end: start + size,
                size,
                partition_type: type_label(kind),
                identifier: Some(format!("partition {i}")),
                detected_filesystem: info.as_ref().map(|i| i.filesystem.clone()),
                name: match (be32(&b, 4) >> 16, be32(&b, 4) & 0xFFFF) {
                    (root, _) if root as usize == i => Some("root".to_string()),
                    (_, swap) if swap as usize == i => Some("swap".to_string()),
                    _ => None,
                },
                volume_label: info.and_then(|i| i.volume_label),
                attributes: None,
            });
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn header(parts: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..4].copy_from_slice(&MAGIC.to_be_bytes());
        b[6..8].copy_from_slice(&1u16.to_be_bytes()); // swap = 1
        for (i, &(blocks, first, kind)) in parts.iter().enumerate() {
            let at = PARTITIONS_AT + i * 12;
            b[at..at + 4].copy_from_slice(&blocks.to_be_bytes());
            b[at + 4..at + 8].copy_from_slice(&first.to_be_bytes());
            b[at + 8..at + 12].copy_from_slice(&kind.to_be_bytes());
        }
        let sum = (0..127).fold(0u32, |s, i| s.wrapping_add(be32(&b, i * 4)));
        b[508..512].copy_from_slice(&0u32.wrapping_sub(sum).to_be_bytes());
        b
    }

    #[test]
    fn an_sgi_volume_header_lists_its_partitions_without_the_whole_disk() {
        let mut disk = header(&[(100, 8, 10), (50, 108, 3), (16, 0, 0), (158, 0, 6)]);
        disk.resize(160 * 512, 0);
        let src = BytesSource::new(disk);
        assert!(DvhScheme.detect(&src));
        let parts = DvhScheme.parse(&src).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].start, 8 * 512);
        assert_eq!(parts[0].size, 100 * 512);
        assert_eq!(parts[0].partition_type, "SGI XFS");
        assert_eq!(parts[1].partition_type, "SGI swap");
        assert_eq!(parts[1].name.as_deref(), Some("swap"));
        assert_eq!(parts[2].partition_type, "SGI volume header");
    }

    #[test]
    fn a_bad_checksum_or_magic_is_not_a_volume_header() {
        let mut b = header(&[(100, 8, 10)]);
        b[300] ^= 1;
        assert!(!DvhScheme.detect(&BytesSource::new(b)));
        assert!(!DvhScheme.detect(&BytesSource::new(vec![0; 512])));
        assert!(!DvhScheme.detect(&BytesSource::new(vec![0x0B; 100])));
    }
}
