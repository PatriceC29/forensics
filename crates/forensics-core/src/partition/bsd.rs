//! BSD disklabel: the partition table of FreeBSD, NetBSD, OpenBSD (and, in a
//! Sun-compatible form, SunOS 4). One label of 148 bytes plus 16 per partition
//! (`a` to `p`), in the byte order of the machine that wrote it, found in the
//! second sector of the disk -- or of the *slice* an MBR gives the system
//! (type `0xA5` FreeBSD, `0xA6` OpenBSD, `0xA9` NetBSD) -- or, on some ports,
//! 64 bytes into the first. Both ends carry the magic `0x82564557`.
//!
//! A partition is its size and its first sector (in the label's own sectors),
//! its file system type (`4.2BSD` is UFS) and a few UFS hints. **Where the
//! offset counts from depends on the system**: FreeBSD's are relative to the
//! slice, NetBSD's and OpenBSD's to the disk (their `c` partition is the whole
//! disk, FreeBSD's the whole slice); a partition that cannot lie where one
//! reading puts it is read the other way. Partitions of type "unused" (the
//! whole-disk `c`, and `d` on some) are not listed, nor are those outside the
//! slice (OpenBSD's label also names the EFI partition the MBR already lists).
//! OpenBSD adds the high 16 bits of the offset and the size in the fields the
//! others use for the fragment size.

use super::{detect_filesystem, PartitionEntry, PartitionScheme};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const MAGIC: u32 = 0x8256_4557;
const PARTITIONS_AT: usize = 148;
const PARTITION_SIZE: usize = 16;
const MAX_PARTITIONS: usize = 16;
const SECTOR: u64 = 512;
/// Where a label is looked for from the start of the disk or slice: the second
/// sector, then 64 bytes into the first.
const PLACES: [u64; 2] = [SECTOR, 64];

/// MBR types of the slices that hold a label.
pub(crate) const FREEBSD_SLICE: u8 = 0xA5;
pub(crate) const OPENBSD_SLICE: u8 = 0xA6;
pub(crate) const NETBSD_SLICE: u8 = 0xA9;

pub(crate) fn is_bsd_slice(type_byte: u8) -> bool {
    matches!(type_byte, FREEBSD_SLICE | OPENBSD_SLICE | NETBSD_SLICE)
}

struct Raw {
    letter: char,
    /// First sector and length in sectors, in the label's own sector size.
    start: u64,
    len: u64,
    fstype: u8,
}

struct Label {
    sector: u64,
    parts: Vec<Raw>,
}

fn name_of(fstype: u8) -> String {
    match fstype {
        1 => "swap".to_string(),
        2 => "Version 6".to_string(),
        3 => "Version 7".to_string(),
        4 => "System V".to_string(),
        5 => "4.1BSD".to_string(),
        6 => "Eighth Edition".to_string(),
        7 => "4.2BSD".to_string(),
        8 => "MSDOS".to_string(),
        9 => "4.4LFS".to_string(),
        10 => "unknown".to_string(),
        11 => "HPFS".to_string(),
        12 => "ISO 9660".to_string(),
        13 => "boot".to_string(),
        n => format!("type {n}"),
    }
}

/// The label in `b` (a sector from where the label begins), when its two magics
/// are there. `high` reads OpenBSD's high address bits.
fn parse(b: &[u8], high: bool) -> Option<Label> {
    let word = |at: usize, big: bool| -> Option<u32> {
        let a: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    };
    let big = if word(0, false)? == MAGIC {
        false
    } else if word(0, true)? == MAGIC {
        true
    } else {
        return None;
    };
    if word(132, big)? != MAGIC {
        return None;
    }
    let half = |at: usize| -> Option<u64> {
        let a: [u8; 2] = b.get(at..at + 2)?.try_into().ok()?;
        Some(u64::from(if big {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        }))
    };
    let count = usize::try_from(half(138)?).ok()?;
    if !(1..=MAX_PARTITIONS).contains(&count) {
        return None;
    }
    let sector = match u64::from(word(40, big)?) {
        s if s.is_power_of_two() && (512..=65536).contains(&s) => s,
        _ => SECTOR,
    };
    let mut parts = Vec::new();
    for i in 0..count {
        let at = PARTITIONS_AT + i * PARTITION_SIZE;
        let (mut len, mut start) = (u64::from(word(at, big)?), u64::from(word(at + 4, big)?));
        let fstype = *b.get(at + 12)?;
        if high {
            start |= half(at + 8)? << 32;
            len |= half(at + 10)? << 32;
        }
        if fstype != 0 && len != 0 {
            parts.push(Raw {
                letter: char::from(b'a' + i as u8),
                start,
                len,
                fstype,
            });
        }
    }
    Some(Label { sector, parts })
}

/// The label of the slice or disk starting at `base`.
fn read_label(source: &dyn DataSource, base: u64, high: bool) -> Option<Label> {
    PLACES.iter().find_map(|&place| {
        let at = base.checked_add(place)?;
        let b = source
            .read_range(at..at + (PARTITIONS_AT + MAX_PARTITIONS * PARTITION_SIZE) as u64)
            .ok()?;
        parse(&b, high)
    })
}

/// The partitions of the slice (or disk) `[start, start + size)` that its
/// label describes -- empty when it has none. `type_byte` is the MBR type of
/// the slice (0 for a whole disk): FreeBSD counts offsets from the slice, the
/// others from the disk.
pub(crate) fn slice_partitions(
    source: &dyn DataSource,
    start: u64,
    size: u64,
    type_byte: u8,
) -> Vec<PartitionEntry> {
    let Some(label) = read_label(source, start, type_byte == OPENBSD_SLICE) else {
        return Vec::new();
    };
    let end = start.saturating_add(size).min(source.len());
    label
        .parts
        .iter()
        .filter_map(|p| {
            let first = p.start.checked_mul(label.sector)?;
            let len = p.len.checked_mul(label.sector)?;
            let relative = start.checked_add(first)?;
            let places = if type_byte == FREEBSD_SLICE {
                [relative, first]
            } else {
                [first, relative]
            };
            // The reading the system's own convention gives, or the other when
            // that one leaves the disk; then only what lies in the slice.
            let disk = source.len();
            let begin = places
                .into_iter()
                .find(|&b| b.checked_add(len).is_some_and(|e| e <= disk))?;
            if begin < start || begin + len > end {
                return None;
            }
            let info = detect_filesystem(source, begin);
            Some(PartitionEntry {
                start: begin,
                end: begin + len,
                size: len,
                partition_type: format!("BSD {}", name_of(p.fstype)),
                identifier: None,
                detected_filesystem: info.as_ref().map(|i| i.filesystem.clone()),
                name: Some(p.letter.to_string()),
                volume_label: info.and_then(|i| i.volume_label),
                attributes: None,
            })
        })
        .collect()
}

/// A disk labelled without a slice (SPARC, a "dangerously dedicated" disk).
pub struct BsdLabelScheme;

impl PartitionScheme for BsdLabelScheme {
    fn name(&self) -> &'static str {
        "BSD disklabel"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        read_label(source, 0, false).is_some()
    }

    fn parse(&self, source: &dyn DataSource) -> Result<Vec<PartitionEntry>, ForensicsError> {
        Ok(slice_partitions(source, 0, source.len(), 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    /// A label of the given partitions `(letter index, size, offset, type)`.
    fn label(big: bool, parts: &[(usize, u32, u32, u8)]) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        let put = |b: &mut [u8], at: usize, v: u32| {
            let a = if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            };
            b[at..at + 4].copy_from_slice(&a);
        };
        put(&mut b, 0, MAGIC);
        put(&mut b, 40, 512);
        put(&mut b, 132, MAGIC);
        let n = (parts.iter().map(|p| p.0).max().unwrap_or(0) + 1) as u16;
        let n = if big {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        };
        b[138..140].copy_from_slice(&n);
        for &(i, size, off, ty) in parts {
            let at = PARTITIONS_AT + i * PARTITION_SIZE;
            put(&mut b, at, size);
            put(&mut b, at + 4, off);
            b[at + 12] = ty;
        }
        b
    }

    /// 200 sectors: a slice of 100 starting at sector 50, its label in its second sector.
    fn disk_with_slice(kind: u8, big: bool, parts: &[(usize, u32, u32, u8)]) -> BytesSource {
        let mut img = vec![0u8; 200 * 512];
        img[446 + 4] = kind;
        img[446 + 8..446 + 12].copy_from_slice(&50u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&100u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xAA;
        let l = label(big, parts);
        img[(50 + 1) * 512..(50 + 2) * 512].copy_from_slice(&l);
        BytesSource::named(img, "disk".into())
    }

    #[test]
    fn freebsd_offsets_count_from_the_slice() {
        // c is the whole slice (unused type), a starts 16 sectors into it.
        let d = disk_with_slice(
            0xA5,
            false,
            &[(0, 84, 16, 7), (1, 10, 90, 1), (2, 100, 0, 0)],
        );
        let got = slice_partitions(&d, 50 * 512, 100 * 512, 0xA5);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].start, got[0].size), ((50 + 16) * 512, 84 * 512));
        assert_eq!(got[0].partition_type, "BSD 4.2BSD");
        assert_eq!(got[0].name.as_deref(), Some("a"));
        assert_eq!(got[1].partition_type, "BSD swap");
    }

    #[test]
    fn openbsd_offsets_count_from_the_disk_and_outside_ones_are_left_out() {
        // a at the slice's start (absolute sector 50), i is the EFI partition before it.
        let d = disk_with_slice(
            0xA6,
            false,
            &[(0, 100, 50, 7), (2, 200, 0, 0), (8, 10, 5, 8)],
        );
        let got = slice_partitions(&d, 50 * 512, 100 * 512, 0xA6);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].start, got[0].size), (50 * 512, 100 * 512));
    }

    #[test]
    fn a_big_endian_label_reads_the_same() {
        let d = disk_with_slice(0xA9, true, &[(0, 60, 60, 7)]);
        let got = slice_partitions(&d, 50 * 512, 100 * 512, 0xA9);
        assert_eq!((got[0].start, got[0].size), (60 * 512, 60 * 512));
    }

    #[test]
    fn a_bare_disk_is_a_scheme_of_its_own() {
        let mut img = vec![0u8; 100 * 512];
        img[512..1024].copy_from_slice(&label(true, &[(0, 40, 8, 7), (1, 30, 48, 1)]));
        let d = BytesSource::named(img, "bare".into());
        assert!(BsdLabelScheme.detect(&d));
        let got = BsdLabelScheme.parse(&d).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].start, 8 * 512);
        // Nothing labelled: not this scheme.
        assert!(!BsdLabelScheme.detect(&BytesSource::named(vec![0u8; 4096], "z".into())));
    }

    #[test]
    fn a_label_in_the_first_sector_is_found_too() {
        let mut img = vec![0u8; 100 * 512];
        img[64..64 + 512].copy_from_slice(&label(false, &[(0, 40, 8, 7)]));
        let d = BytesSource::named(img, "sector0".into());
        assert!(BsdLabelScheme.detect(&d));
    }

    #[test]
    fn a_label_never_reaches_beyond_its_slice_or_overflows() {
        // A partition far past the disk, and sizes that overflow the arithmetic.
        let d = disk_with_slice(
            0xA5,
            false,
            &[(0, u32::MAX, 16, 7), (1, 10, u32::MAX, 7), (2, 20, 20, 7)],
        );
        let got = slice_partitions(&d, 50 * 512, 100 * 512, 0xA5);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name.as_deref(), Some("c"));
    }

    #[test]
    fn damaged_labels_never_panic() {
        let mut seed = 0x1234_5678_9ABC_DEF1u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..300 {
            let mut l = label(
                round % 2 == 0,
                &[(0, 84, 16, 7), (1, 10, 90, 1), (7, 5, 5, 8)],
            );
            for _ in 0..(1 + round % 10) {
                let at = (next() % 512) as usize;
                l[at] = next() as u8;
            }
            let mut img = vec![0u8; 200 * 512];
            img[(50 + 1) * 512..(50 + 2) * 512].copy_from_slice(&l);
            let d = BytesSource::named(img, "dmg".into());
            for kind in [0xA5, 0xA6, 0xA9] {
                let _ = slice_partitions(&d, 50 * 512, 100 * 512, kind);
            }
            let _ = BsdLabelScheme.detect(&d);
            let _ = BsdLabelScheme.parse(&d);
        }
    }
}
