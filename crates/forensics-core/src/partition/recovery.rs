//! Partitions found from the filesystems themselves, for a disk whose partition
//! table is missing or damaged (a wiped MBR, a GPT zeroed at both ends): what
//! TestDisk does, in two depths.
//!
//! - [`quick_scan`] looks where partitions start in practice (sector 63, 34, the
//!   mebibyte boundaries of every partitioner since Vista) and **follows the
//!   chain**: a volume says how long it is, the next one is looked for at its
//!   end. A few hundred small reads: cheap enough for the registry to run on
//!   its own when no table is recognised (`RecoveredScheme`).
//! - [`deep_scan`] reads the whole disk once and tests every sector for a
//!   volume's first sector, and for an NTFS volume whose first sector is gone,
//!   its backup (the last sector of the volume) -- "Récupérer les partitions…"
//!   in the Sources menu, cancellable, with progress.
//!
//! A volume is told by its own signature (`detect_filesystem`'s, then ext,
//! XFS, Btrfs, LUKS, LVM, swap) and, when its header says how big it is, sized
//! from it. What is found is a *proposal*: nothing is written anywhere.

use super::{detect_filesystem, PartitionEntry};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Volumes kept at most.
const MAX_FOUND: usize = 256;
/// Bytes read at once by the deep scan, and what is kept from one block to the
/// next so a signature far from a sector's start (Btrfs, 64 KiB in) is seen.
const BLOCK: usize = 8 << 20;
const LOOKAHEAD: usize = 128 << 10;
const MIB: u64 = 1 << 20;
const SECTOR: u64 = 512;

/// How a volume was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundBy {
    /// Its own first sector.
    Start,
    /// Its backup boot sector (NTFS keeps one in its last sector): the start is
    /// computed from it.
    BackupBoot,
}

/// A volume found on the disk.
#[derive(Debug, Clone)]
pub struct Found {
    pub start: u64,
    /// The size its header gives, when it does.
    pub size: Option<u64>,
    pub filesystem: String,
    pub label: Option<String>,
    pub by: FoundBy,
}

fn le16(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    crate::filesystem::archive::le32(b, at).map(u64::from)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    crate::filesystem::archive::le64(b, at)
}

fn be32(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_be_bytes(
        b.get(at..at + 4)?.try_into().ok()?,
    )))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A DOS boot sector (FAT, NTFS, exFAT, BitLocker) whose BPB is believable:
/// what a signature alone is not (any sector ending `55 AA` passes the
/// parser's own FAT fallback).
fn plausible_boot_sector(s: &[u8]) -> Option<(&'static str, u64)> {
    if s.len() < 512 || s[510..512] != [0x55, 0xAA] {
        return None;
    }
    let oem = &s[3..11];
    let bps = le16(s, 11)?;
    if oem == b"EXFAT   " {
        let shift = u32::from(*s.get(0x6C)?);
        let length = le64(s, 0x48)?;
        if !(9..=12).contains(&shift) || length == 0 {
            return None;
        }
        return Some(("exFAT", length.checked_mul(1u64 << shift)?));
    }
    if oem == b"NTFS    " || oem == b"-FVE-FS-" {
        let total = le64(s, 0x28)?;
        // Sectors per cluster: a power of two, or, past 64 KiB clusters
        // (Windows 10 1709), `2^(256 - n)` written as `0xF4..=0xFF`.
        let ok = [512, 1024, 2048, 4096].contains(&bps)
            && (s[13].is_power_of_two() || s[13] >= 0xF4)
            && total > 0;
        // The backup boot sector sits in the sector after the NTFS volume's
        // last one: the volume is one sector longer than the BPB says.
        return ok.then(|| {
            (
                if oem == b"NTFS    " {
                    "NTFS"
                } else {
                    "BitLocker"
                },
                total.saturating_add(1).saturating_mul(bps),
            )
        });
    }
    let spc = s[13];
    let reserved = le16(s, 14)?;
    let fats = s[16];
    let total = match le16(s, 19)? {
        0 => le32(s, 32)?,
        n => n,
    };
    let believable = [512, 1024, 2048, 4096].contains(&bps)
        && spc != 0
        && spc.is_power_of_two()
        && reserved != 0
        && (1..=2).contains(&fats)
        && total != 0
        && matches!(s[0], 0xEB | 0xE9);
    if !believable {
        return None;
    }
    let name = if &s[0x52..0x57] == b"FAT32" {
        "FAT32"
    } else if &s[0x36..0x3B] == b"FAT16" {
        "FAT16"
    } else if &s[0x36..0x3B] == b"FAT12" {
        "FAT12"
    } else {
        return None;
    };
    Some((name, total.saturating_mul(bps)))
}

/// A volume starting at `start`, if one does, from its own bytes.
pub fn probe(source: &dyn DataSource, start: u64) -> Option<Found> {
    let head = source.read_range(start..start.checked_add(4096)?).ok()?;
    if head.len() < 2048 {
        return None;
    }
    let found = |filesystem: &str, size: Option<u64>, label: Option<String>| Found {
        start,
        size,
        filesystem: filesystem.to_string(),
        label,
        by: FoundBy::Start,
    };
    // DOS-family boot sectors: believable, then named (with the label) as the
    // partition view does.
    if let Some((name, size)) = plausible_boot_sector(&head) {
        let label = detect_filesystem(source, start)
            .filter(|i| {
                i.filesystem == name || (name == "BitLocker" && i.filesystem == "BitLocker")
            })
            .and_then(|i| i.volume_label);
        return Some(found(name, Some(size), label));
    }
    if let Some(info) = detect_filesystem(source, start) {
        // APFS and HFS+ are told by a few bytes of magic: only a believable
        // header (a power-of-two block size, a size that fits the disk) counts.
        let pow2 = |n: u64, lo: u64, hi: u64| n.is_power_of_two() && (lo..=hi).contains(&n);
        let size = match info.filesystem.as_str() {
            "APFS" => {
                let (bs, count) = (le32(&head, 36)?, le64(&head, 40)?);
                (pow2(bs, 4096, 65536) && count > 0)
                    .then(|| count.checked_mul(bs))
                    .flatten()
            }
            // The volume header says how many sectors: `detect_filesystem`
            // only named it once the geometry was believable.
            "ReFS" => le64(&head, 24).and_then(|n| n.checked_mul(le32(&head, 32)?)),
            name if name.starts_with("HFS") && !name.eq_ignore_ascii_case("HFS") => {
                let vh = source.read_range(start + 1024..start + 1024 + 128).ok()?;
                let (bs, total) = (be32(&vh, 40)?, be32(&vh, 44)?);
                let version = u64::from(u16::from_be_bytes([*vh.get(2)?, *vh.get(3)?]));
                (matches!(version, 4 | 5) && pow2(bs, 512, 1 << 28) && total > 0)
                    .then(|| bs.checked_mul(total))
                    .flatten()
            }
            // The Linux ones (named by `linux_signature`, the superblock at 1 KiB
            // believable), sized from their superblocks.
            "ext2" | "ext3" | "ext4" => {
                let blocks = le32(&head, 1024 + 4)?;
                let log = le32(&head, 1024 + 24)?;
                let hi = if le32(&head, 1024 + 0x60).unwrap_or(0) & 0x80 != 0 {
                    le32(&head, 1024 + 0x150).unwrap_or(0)
                } else {
                    0
                };
                ((hi << 32) | blocks).checked_mul(1024u64 << log)
            }
            "XFS" => be32(&head, 4).and_then(|bs| be64(&head, 8)?.checked_mul(bs)),
            "UFS1" | "UFS2" => {
                crate::filesystem::ufs::probe_signature(source, start).map(|p| p.size)
            }
            "Btrfs" => source
                .read_range(start + 0x10000..start + 0x10000 + 0x100)
                .ok()
                .and_then(|sb| le64(&sb, 0x70)),
            _ => None,
        };
        if ![
            "NTFS",
            "FAT",
            "FAT12",
            "FAT16",
            "FAT32",
            "exFAT",
            "BitLocker",
        ]
        .contains(&info.filesystem.as_str())
        {
            // Classic HFS keeps its size elsewhere: it has none here.
            let weak = matches!(info.filesystem.as_str(), "APFS" | "ReFS" | "UFS1" | "UFS2")
                || info.filesystem.starts_with("HFS");
            if !weak || size.is_some_and(|s| start.saturating_add(s) <= source.len()) {
                return Some(found(&info.filesystem, size, info.volume_label));
            }
        }
    }
    None
}

/// The usual places a partition starts: sector 34 and 63, then each mebibyte
/// up to 64 (every partitioner since Vista aligns on one) and the sectors of
/// 4 Kn disks.
fn usual_starts() -> Vec<u64> {
    let mut v = vec![34 * SECTOR, 63 * SECTOR, 128 * SECTOR, 256 * SECTOR];
    v.extend((1..=64).map(|m| m * MIB));
    v.sort_unstable();
    v.dedup();
    v
}

/// The volumes found by looking where they usually start and then at the end
/// of each volume found (rounded up to the mebibyte too).
pub fn quick_found(source: &dyn DataSource) -> Vec<Found> {
    let len = source.len();
    let mut found: Vec<Found> = Vec::new();
    let mut tried = std::collections::HashSet::new();
    let mut queue = usual_starts();
    while let Some(start) = queue.pop() {
        if start >= len || !tried.insert(start) || found.len() >= MAX_FOUND {
            continue;
        }
        if found.iter().any(|f| inside(f, start, len)) {
            continue;
        }
        let Some(volume) = probe(source, start) else {
            continue;
        };
        if let Some(size) = volume.size {
            let end = start.saturating_add(size);
            queue.push(end);
            queue.push(end.checked_next_multiple_of(MIB).unwrap_or(end));
            queue.push(end.checked_next_multiple_of(63 * SECTOR).unwrap_or(end));
        }
        found.push(volume);
        // Nearest first: the queue is a stack.
        queue.sort_unstable_by(|a, b| b.cmp(a));
    }
    found.sort_by_key(|f| f.start);
    found
}

/// A volume's byte range, its end cut at the next volume or the disk.
pub fn to_entries(mut found: Vec<Found>, disk_len: u64) -> Vec<PartitionEntry> {
    found.sort_by_key(|f| f.start);
    // A volume lying inside the previous one's extent is its content (an image
    // of a volume kept in a volume), not a partition.
    let mut kept: Vec<Found> = Vec::new();
    for f in found {
        if kept.last().is_some_and(|p| inside(p, f.start, disk_len)) {
            continue;
        }
        kept.push(f);
    }
    let starts: Vec<u64> = kept.iter().map(|f| f.start).collect();
    kept.iter()
        .enumerate()
        .map(|(i, f)| {
            let next = starts.get(i + 1).copied().unwrap_or(disk_len);
            let end = f
                .size
                .map_or(next, |s| f.start.saturating_add(s))
                .min(next)
                .min(disk_len)
                .max(f.start);
            PartitionEntry {
                start: f.start,
                end,
                size: end - f.start,
                partition_type: match f.by {
                    FoundBy::Start => "Recovered".to_string(),
                    FoundBy::BackupBoot => "Recovered (from its backup boot sector)".to_string(),
                },
                identifier: None,
                detected_filesystem: Some(f.filesystem.clone()),
                name: None,
                volume_label: f.label.clone(),
                attributes: None,
            }
        })
        .collect()
}

pub fn quick_scan(source: &dyn DataSource) -> Vec<PartitionEntry> {
    to_entries(quick_found(source), source.len())
}

/// ReFS keeps a copy of its volume header in the last sector of the volume
/// (checked on two real volumes: identical, sector count included), which says
/// nothing of where the volume starts: the header at `pos` is a copy when the
/// start it implies (`pos + 512 - size`) holds no header of its own but does
/// hold the superblock (cluster 30). A header whose implied start is that of
/// nothing -- a primary header, an image cut short -- is taken as it is.
fn refs_backup(source: &dyn DataSource, pos: u64, size: u64) -> Option<u64> {
    let head = source.read_range(pos..pos.checked_add(512)?).ok()?;
    let cluster = le32(&head, 32)?.checked_mul(le32(&head, 36)?)?;
    let real = pos.checked_add(512)?.checked_sub(size)?;
    if real == pos || cluster == 0 {
        return None;
    }
    let at = |offset: u64, len: u64| source.read_range(offset..offset.checked_add(len)?).ok();
    if at(real + 3, 4)? == b"ReFS" {
        return None;
    }
    (at(real.checked_add(30u64.checked_mul(cluster)?)?, 4)? == b"SUPB").then_some(real)
}

/// Whether the deep scan has a reason to probe the sector at `at` of `buf`.
fn looks_like_a_start(buf: &[u8], at: usize) -> bool {
    let s = &buf[at..];
    let word = |o: usize, m: &[u8]| s.get(o..o + m.len()) == Some(m);
    (s.len() >= 512 && s[510..512] == [0x55, 0xAA] && s[3..11] == *b"NTFS    ")
        || word(3, b"EXFAT   ")
        || word(3, b"-FVE-FS-")
        || (word(3, b"ReFS") && word(16, b"FSRS"))
        || (s.len() >= 512
            && s[510..512] == [0x55, 0xAA]
            && matches!(s[0], 0xEB | 0xE9)
            && (word(0x52, b"FAT32") || word(0x36, b"FAT16") || word(0x36, b"FAT12")))
        || word(32, b"NXSB")
        || word(1024, b"H+")
        || word(1024, b"HX")
        || (s.len() >= 1082 && s[1080..1082] == [0x53, 0xEF])
        || word(0, b"XFSB")
        || word(0, b"LUKS\xba\xbe")
        || word(512, b"LABELONE")
        || word(4086, b"SWAPSPACE2")
        || word(0x10040, b"_BHRfS_M")
        // UFS: a superblock 8 KiB (UFS1) or 64 KiB (UFS2) into the volume.
        || crate::filesystem::ufs::magic_in(s, 8192, false)
        || crate::filesystem::ufs::magic_in(s, 65536, true)
}

/// Whether `pos` lies inside the volume `f` (past its first byte). A volume
/// that claims more than the disk holds is not taken at its word -- a boot
/// sector in a file's content, or an acquisition cut short -- so that it hides
/// nothing after it.
fn inside(f: &Found, pos: u64, disk_len: u64) -> bool {
    f.size.is_some_and(|s| {
        pos > f.start && pos - f.start < s && f.start.saturating_add(s) <= disk_len
    })
}

/// Where the volume whose boot sector `volume` found at `pos` really starts,
/// when that sector is its *backup* (NTFS and BitLocker keep a copy in the sector
/// after the last one): the BPB's "hidden sectors" -- the volume's own start --
/// then name the place one volume-length earlier, and not `pos`. A boot sector
/// that says nothing (hidden sectors 0) or names `pos` is a primary one.
fn backed_up_volume(source: &dyn DataSource, pos: u64, volume: &Found) -> Option<u64> {
    if volume.filesystem == "ReFS" {
        return refs_backup(source, pos, volume.size?);
    }
    if !matches!(volume.filesystem.as_str(), "NTFS" | "BitLocker") {
        return None;
    }
    let size = volume.size?;
    let sector = source.read_range(pos..pos.checked_add(SECTOR)?).ok()?;
    let hidden = le32(&sector, 0x1C)?.checked_mul(le16(&sector, 11)?)?;
    let real = pos.checked_add(SECTOR)?.checked_sub(size)?;
    (hidden != 0 && hidden != pos && hidden == real && real < pos).then_some(real)
}

/// Reads the whole disk once, testing every sector. `cancelled` is polled once
/// per block; `progress` gets `(bytes read, total)`; `each` every volume as it
/// is found. NTFS and BitLocker volumes whose own first sector is gone are
/// found through their backup boot sector.
pub fn deep_scan(
    source: &dyn DataSource,
    cancelled: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(u64, u64),
    each: &mut dyn FnMut(&Found),
) -> Result<Vec<Found>, ForensicsError> {
    let len = source.len();
    let mut found: Vec<Found> = Vec::new();
    let mut backups: Vec<(u64, Found)> = Vec::new();
    let mut at = 0u64;
    let mut buf = vec![0u8; BLOCK + LOOKAHEAD];
    while at < len && found.len() < MAX_FOUND {
        if cancelled() {
            break;
        }
        let want = ((BLOCK + LOOKAHEAD) as u64).min(len - at) as usize;
        // A bad area of the image costs its block, not the scan.
        let n = source.read_at(at, &mut buf[..want]).unwrap_or(0);
        let usable = n.min(BLOCK);
        for sector in (0..usable).step_by(SECTOR as usize) {
            if !looks_like_a_start(&buf[..n], sector) {
                continue;
            }
            let pos = at + sector as u64;
            // Inside a volume already found: its own content (the copy of the boot
            // sector in `$Boot`, a disk image kept in a file).
            if found.iter().any(|f| f.start == pos || inside(f, pos, len)) {
                continue;
            }
            let Some(volume) = probe(source, pos) else {
                continue;
            };
            // An NTFS/BitLocker boot sector is the backup of an earlier volume
            // when its own "hidden sectors" (where the volume starts) name the
            // place one volume-length before it, and not this one.
            if let Some(real) = backed_up_volume(source, pos, &volume) {
                backups.push((real, volume.clone()));
                continue;
            }
            each(&volume);
            found.push(volume);
        }
        at += BLOCK as u64;
        progress(at.min(len), len);
    }
    // A backup boot sector stands for its volume only when nothing starts
    // where the volume should.
    for (real, volume) in backups {
        if found
            .iter()
            .any(|f| f.start == real || inside(f, real, len))
        {
            continue;
        }
        let rebuilt = Found {
            start: real,
            by: FoundBy::BackupBoot,
            ..volume
        };
        each(&rebuilt);
        found.push(rebuilt);
    }
    found.sort_by_key(|f| f.start);
    Ok(found)
}

/// What the registry names the partitions it falls back to.
pub const SCHEME_NAME: &str = "partitions retrouvées (table absente ou abîmée)";

/// The volumes the registry proposes when no table is recognised, or the one
/// that was is empty or unreadable: [`quick_scan`], unless the source is itself
/// a volume (it has no table to lose) -- one [`probe`] names, or an optical
/// image (ISO 9660 or UDF: a descriptor at sector 16), which probes nothing but
/// may hold a boot floppy's FAT image inside.
pub fn fallback(source: &dyn DataSource) -> Vec<PartitionEntry> {
    let optical = source
        .read_range(16 * 2048 + 1..16 * 2048 + 6)
        .is_ok_and(|d| matches!(&d[..], b"CD001" | b"BEA01" | b"NSR02" | b"NSR03"));
    if optical || probe(source, 0).is_some() {
        return Vec::new();
    }
    quick_scan(source)
}

#[cfg(test)]
mod tests {
    use super::super::boot_sector_filesystem;
    use super::*;
    use crate::datasource::memory::BytesSource;

    /// An NTFS boot sector: `total` sectors of 512 bytes, 8 per cluster.
    fn ntfs(total: u64) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        s[3..11].copy_from_slice(b"NTFS    ");
        s[11..13].copy_from_slice(&512u16.to_le_bytes());
        s[13] = 8;
        s[0x28..0x30].copy_from_slice(&total.to_le_bytes());
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    fn fat32(total: u32) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        s[3..11].copy_from_slice(b"MSDOS5.0");
        s[11..13].copy_from_slice(&512u16.to_le_bytes());
        s[13] = 8;
        s[14..16].copy_from_slice(&32u16.to_le_bytes());
        s[16] = 2;
        s[32..36].copy_from_slice(&total.to_le_bytes());
        s[0x52..0x5A].copy_from_slice(b"FAT32   ");
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    fn put(disk: &mut [u8], at: u64, bytes: &[u8]) {
        disk[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }

    /// A 64 MiB disk with no table: an NTFS volume at 1 MiB (10 MiB long), a
    /// FAT32 one right after (20 MiB) and an ext4 one at the next boundary.
    fn disk() -> Vec<u8> {
        let mut d = vec![0u8; 64 * MIB as usize];
        put(&mut d, MIB, &ntfs(10 * MIB / 512 - 1));
        put(&mut d, 11 * MIB, &fat32((20 * MIB / 512) as u32));
        let mut ext = vec![0u8; 2048];
        ext[1024 + 4..1024 + 8].copy_from_slice(&(10_240u32).to_le_bytes()); // 10 MiB of 1 KiB
        ext[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        ext[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x40u32.to_le_bytes());
        put(&mut d, 31 * MIB, &ext);
        d
    }

    /// A ReFS volume header: `sectors` of 512 bytes, 8 per cluster, format 3.14.
    fn refs(sectors: u64) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[3..7].copy_from_slice(b"ReFS");
        s[16..20].copy_from_slice(b"FSRS");
        s[24..32].copy_from_slice(&sectors.to_le_bytes());
        s[32..36].copy_from_slice(&512u32.to_le_bytes());
        s[36..40].copy_from_slice(&8u32.to_le_bytes());
        s[40] = 3;
        s[41] = 14;
        s
    }

    #[test]
    fn a_refs_volume_is_found_with_its_size_by_both_scans() {
        let mut d = vec![0u8; 64 * MIB as usize];
        put(&mut d, MIB, &refs(16 * MIB / 512));
        let source = BytesSource::new(d);
        let quick = quick_scan(&source);
        assert_eq!(quick.len(), 1);
        assert_eq!(quick[0].detected_filesystem.as_deref(), Some("ReFS"));
        assert_eq!((quick[0].start, quick[0].size), (MIB, 16 * MIB));
        let deep = deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {}).unwrap();
        assert_eq!(deep.len(), 1);
        assert_eq!(
            (deep[0].start, deep[0].size, deep[0].filesystem.as_str()),
            (MIB, Some(16 * MIB), "ReFS")
        );
    }

    #[test]
    fn a_refs_volume_with_a_lost_header_is_found_by_its_copy_at_the_end() {
        // 16 MiB volume at 8 MiB: header gone, superblock at cluster 30 and
        // the copy of the header in the volume's last sector.
        let mut d = vec![0u8; 64 * MIB as usize];
        let header = refs(16 * MIB / 512);
        put(&mut d, 8 * MIB + 16 * MIB - 512, &header);
        put(&mut d, 8 * MIB + 30 * 4096, b"SUPB");
        let source = BytesSource::new(d.clone());
        let deep = deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {}).unwrap();
        assert_eq!(deep.len(), 1);
        assert_eq!((deep[0].start, deep[0].by), (8 * MIB, FoundBy::BackupBoot));
        // With the header there, the copy is inside the volume: found once.
        put(&mut d, 8 * MIB, &header);
        let deep = deep_scan(&BytesSource::new(d), &|| false, &mut |_, _| {}, &mut |_| {}).unwrap();
        assert_eq!(deep.len(), 1);
        assert_eq!((deep[0].start, deep[0].by), (8 * MIB, FoundBy::Start));
    }

    #[test]
    fn a_disk_with_no_table_gives_its_volumes_by_following_the_chain() {
        let source = BytesSource::new(disk());
        let entries = quick_scan(&source);
        let got: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e.start / MIB,
                    e.size / MIB,
                    e.detected_filesystem.clone().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (1, 10, "NTFS".to_string()),
                (11, 20, "FAT32".to_string()),
                (31, 10, "ext4".to_string())
            ]
        );
    }

    #[test]
    fn the_registry_falls_back_to_them_and_a_real_table_still_wins() {
        let source = BytesSource::new(disk());
        let (name, entries) = super::super::PartitionSchemeRegistry::with_defaults()
            .identify(&source)
            .unwrap()
            .unwrap();
        assert!(name.starts_with("partitions retrouvées"));
        assert_eq!(entries.len(), 3);
        // A volume with no table in front of it is not a disk.
        let mut bare = ntfs(1000);
        bare.resize(MIB as usize, 0);
        let source = BytesSource::new(bare);
        assert!(super::super::PartitionSchemeRegistry::with_defaults()
            .identify(&source)
            .unwrap()
            .is_none());
        // Nor is an optical image, whatever boot floppy it holds inside.
        let mut iso = vec![0u8; 2 * MIB as usize];
        put(&mut iso, 16 * 2048, b"\x01CD001\x01");
        put(&mut iso, MIB, &fat32(2048));
        assert!(super::super::PartitionSchemeRegistry::with_defaults()
            .identify(&BytesSource::new(iso))
            .unwrap()
            .is_none());
    }

    #[test]
    fn an_ntfs_volume_with_clusters_above_64_kib_is_believable() {
        // 2 MiB clusters: sectors per cluster written as 2^(256 - 0xF4).
        let mut s = ntfs(1000);
        s[13] = 0xF4;
        assert_eq!(plausible_boot_sector(&s), Some(("NTFS", 1001 * 512)));
        s[13] = 0x81;
        assert_eq!(plausible_boot_sector(&s), None);
        s[13] = 3;
        assert_eq!(plausible_boot_sector(&s), None);
    }

    #[test]
    fn the_deep_scan_finds_what_is_off_the_usual_places_and_a_lost_start_by_its_backup() {
        let mut d = vec![0u8; 64 * MIB as usize];
        // A volume at an odd sector (not a usual place): 5 MiB.
        let odd = 3_000_001 / 512 * 512;
        put(&mut d, odd, &ntfs(5 * MIB / 512 - 1));
        // A second one whose first sector is wiped: only its backup remains,
        // in the sector after its last (the volume is `total + 1` long).
        let (start, total) = (20 * MIB + 7 * 512, 6 * MIB / 512 - 1);
        let mut backup = ntfs(total);
        // Its BPB still says where the volume starts, in sectors.
        backup[0x1C..0x20].copy_from_slice(&((start / 512) as u32).to_le_bytes());
        put(&mut d, start + total * 512, &backup);
        let source = BytesSource::new(d);
        let found = deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {}).unwrap();
        let got: Vec<_> = found.iter().map(|f| (f.start, f.by)).collect();
        assert_eq!(got, [(odd, FoundBy::Start), (start, FoundBy::BackupBoot)]);
        assert!(
            quick_scan(&source).is_empty(),
            "the quick scan does not look there"
        );
    }

    #[test]
    fn a_volume_far_into_the_disk_is_not_taken_for_a_backup_and_overflows_are_not_panics() {
        // A 4 MiB volume at 30 MiB: it starts past its own length, which is
        // what made a subtraction alone call it a backup.
        let mut d = vec![0u8; 64 * MIB as usize];
        let mut vol = ntfs(4 * MIB / 512 - 1);
        vol[0x1C..0x20].copy_from_slice(&((30 * MIB / 512) as u32).to_le_bytes());
        put(&mut d, 30 * MIB, &vol);
        // And boot sectors that claim sizes no disk holds.
        put(&mut d, 5 * MIB, &ntfs(u64::MAX));
        put(&mut d, 6 * MIB + 512, &ntfs(u64::MAX / 512));
        let source = BytesSource::new(d);
        let found = deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {}).unwrap();
        assert!(found
            .iter()
            .any(|f| f.start == 30 * MIB && f.by == FoundBy::Start));
        assert!(found.iter().all(|f| f.start != 30 * MIB - 4 * MIB + 512));
        let _ = quick_scan(&source);
        let _ = to_entries(found, 64 * MIB);
    }

    #[test]
    fn two_bytes_of_hfs_magic_in_noise_are_not_a_volume() {
        let mut d = vec![0u8; 8 * MIB as usize];
        d[MIB as usize + 1024..MIB as usize + 1026].copy_from_slice(b"H+");
        d[MIB as usize + 1024 + 40..MIB as usize + 1024 + 48].copy_from_slice(&[0x12; 8]);
        let source = BytesSource::new(d);
        assert!(quick_scan(&source).is_empty());
        assert!(deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {})
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_scan_can_be_cancelled_and_a_damaged_disk_never_panics() {
        let source = BytesSource::new(disk());
        let found = deep_scan(&source, &|| true, &mut |_, _| {}, &mut |_| {}).unwrap();
        assert!(found.is_empty());
        let mut junk: Vec<u8> = (0..4 * MIB as usize)
            .map(|i| (i as u8).wrapping_mul(31))
            .collect();
        for at in (0..junk.len() - 512).step_by(512 * 97) {
            let s = ntfs(u64::MAX / 2);
            junk[at..at + 512].copy_from_slice(&s);
        }
        let source = BytesSource::new(junk);
        let _ = quick_scan(&source);
        let _ = deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {}).unwrap();
        let _ = boot_sector_filesystem(&[0u8; 512]);
    }
}
