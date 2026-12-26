//! FAT12 / FAT16 / FAT32 (cahier des charges §8/§9, first Phase-5 slice).
//! Pure structure parsing through [`DataSource`] — the volume starts at
//! offset 0 of the source handed to [`FatParser::mount`]. Field offsets
//! are the FAT BPB / directory-entry layout (Microsoft's FAT
//! specification); the FAT12/16/32 split is by **cluster count**, not the
//! (advisory) "FSType" string.

#[cfg(test)]
mod tests;

use std::io;
use std::sync::{Arc, Mutex};

use super::{
    path_segments, serial_rows, DirEntry, FileSystem, FileSystemParser, FsInfo, FsProperty,
    MetadataField, NameCompare, RunFileSource, TimeBasis,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

// --- BPB offsets ---------------------------------------------------------
const BPB_BYTES_PER_SECTOR: usize = 11;
const BPB_SECTORS_PER_CLUSTER: usize = 13;
const BPB_RESERVED_SECTORS: usize = 14;
const BPB_NUM_FATS: usize = 16;
const BPB_ROOT_ENTRY_COUNT: usize = 17;
const BPB_TOTAL_SECTORS_16: usize = 19;
const BPB_FAT_SIZE_16: usize = 22;
const BPB_TOTAL_SECTORS_32: usize = 32;
const BPB_FAT_SIZE_32: usize = 36;
const BPB_ROOT_CLUSTER: usize = 44;
// Volume serial number ("Volume ID"), 4 bytes right before the label in
// both layouts (BS_VolID) -- same reason the label offset differs between
// FAT12/16 and FAT32 (the extra `BPB_ROOT_CLUSTER` et al. fields FAT32
// inserts push everything after them 12 bytes later).
const BPB_VOL_ID_1216: usize = 0x27;
const BPB_VOL_ID_32: usize = 0x43;
const BPB_LABEL_1216: usize = 0x2B;
const BPB_LABEL_32: usize = 0x47;

const DIR_ENTRY_SIZE: usize = 32;
const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_HIDDEN: u8 = 0x02;
const ATTR_SYSTEM: u8 = 0x04;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LONG_NAME: u8 = 0x0F;

const DELETED_MARKER: u8 = 0xE5;
const END_OF_DIR: u8 = 0x00;
const KANJI_ESCAPE: u8 = 0x05;

/// Cap on how much of a single directory (its whole cluster chain) we'll
/// read, as a guard against a corrupt chain — 16 MiB is ~500k entries.
const MAX_DIR_BYTES: u64 = 16 * 1024 * 1024;

/// How much of the FAT to pull in at once (see [`FatFs::fat_bytes`]).
const FAT_WINDOW: u64 = 64 * 1024;

/// Alignment for a window's start, so a straddling FAT12 entry (1.5 bytes
/// per entry, so a 2-byte read can cross any boundary) always lands inside
/// the window that was loaded for it.
const FAT_WINDOW_ALIGN: u64 = 512;

/// A deleted **directory** records no size of its own to size a recovery
/// guess from (unlike a deleted file, which still has `logical_size`) —
/// this many clusters, contiguous from the recorded first cluster, is the
/// best-effort guess (§24: "premiers clusters", not a guaranteed full
/// recovery). Small and deliberately so: a generous guess just reads more
/// garbage past whatever the directory's real end was.
const DELETED_DIR_RECOVERY_CLUSTERS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

impl FatKind {
    fn name(self) -> &'static str {
        match self {
            FatKind::Fat12 => "FAT12",
            FatKind::Fat16 => "FAT16",
            FatKind::Fat32 => "FAT32",
        }
    }
    /// A FAT entry value >= this is end-of-chain.
    fn eoc(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FF8,
            FatKind::Fat16 => 0xFFF8,
            FatKind::Fat32 => 0x0FFF_FFF8,
        }
    }
    fn bad(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FF7,
            FatKind::Fat16 => 0xFFF7,
            FatKind::Fat32 => 0x0FFF_FFF7,
        }
    }
}

pub struct FatParser;

impl FileSystemParser for FatParser {
    fn name(&self) -> &'static str {
        "FAT"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Geometry::parse(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let geom = Geometry::parse(source.as_ref())?;
        Ok(Box::new(FatFs {
            source,
            geom,
            fat_window: Mutex::new(None),
        }))
    }
}

/// The parsed BPB geometry — everything needed to locate the FAT, the root
/// directory and the data area.
#[derive(Debug, Clone)]
struct Geometry {
    kind: FatKind,
    bytes_per_sector: u64,
    sectors_per_cluster: u64,
    fat_start: u64,      // byte offset of FAT #0
    fat_size_bytes: u64, // one FAT copy
    num_fats: u64,
    root: RootDir,
    /// FAT12/16 only -- the fixed root directory's own entry capacity
    /// (`None` for FAT32, whose root is an ordinary cluster chain with no
    /// separate capacity of its own).
    root_entry_count: Option<u64>,
    first_data_sector: u64, // in sectors, from volume start
    total_clusters: u64,    // valid cluster numbers are 2 ..= total_clusters + 1
    total_sectors: u64,     // the BPB's own count, incl. the reserved/FAT/root areas
    label: Option<String>,
    /// BS_VolID, verbatim on-disk byte order -- `None` only if the boot
    /// sector read came back short (shouldn't happen, `bs` is already
    /// known to be 512 bytes by the time this is read).
    volume_serial_raw: Option<[u8; 4]>,
}

#[derive(Debug, Clone, Copy)]
enum RootDir {
    /// FAT12/16 fixed area: `(byte_offset, byte_len)`.
    Fixed { offset: u64, len: u64 },
    /// FAT32 cluster chain.
    Cluster(u32),
    /// A *deleted* directory's first cluster: its FAT chain was freed, so
    /// its content is a best-effort contiguous guess
    /// (`DELETED_DIR_RECOVERY_CLUSTERS`), see [`FatFs::entry_runs`].
    Recovered(u32),
}

impl Geometry {
    fn parse(source: &dyn DataSource) -> Result<Geometry, ForensicsError> {
        let bs = source.read_range(0..512).map_err(io_err)?;
        if bs.len() < 512 {
            return Err(fs_err("boot sector too short"));
        }

        let bytes_per_sector = u16le(&bs, BPB_BYTES_PER_SECTOR) as u64;
        let sectors_per_cluster = bs[BPB_SECTORS_PER_CLUSTER] as u64;
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
            || sectors_per_cluster == 0
            || !sectors_per_cluster.is_power_of_two()
        {
            return Err(fs_err("implausible BPB (sector/cluster size)"));
        }

        let reserved_sectors = u16le(&bs, BPB_RESERVED_SECTORS) as u64;
        let num_fats = bs[BPB_NUM_FATS] as u64;
        let root_entry_count = u16le(&bs, BPB_ROOT_ENTRY_COUNT) as u64;
        let fat_size_16 = u16le(&bs, BPB_FAT_SIZE_16) as u64;
        let fat_size_32 = u32le(&bs, BPB_FAT_SIZE_32) as u64;
        let total_sectors_16 = u16le(&bs, BPB_TOTAL_SECTORS_16) as u64;
        let total_sectors_32 = u32le(&bs, BPB_TOTAL_SECTORS_32) as u64;

        if num_fats == 0 || reserved_sectors == 0 {
            return Err(fs_err("implausible BPB (fats/reserved)"));
        }

        let fat_size = if fat_size_16 != 0 {
            fat_size_16
        } else {
            fat_size_32
        };
        let total_sectors = if total_sectors_16 != 0 {
            total_sectors_16
        } else {
            total_sectors_32
        };
        if fat_size == 0 || total_sectors == 0 {
            return Err(fs_err("implausible BPB (fat size / total sectors)"));
        }

        // Microsoft's FAT-type determination.
        let root_dir_sectors =
            (root_entry_count * DIR_ENTRY_SIZE as u64).div_ceil(bytes_per_sector);
        let first_data_sector = reserved_sectors + num_fats * fat_size + root_dir_sectors;
        let data_sectors = total_sectors
            .checked_sub(first_data_sector)
            .ok_or_else(|| fs_err("data area starts past end of volume"))?;
        let count_of_clusters = data_sectors / sectors_per_cluster;

        let kind = if count_of_clusters < 4085 {
            FatKind::Fat12
        } else if count_of_clusters < 65525 {
            FatKind::Fat16
        } else {
            FatKind::Fat32
        };

        // Root-dir counts are exclusive to FAT12/16 (and vice-versa for
        // root_cluster) — a mismatch means this isn't really FAT.
        let root = match kind {
            FatKind::Fat32 => {
                if root_entry_count != 0 {
                    return Err(fs_err("FAT32 with a non-zero root entry count"));
                }
                let rc = u32le(&bs, BPB_ROOT_CLUSTER);
                if rc < 2 {
                    return Err(fs_err("FAT32 root cluster < 2"));
                }
                RootDir::Cluster(rc)
            }
            _ => {
                if root_entry_count == 0 {
                    return Err(fs_err("FAT12/16 with a zero root entry count"));
                }
                RootDir::Fixed {
                    offset: (reserved_sectors + num_fats * fat_size) * bytes_per_sector,
                    len: root_dir_sectors * bytes_per_sector,
                }
            }
        };

        let (label, vol_id_offset) = match kind {
            FatKind::Fat32 => (fat_label(&bs, BPB_LABEL_32), BPB_VOL_ID_32),
            _ => (fat_label(&bs, BPB_LABEL_1216), BPB_VOL_ID_1216),
        };
        let volume_serial_raw = bs
            .get(vol_id_offset..vol_id_offset + 4)
            .map(|s| [s[0], s[1], s[2], s[3]]);

        Ok(Geometry {
            kind,
            bytes_per_sector,
            sectors_per_cluster,
            fat_start: reserved_sectors * bytes_per_sector,
            fat_size_bytes: fat_size * bytes_per_sector,
            num_fats,
            root,
            root_entry_count: (kind != FatKind::Fat32).then_some(root_entry_count),
            first_data_sector,
            total_clusters: count_of_clusters,
            total_sectors,
            label,
            volume_serial_raw,
        })
    }

    fn cluster_bytes(&self) -> u64 {
        self.sectors_per_cluster * self.bytes_per_sector
    }

    /// Byte offset of cluster `n` (n >= 2).
    fn cluster_offset(&self, n: u32) -> u64 {
        (self.first_data_sector + (n as u64 - 2) * self.sectors_per_cluster) * self.bytes_per_sector
    }

    fn is_valid_cluster(&self, n: u32) -> bool {
        n >= 2 && (n as u64) < self.total_clusters + 2
    }
}

/// A slice of FAT #0 held in memory. Walking a cluster chain reads FAT
/// entries that are mostly adjacent, so one window covers a long run of a
/// chain; without it every entry would be a 2–4 byte read back through the
/// source — EWF decompression, or a round trip to the privileged helper for
/// a physical device.
struct FatWindow {
    /// Offset of `data[0]` from the start of FAT #0.
    start: u64,
    data: Vec<u8>,
}

pub struct FatFs {
    source: Arc<dyn DataSource>,
    geom: Geometry,
    /// The one cached FAT window. Deliberately not the whole FAT: a large
    /// FAT32 volume's FAT runs to hundreds of megabytes.
    fat_window: Mutex<Option<FatWindow>>,
}

impl FatFs {
    fn read(&self, offset: u64, len: u64) -> Result<Vec<u8>, ForensicsError> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| fs_err("read range overflows"))?;
        let data = self.source.read_range(offset..end).map_err(io_err)?;
        if data.len() as u64 != len {
            return Err(fs_err("short read"));
        }
        Ok(data)
    }

    /// `len` (≤ 4) bytes at `rel` bytes into FAT #0, served from the cached
    /// window and reloading it when the range falls outside. Aligning the
    /// window start keeps a straddling FAT12 entry inside the window.
    fn fat_bytes(&self, rel: u64, len: usize) -> Result<[u8; 4], ForensicsError> {
        let g = &self.geom;
        if rel.saturating_add(len as u64) > g.fat_size_bytes {
            return Err(fs_err("FAT entry past the end of the FAT"));
        }
        let mut guard = self
            .fat_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let hit = guard
            .as_ref()
            .is_some_and(|w| rel >= w.start && rel + len as u64 <= w.start + w.data.len() as u64);
        if !hit {
            let start = rel - rel % FAT_WINDOW_ALIGN;
            let end = start.saturating_add(FAT_WINDOW).min(g.fat_size_bytes);
            let data = self.read(g.fat_start + start, end - start)?;
            *guard = Some(FatWindow { start, data });
        }
        let Some(w) = guard.as_ref() else {
            return Err(fs_err("FAT window unavailable"));
        };
        let at = (rel - w.start) as usize;
        let slice = w
            .data
            .get(at..at + len)
            .ok_or_else(|| fs_err("FAT entry outside the loaded window"))?;
        let mut out = [0u8; 4];
        out[..len].copy_from_slice(slice);
        Ok(out)
    }

    /// Reads FAT entry for `cluster` from FAT #0.
    fn fat_entry(&self, cluster: u32) -> Result<u32, ForensicsError> {
        match self.geom.kind {
            FatKind::Fat12 => {
                let b = self.fat_bytes(cluster as u64 + cluster as u64 / 2, 2)?;
                let raw = u16::from_le_bytes([b[0], b[1]]);
                Ok(if cluster & 1 == 0 {
                    (raw & 0x0FFF) as u32
                } else {
                    (raw >> 4) as u32
                })
            }
            FatKind::Fat16 => {
                let b = self.fat_bytes(cluster as u64 * 2, 2)?;
                Ok(u16::from_le_bytes([b[0], b[1]]) as u32)
            }
            FatKind::Fat32 => {
                let b = self.fat_bytes(cluster as u64 * 4, 4)?;
                Ok(u32::from_le_bytes(b) & 0x0FFF_FFFF)
            }
        }
    }

    /// Byte-for-byte comparison of FAT copy 0 against copy 1 (§8's
    /// "Propriétés FS") -- `None` when there's only one copy to begin
    /// with. Forensically useful: the copies drifting apart is a classic
    /// sign of an interrupted write or partial corruption, and X-Ways
    /// reports the same "FAT1 = FAT2!" fact. Reads both copies whole
    /// rather than through the windowed cache above (which only ever
    /// tracks one FAT's worth of offsets) -- a one-shot, user-triggered
    /// comparison, not a hot path.
    fn fats_identical(&self) -> Result<Option<bool>, ForensicsError> {
        if self.geom.num_fats < 2 {
            return Ok(None);
        }
        let a = self.read(self.geom.fat_start, self.geom.fat_size_bytes)?;
        let b = self.read(
            self.geom.fat_start + self.geom.fat_size_bytes,
            self.geom.fat_size_bytes,
        )?;
        Ok(Some(a == b))
    }

    /// The "clean shutdown" / "no I/O error" flags FAT16 and FAT32 store in
    /// FAT[1]'s own reserved entry (bits 15/14 on FAT16, 27/26 on FAT32) --
    /// `(None, None)` for FAT12, which has no room for them (only 12 bits
    /// per entry, nothing spare to flag anything in).
    fn dirty_flags(&self) -> Result<(Option<bool>, Option<bool>), ForensicsError> {
        let (clean_bit, error_bit) = match self.geom.kind {
            FatKind::Fat12 => return Ok((None, None)),
            FatKind::Fat16 => (0x8000, 0x4000),
            FatKind::Fat32 => (0x0800_0000, 0x0400_0000),
        };
        let entry = self.fat_entry(1)?;
        Ok((Some(entry & clean_bit != 0), Some(entry & error_bit != 0)))
    }

    /// Follows a cluster chain from `first`, stopping at end-of-chain, a
    /// bad/invalid cluster, or a loop (`seen.insert` alone already bounds
    /// this to the volume's total cluster count, so a loop can never spin
    /// forever even uncapped). `cap`, when given, additionally stops
    /// (returning what it has) once that many clusters are collected --
    /// pass `Some` for directory data (`MAX_DIR_BYTES` guards a corrupt
    /// directory from ballooning past a sane size) and `None` for a
    /// regular file's own content, which has no such bound: a legitimate
    /// file bigger than `MAX_DIR_BYTES` must still read in full.
    fn cluster_chain(&self, first: u32, cap: Option<usize>) -> Result<Vec<u32>, ForensicsError> {
        let mut chain = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut cur = first;
        let cap = cap.unwrap_or(usize::MAX);
        while self.geom.is_valid_cluster(cur) && seen.insert(cur) && chain.len() < cap {
            chain.push(cur);
            let next = self.fat_entry(cur)?;
            if next >= self.geom.kind.eoc() || next == self.geom.kind.bad() || next < 2 {
                break;
            }
            cur = next;
        }
        Ok(chain)
    }

    /// A directory's own byte runs from its location -- also the only way
    /// to reach the root's bytes, which have no entry in any parent (a
    /// fixed area on FAT12/16, an ordinary cluster chain on FAT32).
    fn dir_runs(&self, loc: RootDir) -> Result<Vec<(u64, u64)>, ForensicsError> {
        Ok(match loc {
            RootDir::Fixed { offset, len } => vec![(offset, len)],
            RootDir::Cluster(first) => {
                let cap = (MAX_DIR_BYTES / self.geom.cluster_bytes().max(1)) as usize + 1;
                self.cluster_runs(&self.cluster_chain(first, Some(cap))?)
            }
            RootDir::Recovered(first) => {
                let clusters: Vec<u32> = (0..DELETED_DIR_RECOVERY_CLUSTERS)
                    .filter_map(|i| first.checked_add(i))
                    .filter(|&c| self.geom.is_valid_cluster(c))
                    .collect();
                self.cluster_runs(&clusters)
            }
        })
    }

    /// Coalesces a cluster chain into contiguous `(parent_offset, len)`
    /// runs over the volume's own bytes — shared by every reader that
    /// reassembles an entry's content from its chain (a directory's own
    /// table, or a file's).
    fn cluster_runs(&self, clusters: &[u32]) -> Vec<(u64, u64)> {
        let cluster_bytes = self.geom.cluster_bytes();
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for &c in clusters {
            let off = self.geom.cluster_offset(c);
            match runs.last_mut() {
                Some((last_off, last_len)) if *last_off + *last_len == off => {
                    *last_len += cluster_bytes;
                }
                _ => runs.push((off, cluster_bytes)),
            }
        }
        runs
    }

    /// Concatenates the bytes backing `runs`, capped at `MAX_DIR_BYTES` (a
    /// guard against a corrupt/looping chain) — shared by every directory-
    /// bytes reader in this module.
    fn read_runs(&self, runs: &[(u64, u64)]) -> Result<Vec<u8>, ForensicsError> {
        let mut out = Vec::new();
        for &(off, len) in runs {
            out.extend_from_slice(&self.read(off, len)?);
            if out.len() as u64 >= MAX_DIR_BYTES {
                break;
            }
        }
        Ok(out)
    }

    /// Resolves `path` to its own directory entry — file or directory,
    /// live or deleted — by looking it up in its **parent's** raw listing.
    /// Unlike [`resolve_dir`](Self::resolve_dir), the entry itself doesn't
    /// need to still be traversable (a deleted directory can't be "cd"ed
    /// into, but its own entry — name, attributes, first cluster — is
    /// still right there in its parent).
    ///
    /// Several entries can share a name (deleted ones especially -- see
    /// `FileSystem::open_entry`): `address`, when given, picks the one
    /// whose own record sits there, else the first name match wins.
    fn find_entry(&self, path: &str, address: Option<&str>) -> Result<RawEntry, ForensicsError> {
        if let Some(entry) = address.and_then(|a| self.entry_at_address(a)) {
            return Ok(entry);
        }
        let segments = path_segments(path);
        let (name, parent) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let runs = self.dir_runs(self.resolve_dir(parent)?.loc)?;
        let mut matches: Vec<RawEntry> = parse_entries(&self.read_runs(&runs)?)
            .into_iter()
            .filter(|e| self.name_compare().eq(&e.name, name))
            .collect();
        if let Some(address) = address {
            if let Some(pos) = matches
                .iter()
                .position(|e| slot_address(&runs, e.slot) == address)
            {
                return Ok(matches.swap_remove(pos));
            }
        }
        if matches.is_empty() {
            return Err(fs_err(format!("no such entry: {name}")));
        }
        Ok(matches.swap_remove(0))
    }

    /// The byte run-list backing `entry`'s own content: its full cluster
    /// chain for a live entry, or a best-effort contiguous guess from its
    /// first cluster for a deleted one (§24 — a deleted entry's real chain
    /// is normally freed back to the allocator and gone). `min_clusters`
    /// only matters for that guess, since a live entry's own chain is
    /// walked in full regardless of it.
    fn entry_runs(
        &self,
        entry: &RawEntry,
        min_clusters: u64,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let clusters: Vec<u32> = if entry.deleted {
            // `checked_add` rather than `first + count`: both come from a
            // half-overwritten directory entry, so either can be garbage
            // large enough to overflow the cluster number.
            let count = min_clusters.min(u32::MAX as u64) as u32;
            (0..count)
                .filter_map(|i| entry.first_cluster.checked_add(i))
                .filter(|&c| self.geom.is_valid_cluster(c))
                .collect()
        } else if entry.first_cluster >= 2 && self.geom.is_valid_cluster(entry.first_cluster) {
            // Only a directory's own content is capped at `MAX_DIR_BYTES`
            // (opened raw, e.g. for the hex view or `read_dir_raw` -- see
            // `cluster_chain`'s own doc comment); a regular file has no
            // such bound and must read its full chain regardless of size.
            let cap = entry
                .is_dir
                .then(|| (MAX_DIR_BYTES / self.geom.cluster_bytes().max(1)) as usize + 1);
            self.cluster_chain(entry.first_cluster, cap)?
        } else {
            Vec::new()
        };
        Ok(self.cluster_runs(&clusters))
    }

    /// Resolves `path` to the directory it names: where its data lives,
    /// plus its own entry address and its parent's (what its `.`/`..`
    /// records designate). `[]` → the root.
    fn resolve_dir(&self, segments: &[&str]) -> Result<ResolvedDir, ForensicsError> {
        let mut dir = ResolvedDir {
            loc: self.geom.root,
            address: ROOT_ADDRESS.to_string(),
            parent_address: None,
            deleted: false,
        };
        for seg in segments {
            let runs = self.dir_runs(dir.loc)?;
            let data = self.read_runs(&runs)?;
            let entries = parse_entries(&data);
            // A live directory of that name wins; only when there is none
            // is a *deleted* one entered (its contents recovered
            // best-effort, and only while they still look like a directory
            // -- see `recovered_dir_is_intact`).
            let matches = |e: &&RawEntry| e.is_dir && self.name_compare().eq(&e.name, seg);
            let entry = entries
                .iter()
                .filter(matches)
                .find(|e| !e.deleted)
                .or_else(|| entries.iter().filter(matches).find(|e| e.deleted))
                .ok_or_else(|| fs_err(format!("no such directory: {seg}")))?;
            if !self.geom.is_valid_cluster(entry.first_cluster) {
                return Err(fs_err(format!(
                    "directory {seg} has no valid start cluster"
                )));
            }
            let deleted = dir.deleted || entry.deleted;
            if entry.deleted && !self.recovered_dir_is_intact(entry.first_cluster) {
                return Err(fs_err(format!(
                    "deleted directory {seg}: its content has been overwritten"
                )));
            }
            let address = slot_address(&runs, entry.slot);
            dir = ResolvedDir {
                loc: if entry.deleted {
                    RootDir::Recovered(entry.first_cluster)
                } else {
                    RootDir::Cluster(entry.first_cluster)
                },
                parent_address: Some(std::mem::replace(&mut dir.address, address.clone())),
                address,
                deleted,
            };
        }
        Ok(dir)
    }

    /// Whether a deleted directory's first cluster still starts like one: a
    /// `.` record (attribute directory) whose own start cluster is that very
    /// cluster. Its FAT chain is freed on deletion, so the cluster may since
    /// have been reused by anything -- without this a recovered "directory"
    /// would list garbage.
    fn recovered_dir_is_intact(&self, first_cluster: u32) -> bool {
        let Ok(head) = self.read(self.geom.cluster_offset(first_cluster), 32) else {
            return false;
        };
        let start = ((u16::from_le_bytes([head[20], head[21]]) as u32) << 16)
            | u16::from_le_bytes([head[26], head[27]]) as u32;
        head[0] == b'.'
            && head[1..11].iter().all(|&b| b == b' ')
            && head[11] & ATTR_DIRECTORY != 0
            && start == first_cluster
    }

    /// The directory record at a `fat:<hex>` address (the absolute byte
    /// offset of its 32-byte short record), read straight off the volume --
    /// an entry's true identity, independent of any path (so deleted or
    /// homonymous entries, and everything under a deleted directory, open
    /// exactly). `None` for a non-hex address (`fat:root`, virtual files) or
    /// an offset that doesn't hold a plain record. The long name is not
    /// reassembled: the short name stands in.
    fn entry_at_address(&self, address: &str) -> Option<RawEntry> {
        let offset = u64::from_str_radix(address.strip_prefix("fat:")?, 16).ok()?;
        if !offset.is_multiple_of(DIR_ENTRY_SIZE as u64) {
            return None;
        }
        let record = self.read(offset, DIR_ENTRY_SIZE as u64).ok()?;
        if record[0] == END_OF_DIR
            || record[11] == ATTR_LONG_NAME
            || record[11] & ATTR_VOLUME_ID != 0
        {
            return None;
        }
        parse_entries(&record).into_iter().next()
    }

    fn to_dir_entry(&self, raw: RawEntry, address: String) -> DirEntry {
        let clusters_used = if raw.is_dir || raw.first_cluster == 0 {
            // Directories: count the chain; a size-0 or start-0 file: none.
            if raw.first_cluster >= 2 && self.geom.is_valid_cluster(raw.first_cluster) {
                let cap = (MAX_DIR_BYTES / self.geom.cluster_bytes().max(1)) as usize + 1;
                self.cluster_chain(raw.first_cluster, Some(cap))
                    .map(|c| c.len() as u64)
                    .unwrap_or(0)
            } else {
                0
            }
        } else {
            raw.logical_size.div_ceil(self.geom.cluster_bytes())
        };
        let filesystem_metadata = fat_metadata_fields(&raw);
        DirEntry {
            time_basis: None,
            children: None,
            name: raw.name,
            is_dir: raw.is_dir,
            logical_size: raw.logical_size,
            physical_size: clusters_used * self.geom.cluster_bytes(),
            created: raw.created,
            modified: raw.modified,
            accessed: raw.accessed,
            attributes: attr_names(raw.attributes),
            node_id: raw.first_cluster as u64,
            clusters_used,
            deleted: raw.deleted,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata,
            extended_attributes: Vec::new(),
            address,
        }
    }

    /// Every free (`entry == 0`) cluster, in ascending order -- the actual
    /// run-list behind the "Free space" virtual file below. Kept separate
    /// from `info()`'s own free-cluster *count* (same scan, same
    /// best-effort short-circuit on a read failure) rather than sharing
    /// one implementation: `info()` runs far more often and has no use for
    /// the list itself, so making it always collect one -- potentially
    /// millions of `u32`s on a large FAT32 -- would cost real memory for
    /// no benefit there.
    fn free_cluster_list(&self) -> Vec<u32> {
        let mut free = Vec::new();
        for c in 2..(self.geom.total_clusters + 2) {
            let Ok(entry) = self.fat_entry(c as u32) else {
                break;
            };
            if entry == 0 {
                free.push(c as u32);
            }
        }
        free
    }

    /// The "virtual files for analysis" X-Ways shows at a volume's root
    /// (§9) -- the boot sector (VBR, one sector at offset 0), each FAT
    /// copy, and every free cluster concatenated into one pseudo-file --
    /// so they're as searchable/hashable/exportable as any real file, the
    /// same way a directory already reads like a plain file (§9). Not real
    /// directory entries: never touched by `read_dir_raw`
    /// (which only ever shows what a real directory's own bytes encode),
    /// and skipped by the left tree's own folder-only filter (`is_dir` is
    /// always `false` here). X-Ways groups these at the *bottom* of the
    /// listing, sorted separately from ordinary files -- `read_dir`'s own
    /// sort (below) follows the same rule.
    fn virtual_root_entries(&self) -> Result<Vec<DirEntry>, ForensicsError> {
        let g = &self.geom;
        let mut out: Vec<DirEntry> = vec![DirEntry {
            time_basis: None,
            children: None,
            address: virtual_address("Boot sector"),
            name: "Boot sector".to_string(),
            is_dir: false,
            logical_size: g.bytes_per_sector,
            physical_size: g.bytes_per_sector,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: true,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
        }];
        out.extend((1..=g.num_fats).map(|n| DirEntry {
            time_basis: None,
            children: None,
            address: virtual_address(&format!("FAT {n}")),
            name: format!("FAT {n}"),
            is_dir: false,
            logical_size: g.fat_size_bytes,
            physical_size: g.fat_size_bytes,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: true,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
        }));
        // Reuses `info()`'s own free-byte count rather than summing
        // `free_cluster_list()` here too -- same number either way (every
        // free cluster contributes exactly one `cluster_bytes` regardless
        // of how the runs end up coalesced), and `info()` is already
        // cached client-side (`staleTime: Infinity`) for this exact volume.
        let free_bytes = self.info()?.free_bytes;
        out.push(DirEntry {
            time_basis: None,
            children: None,
            address: virtual_address("Free space"),
            name: "Free space".to_string(),
            is_dir: false,
            logical_size: free_bytes,
            physical_size: free_bytes,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: true,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
        });
        Ok(out)
    }

    /// Opens a virtual root file by name (`"Boot sector"`, `"FAT 1"`.."FAT
    /// N"", `"Free space"`) -- `Ok(None)` if `name` doesn't match one, so
    /// the caller falls through to the normal (real, on-disk) entry
    /// lookup.
    fn open_virtual_root_file(
        &self,
        name: &str,
    ) -> Result<Option<Box<dyn DataSource>>, ForensicsError> {
        let g = &self.geom;
        if name == "Boot sector" {
            return Ok(Some(Box::new(RunFileSource::new(
                Arc::clone(&self.source),
                vec![(0, g.bytes_per_sector)],
                g.bytes_per_sector,
                name.to_string(),
                None,
                None,
                None,
            ))));
        }
        if let Some(n) = name
            .strip_prefix("FAT ")
            .and_then(|s| s.parse::<u64>().ok())
        {
            if n >= 1 && n <= g.num_fats {
                let offset = g.fat_start + (n - 1) * g.fat_size_bytes;
                return Ok(Some(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    vec![(offset, g.fat_size_bytes)],
                    g.fat_size_bytes,
                    name.to_string(),
                    None,
                    None,
                    None,
                ))));
            }
            return Ok(None);
        }
        if name == "Free space" {
            let runs = self.cluster_runs(&self.free_cluster_list());
            let size = runs.iter().map(|(_, len)| len).sum();
            return Ok(Some(Box::new(RunFileSource::new(
                Arc::clone(&self.source),
                runs,
                size,
                name.to_string(),
                None,
                None,
                None,
            ))));
        }
        Ok(None)
    }
}

impl FileSystem for FatFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["read-only", "hidden", "system", "archive", "directory"]
    }

    /// FAT matches names case-insensitively: a short name is stored
    /// upper-cased outright, and a long one is case-preserving but never
    /// case-significant.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Insensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let g = &self.geom;
        let cluster_size = g.cluster_bytes();
        // Free-cluster count, read through the FAT window rather than
        // allocating a whole FAT copy (a large FAT32's runs to hundreds of
        // megabytes). A FAT too short for the cluster count is a damaged
        // volume, not a reason to refuse the whole listing (§22): stop
        // counting there and report what was reachable.
        let mut free = 0u64;
        for c in 2..(g.total_clusters + 2) {
            let Ok(entry) = self.fat_entry(c as u32) else {
                break;
            };
            if entry == 0 {
                free += 1;
            }
        }
        let total = g.total_clusters * cluster_size;
        let free_bytes = free * cluster_size;
        // Best-effort, like the free-cluster count above: a read failure
        // here (truncated/damaged image) degrades to "unknown" for these
        // fields alone rather than failing the whole "Propriétés FS" view.
        let fats_identical = self.fats_identical().unwrap_or(None);
        let (clean_shutdown, io_error_free) = self.dirty_flags().unwrap_or((None, None));
        let used_bytes = total.saturating_sub(free_bytes);
        let mut properties = vec![
            FsProperty::byte_count("totalBytes", g.total_sectors * g.bytes_per_sector),
            FsProperty::number("sectorCount", g.total_sectors),
            FsProperty::number("usableSectors", g.total_clusters * g.sectors_per_cluster),
            FsProperty::number("firstDataSector", g.first_data_sector),
            FsProperty::bytes("usedBytes", used_bytes),
            FsProperty::bytes("freeBytes", free_bytes),
            FsProperty::bytes("clusterSize", cluster_size),
            FsProperty::bytes("bytesPerSector", g.bytes_per_sector),
            FsProperty::number("sectorsPerCluster", g.sectors_per_cluster),
            FsProperty::number("numFats", g.num_fats),
            FsProperty::maybe_flag("fatsIdentical", fats_identical),
            FsProperty::bytes("fatSizeBytes", g.fat_size_bytes),
            FsProperty::number("totalClusters", g.total_clusters),
            FsProperty::ratio("freeClusters", free, g.total_clusters),
            match g.root_entry_count {
                Some(n) => FsProperty::number("rootEntryCount", n),
                None => FsProperty::not_applicable("rootEntryCount"),
            },
            FsProperty::maybe_flag("cleanShutdown", clean_shutdown),
            FsProperty::maybe_flag("ioErrorFree", io_error_free),
        ];
        properties.extend(serial_rows(g.volume_serial_raw));
        Ok(FsInfo {
            time_basis: TimeBasis::Local,
            fs_type: g.kind.name().to_string(),
            label: g.label.clone(),
            total_bytes: total,
            used_bytes,
            free_bytes,
            properties,
            // FAT records no creation date for the volume itself.
            created: None,
        })
    }

    fn root_address(&self) -> String {
        ROOT_ADDRESS.to_string()
    }

    fn deleted_dir_is_intact(&self, address: &str) -> bool {
        self.entry_at_address(address)
            .is_some_and(|e| e.is_dir && self.recovered_dir_is_intact(e.first_cluster))
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let segments = path_segments(path);
        let dir = self.resolve_dir(&segments)?;
        let runs = self.dir_runs(dir.loc)?;
        let data = self.read_runs(&runs)?;
        // `.`/`..` are kept (unlike a volume-label entry) -- they only
        // ever occur in a subdirectory's own raw bytes to begin with (the
        // root has none), so this already shows them exactly "si
        // pertinent": present under a subdirectory, absent at the root.
        // Their `address` is the directory each one *designates* (this
        // one, its parent), not their own record's -- see
        // `DirEntry::address`.
        let mut out: Vec<DirEntry> = parse_entries(&data)
            .into_iter()
            .filter(|e| e.attributes & ATTR_VOLUME_ID == 0)
            .map(|e| {
                let address = match (e.is_dir && !e.deleted, e.name.as_str()) {
                    (true, ".") => dir.address.clone(),
                    (true, "..") => dir
                        .parent_address
                        .clone()
                        .unwrap_or_else(|| slot_address(&runs, e.slot)),
                    _ => slot_address(&runs, e.slot),
                };
                let mut entry = self.to_dir_entry(e, address);
                // Whatever sits under a deleted directory is unreachable
                // now, whatever its own record still says.
                entry.deleted |= dir.deleted;
                entry
            })
            .collect();
        if segments.is_empty() {
            out.extend(self.virtual_root_entries()?);
        }
        // Directories first, then case-insensitive by name -- the
        // conventional file-browser order, same as `DirectoryBrowser` --
        // except the virtual root files (if any), always last regardless
        // of name, matching X-Ways' own "always grouped at the bottom".
        out.sort_by(|a, b| {
            a.virtual_file
                .cmp(&b.virtual_file)
                .then_with(|| super::dot_rank(&a.name).cmp(&super::dot_rank(&b.name)))
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(out)
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        match path_segments(path).as_slice() {
            // The root, opened as a file like any directory (§9) -- e.g. a
            // ".." one level down. No entry of its own, so no timestamps.
            [] => {
                let runs = self.dir_runs(self.geom.root)?;
                let size = runs.iter().map(|(_, len)| len).sum();
                return Ok(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    runs,
                    size,
                    "/".to_string(),
                    None,
                    None,
                    None,
                )));
            }
            // A real entry's address rules out a virtual file of the same
            // name (a genuine "Boot sector" file at the root, say).
            [name] if address.is_none_or(|a| a.starts_with(VIRTUAL_ADDRESS_PREFIX)) => {
                if let Some(source) = self.open_virtual_root_file(name)? {
                    return Ok(source);
                }
            }
            _ => {}
        }
        let entry = self.find_entry(path, address)?;

        // A directory has no `logical_size` of its own (FAT never records
        // one) — its "file" content is its own raw entry table, sized by
        // however many clusters actually back it. A live directory's full
        // chain is walked regardless of the cluster hint passed here; a
        // deleted one only gets `DELETED_DIR_RECOVERY_CLUSTERS`' worth,
        // since there's no recorded size to size a bigger guess from.
        let (runs, size) = if entry.is_dir {
            let runs = self.entry_runs(&entry, DELETED_DIR_RECOVERY_CLUSTERS as u64)?;
            let size = runs.iter().map(|(_, len)| len).sum();
            (runs, size)
        } else {
            let cluster_bytes = self.geom.cluster_bytes();
            let clusters_needed = entry.logical_size.div_ceil(cluster_bytes.max(1)).max(1);
            (
                self.entry_runs(&entry, clusters_needed)?,
                entry.logical_size,
            )
        };

        Ok(Box::new(RunFileSource::new(
            Arc::clone(&self.source),
            runs,
            size,
            entry.name,
            entry.created,
            entry.modified,
            entry.accessed,
        )))
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        let runs = if path_segments(path).is_empty() {
            self.dir_runs(self.geom.root)?
        } else {
            let entry = self.find_entry(path, address)?;
            if !entry.is_dir {
                return Err(fs_err(format!("{path} is not a directory")));
            }
            self.entry_runs(&entry, DELETED_DIR_RECOVERY_CLUSTERS as u64)?
        };
        let data = self.read_runs(&runs)?;
        // Unfiltered, unlike `read_dir`: every record these raw bytes
        // actually encode -- `.`/`..`, a stray volume-label record, a
        // deleted entry -- since the point is to show exactly what's
        // there, the same way opening this directory as a "file" shows
        // its exact bytes in hex (§9).
        // Each record's own address here, `.`/`..` included -- a raw view.
        Ok(parse_entries(&data)
            .into_iter()
            .map(|e| {
                let address = slot_address(&runs, e.slot);
                self.to_dir_entry(e, address)
            })
            .collect())
    }
}

/// `RawEntry` address format (`DirEntry::address`): the absolute byte
/// offset, within the volume, of the entry's own 32-byte short record --
/// unique even for two deleted entries shown under the same `_XXXX.EXT`
/// name, and fixed on read-only evidence.
const ROOT_ADDRESS: &str = "fat:root";
const VIRTUAL_ADDRESS_PREFIX: &str = "fat:virtual:";

fn virtual_address(name: &str) -> String {
    format!("{VIRTUAL_ADDRESS_PREFIX}{name}")
}

/// Maps a record's offset within a directory's concatenated data back
/// through the runs that data was read from.
fn slot_address(runs: &[(u64, u64)], slot: usize) -> String {
    let mut logical = slot as u64;
    for &(offset, len) in runs {
        if logical < len {
            return format!("fat:{:x}", offset + logical);
        }
        logical -= len;
    }
    // Unreachable for data actually read from `runs`; still distinct.
    format!("fat:slot:{slot}")
}

/// A resolved directory: where its data lives, its own entry address, and
/// its parent's (`None` for the root).
struct ResolvedDir {
    loc: RootDir,
    address: String,
    parent_address: Option<String>,
    /// This directory, or one of its ancestors, is deleted.
    deleted: bool,
}

// --- directory entry parsing ------------------------------------------------

struct RawEntry {
    /// Byte offset of this entry's own (short, 8.3) 32-byte record within
    /// its directory's concatenated data -- turned into a volume-absolute
    /// address by `slot_address`.
    slot: usize,
    name: String,
    /// The entry's own 8.3 short name, always computed (unlike `name`,
    /// which prefers the reassembled long name for a live entry) -- shown
    /// in "Métadonnées" even when it differs from `name`, since a deleted
    /// long-name entry, or one created by a tool that never wrote LFN
    /// records at all, only ever had this name to begin with.
    short_name: String,
    is_dir: bool,
    attributes: u8,
    /// `DIR_NTRes` -- Windows NT's own bits recording whether the base
    /// name and/or extension of `short_name` were originally lowercase
    /// (a short name is otherwise always stored upper-cased on disk; this
    /// is how a tool avoids writing a whole LFN record set just to
    /// preserve e.g. "readme.txt" instead of "README.TXT").
    nt_res: u8,
    /// `DIR_CrtTimeTenth` -- hundredths of a second (0-199) on top of
    /// `created`'s own 2-second FAT granularity.
    create_time_tenth: u8,
    first_cluster: u32,
    logical_size: u64,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    deleted: bool,
}

/// Parses a directory's raw bytes into entries, reassembling long
/// filenames. Stops at the first `0x00` entry (end of directory). For a
/// deleted entry, tries to reassemble any preceding LFN-shaped entries
/// (still shaped as LFN even when their first byte is `0xE5`).
fn parse_entries(data: &[u8]) -> Vec<RawEntry> {
    let mut out = Vec::new();
    let mut lfn: Vec<(u8, [u16; 13])> = Vec::new(); // (seq, chars) newest-first

    for (i, chunk) in data.chunks_exact(DIR_ENTRY_SIZE).enumerate() {
        let first = chunk[0];
        if first == END_OF_DIR {
            break;
        }
        let attr = chunk[11];

        if attr == ATTR_LONG_NAME {
            let seq = chunk[0];
            let mut chars = [0u16; 13];
            for (i, pos) in [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
                .into_iter()
                .enumerate()
            {
                chars[i] = u16::from_le_bytes([chunk[pos], chunk[pos + 1]]);
            }
            lfn.push((seq, chars));
            continue;
        }

        let deleted = first == DELETED_MARKER;
        let long_name = assemble_lfn(&lfn);
        lfn.clear();

        let entry_short_name = short_name(chunk, deleted);
        // For a live entry, prefer the reassembled long name. For a
        // deleted entry the LFN linkage (and its first char) is
        // unreliable, so fall back to the 8.3 short name — predictable,
        // even if the first character is lost.
        let name = match &long_name {
            Some(n) if !deleted => n.clone(),
            _ => entry_short_name.clone(),
        };

        let first_cluster = ((u16::from_le_bytes([chunk[20], chunk[21]]) as u32) << 16)
            | u16::from_le_bytes([chunk[26], chunk[27]]) as u32;

        out.push(RawEntry {
            slot: i * DIR_ENTRY_SIZE,
            name,
            short_name: entry_short_name,
            is_dir: attr & ATTR_DIRECTORY != 0,
            attributes: attr,
            nt_res: chunk[12],
            create_time_tenth: chunk[13],
            first_cluster,
            logical_size: u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]) as u64,
            created: fat_datetime(
                u16::from_le_bytes([chunk[16], chunk[17]]),
                u16::from_le_bytes([chunk[14], chunk[15]]),
            ),
            modified: fat_datetime(
                u16::from_le_bytes([chunk[24], chunk[25]]),
                u16::from_le_bytes([chunk[22], chunk[23]]),
            ),
            accessed: fat_datetime(u16::from_le_bytes([chunk[18], chunk[19]]), 0),
            deleted,
        });
    }
    out
}

/// Reassembles LFN chunks (collected newest-first). `None` if the set
/// doesn't form a complete 1..n run.
fn assemble_lfn(chunks: &[(u8, [u16; 13])]) -> Option<String> {
    if chunks.is_empty() {
        return None;
    }
    // Sort by ordinal (low 5 bits), ascending.
    let mut ordered: Vec<&(u8, [u16; 13])> = chunks.iter().collect();
    ordered.sort_by_key(|(seq, _)| seq & 0x1F);
    let mut units: Vec<u16> = Vec::new();
    for (i, (seq, chars)) in ordered.iter().enumerate() {
        if (seq & 0x1F) as usize != i + 1 {
            return None; // gap in the sequence
        }
        units.extend_from_slice(chars);
    }
    // Trim at the NUL/0xFFFF padding.
    let end = units
        .iter()
        .position(|&u| u == 0x0000 || u == 0xFFFF)
        .unwrap_or(units.len());
    let name = String::from_utf16_lossy(&units[..end]);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// The classic 8.3 short name. For a deleted entry the first byte is
/// `0xE5` (the real char is lost) — shown as `_`.
fn short_name(chunk: &[u8], deleted: bool) -> String {
    let mut raw = [0u8; 11];
    raw.copy_from_slice(&chunk[..11]);
    if deleted {
        raw[0] = b'_';
    } else if raw[0] == KANJI_ESCAPE {
        raw[0] = DELETED_MARKER;
    }
    let base = String::from_utf8_lossy(&raw[..8]).trim_end().to_string();
    let ext = String::from_utf8_lossy(&raw[8..11]).trim_end().to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

const NT_RES_LOWERCASE_BASE: u8 = 0x08;
const NT_RES_LOWERCASE_EXT: u8 = 0x10;

/// The "Métadonnées" tab's rows beyond the common fields (§9): the short
/// 8.3 name (shown even when `DirEntry::name` is the reassembled long
/// name -- a deleted long-name entry, or one written by a tool that never
/// wrote LFN records at all, only ever had this name), `DIR_NTRes`'s own
/// case-preservation bits, and `DIR_CrtTimeTenth`'s sub-second remainder
/// on top of `created`'s 2-second FAT granularity.
fn fat_metadata_fields(raw: &RawEntry) -> Vec<MetadataField> {
    let mut fields = vec![MetadataField::new(
        "Short name (8.3)",
        raw.short_name.clone(),
    )];
    let lower_base = raw.nt_res & NT_RES_LOWERCASE_BASE != 0;
    let lower_ext = raw.nt_res & NT_RES_LOWERCASE_EXT != 0;
    if lower_base || lower_ext {
        let what = match (lower_base, lower_ext) {
            (true, true) => "base name and extension",
            (true, false) => "base name",
            _ => "extension",
        };
        fields.push(MetadataField::new(
            "Short name case (NTRes)",
            format!("{what} stored lowercase"),
        ));
    }
    if raw.created.is_some() && raw.create_time_tenth != 0 {
        fields.push(MetadataField::new(
            "Created, sub-second remainder",
            format!("+{} ms", raw.create_time_tenth as u32 * 10),
        ));
    }
    fields
}

/// FAT date word + time word → `"YYYY-MM-DD HH:MM:SS"`. `None` for a zero
/// or obviously invalid date.
pub(super) fn fat_datetime(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    let day = date & 0x1F;
    let month = (date >> 5) & 0x0F;
    let year = 1980 + (date >> 9);
    if !(1..=31).contains(&day) || !(1..=12).contains(&month) {
        return None;
    }
    let sec = (time & 0x1F) * 2;
    let min = (time >> 5) & 0x3F;
    let hour = (time >> 11) & 0x1F;
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}"
    ))
}

fn attr_names(attr: u8) -> Vec<&'static str> {
    let mut v = Vec::new();
    if attr & ATTR_READ_ONLY != 0 {
        v.push("read-only");
    }
    if attr & ATTR_HIDDEN != 0 {
        v.push("hidden");
    }
    if attr & ATTR_SYSTEM != 0 {
        v.push("system");
    }
    if attr & ATTR_ARCHIVE != 0 {
        v.push("archive");
    }
    if attr & ATTR_DIRECTORY != 0 {
        v.push("directory");
    }
    v
}

/// 11-byte space-padded BPB label field — printable ASCII only, `None` for
/// unset / `"NO NAME"` / blank (same rules as `partition::parse_fat_label`).
fn fat_label(sector: &[u8], offset: usize) -> Option<String> {
    let raw = sector.get(offset..offset + 11)?;
    if raw.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return None;
    }
    let label = std::str::from_utf8(raw).ok()?.trim_end();
    if label.is_empty() || label.eq_ignore_ascii_case("no name") {
        None
    } else {
        Some(label.to_string())
    }
}

// --- helpers -----------------------------------------------------------

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}
fn io_err(e: io::Error) -> ForensicsError {
    ForensicsError::FileSystem(format!("read error: {e}"))
}
