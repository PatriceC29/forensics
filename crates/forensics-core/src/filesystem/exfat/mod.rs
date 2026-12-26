//! exFAT (cahier des charges §8/§9, second Phase-5 slice). Pure structure
//! parsing through [`DataSource`], sharing FAT's addressing/inventory/
//! virtual-file conventions and its date decoding (`super::fat::fat_datetime`
//! — exFAT packs a timestamp into the same 32-bit date-word/time-word shape,
//! just as one field instead of two).
//!
//! **The allocation table only ever describes a *fragmented* file or
//! directory.** Every entry that's contiguous on disk — which in practice is
//! most of them — carries its own extent directly (`FirstCluster` +
//! `DataLength` on its Stream Extension record, flagged `NoFatChain`) and is
//! never walked through the FAT at all; the FAT is consulted only when that
//! flag is clear. This also makes deleted-entry recovery better than FAT's:
//! a deleted entry's Stream Extension record (unlike FAT's short name, which
//! loses its first character) survives untouched, so its real allocation
//! size is still known rather than guessed.
//!
//! **Free/used space comes from the Allocation Bitmap, not the FAT** — the
//! FAT only records chaining for fragmented entries, not overall
//! allocation. The bitmap is itself an ordinary root-directory record (entry
//! type `0x81`, always FAT-chained): one bit per cluster, read once and
//! counted (cheaper than FAT's own per-`info()` window walk: ~32x smaller
//! than an equivalent 32-bit-entry FAT).
//!
//! **No `.`/`..` records exist on disk** — unlike FAT, exFAT directories
//! don't store self/parent pointers at all. [`read_dir`](FileSystem::read_dir)
//! synthesizes a `".."` row anyway, navigation convenience only, on
//! explicit user request — its address is the parent's own *real* address
//! (tracked by [`resolve_dir`](ExFatFs::resolve_dir) as it walks down, no
//! extra lookup needed), so opening/tagging it acts on the parent directory
//! itself, same as FAT's own genuine `..` record. No `"."` (opening the
//! current directory needs no shortcut), and never at the root (no parent
//! to point to) or in [`read_dir_raw`](FileSystem::read_dir_raw) (the
//! literal on-disk view).

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex};

use super::fat::fat_datetime;
use super::{
    path_segments, serial_rows, DirEntry, FileSystem, FileSystemParser, FsInfo, FsProperty,
    MetadataField, NameCompare, RunFileSource, TimeBasis,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

// --- Main Boot Sector offsets (all little-endian) ------------------------
const BOOT_FS_NAME: usize = 3;
const BOOT_VOLUME_LENGTH: usize = 72; // u64, sectors
const BOOT_FAT_OFFSET: usize = 80; // u32, sectors
const BOOT_FAT_LENGTH: usize = 84; // u32, sectors -- one FAT copy
const BOOT_CLUSTER_HEAP_OFFSET: usize = 88; // u32, sectors
const BOOT_CLUSTER_COUNT: usize = 92; // u32
const BOOT_ROOT_CLUSTER: usize = 96; // u32
const BOOT_VOLUME_SERIAL: usize = 100; // u32
const BOOT_REVISION: usize = 104; // u16, minor in the low byte
const BOOT_VOLUME_FLAGS: usize = 106; // u16
const BOOT_PERCENT_IN_USE: usize = 112; // u8
const BOOT_BYTES_PER_SECTOR_SHIFT: usize = 108;
const BOOT_SECTORS_PER_CLUSTER_SHIFT: usize = 109;
const BOOT_NUM_FATS: usize = 110;
const BOOT_SIGNATURE: usize = 510;

const VOLUME_FLAG_DIRTY: u16 = 0x0002;
const VOLUME_FLAG_MEDIA_FAILURE: u16 = 0x0004;

const DIR_ENTRY_SIZE: usize = 32;
/// Entry-type "in use" bit (bit 7) -- cleared on deletion, the rest of the
/// type byte left intact (unlike FAT's "first byte becomes `0xE5`", this
/// keeps the whole record, including the type, recognizable after delete).
const ENTRY_IN_USE: u8 = 0x80;
const ENTRY_TYPE_BITMAP: u8 = 0x01; // 0x81 with the in-use bit masked off
const ENTRY_TYPE_LABEL: u8 = 0x03; // 0x83
const ENTRY_TYPE_FILE: u8 = 0x05; // 0x85
const ENTRY_TYPE_STREAM: u8 = 0x40; // 0xC0
const ENTRY_TYPE_NAME: u8 = 0x41; // 0xC1

const ATTR_READ_ONLY: u16 = 0x0001;
const ATTR_HIDDEN: u16 = 0x0002;
const ATTR_SYSTEM: u16 = 0x0004;
const ATTR_DIRECTORY: u16 = 0x0010;
const ATTR_ARCHIVE: u16 = 0x0020;

/// Stream Extension `GeneralSecondaryFlags` bit: the entry's allocation is a
/// single contiguous extent, not a FAT-tracked chain.
const FLAG_NO_FAT_CHAIN: u8 = 0x02;

const FAT_BAD: u32 = 0xFFFF_FFF7;
/// A FAT entry >= this is end-of-chain.
const FAT_EOC: u32 = 0xFFFF_FFF8;

/// Same guard as `fat`'s own -- a corrupt/looping chain can't balloon a
/// directory read past this.
const MAX_DIR_BYTES: u64 = 16 * 1024 * 1024;
const FAT_WINDOW: u64 = 64 * 1024;

pub struct ExFatParser;

impl FileSystemParser for ExFatParser {
    fn name(&self) -> &'static str {
        "exFAT"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Geometry::parse(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let geom = Geometry::parse(source.as_ref())?;
        Ok(Box::new(ExFatFs {
            source,
            geom,
            fat_window: Mutex::new(None),
        }))
    }
}

/// The parsed Main Boot Sector -- everything needed to locate the FAT, the
/// cluster heap and the root directory.
#[derive(Debug, Clone)]
struct Geometry {
    bytes_per_sector: u64,
    sectors_per_cluster: u64,
    fat_start: u64,      // byte offset of FAT #0
    fat_size_bytes: u64, // one FAT copy
    num_fats: u64,
    cluster_heap_offset: u64, // byte offset of cluster 2
    cluster_count: u64,
    root_cluster: u32,
    total_sectors: u64,
    volume_dirty: bool,
    media_failure: bool,
    volume_serial_raw: Option<[u8; 4]>,
    /// `FileSystemRevision` (`0x0100` = 1.00).
    revision: u16,
    /// `PercentInUse`, the boot sector's own hint (`0xFF` = not computed).
    percent_in_use: Option<u8>,
}

impl Geometry {
    fn parse(source: &dyn DataSource) -> Result<Geometry, ForensicsError> {
        let bs = source.read_range(0..512).map_err(io_err)?;
        if bs.len() < 512 {
            return Err(fs_err("boot sector too short"));
        }
        if &bs[BOOT_FS_NAME..BOOT_FS_NAME + 8] != b"EXFAT   " {
            return Err(fs_err("not an exFAT boot sector"));
        }
        if u16le(&bs, BOOT_SIGNATURE) != 0xAA55 {
            return Err(fs_err("bad boot signature"));
        }

        let bps_shift = bs[BOOT_BYTES_PER_SECTOR_SHIFT];
        let spc_shift = bs[BOOT_SECTORS_PER_CLUSTER_SHIFT];
        // Spec bounds: 2^9..2^12 bytes/sector, and sector+cluster shifts
        // together capped at 2^25 bytes/cluster.
        if !(9..=12).contains(&bps_shift) || spc_shift as u32 > 25 - bps_shift as u32 {
            return Err(fs_err("implausible exFAT geometry"));
        }
        let bytes_per_sector = 1u64 << bps_shift;
        let sectors_per_cluster = 1u64 << spc_shift;

        let fat_offset = u32le(&bs, BOOT_FAT_OFFSET) as u64;
        let fat_length = u32le(&bs, BOOT_FAT_LENGTH) as u64;
        let cluster_heap_offset = u32le(&bs, BOOT_CLUSTER_HEAP_OFFSET) as u64;
        let cluster_count = u32le(&bs, BOOT_CLUSTER_COUNT) as u64;
        let root_cluster = u32le(&bs, BOOT_ROOT_CLUSTER);
        let num_fats = bs[BOOT_NUM_FATS] as u64;
        let total_sectors = u64le(&bs, BOOT_VOLUME_LENGTH);
        let flags = u16le(&bs, BOOT_VOLUME_FLAGS);

        if fat_length == 0
            || cluster_count == 0
            || root_cluster < 2
            || num_fats == 0
            || total_sectors == 0
        {
            return Err(fs_err("implausible exFAT boot sector"));
        }

        let volume_serial_raw = bs
            .get(BOOT_VOLUME_SERIAL..BOOT_VOLUME_SERIAL + 4)
            .map(|s| [s[0], s[1], s[2], s[3]]);

        Ok(Geometry {
            bytes_per_sector,
            sectors_per_cluster,
            fat_start: fat_offset * bytes_per_sector,
            fat_size_bytes: fat_length * bytes_per_sector,
            num_fats,
            cluster_heap_offset: cluster_heap_offset * bytes_per_sector,
            cluster_count,
            root_cluster,
            total_sectors,
            volume_dirty: flags & VOLUME_FLAG_DIRTY != 0,
            media_failure: flags & VOLUME_FLAG_MEDIA_FAILURE != 0,
            volume_serial_raw,
            revision: u16le(&bs, BOOT_REVISION),
            percent_in_use: bs.get(BOOT_PERCENT_IN_USE).copied().filter(|&p| p != 0xFF),
        })
    }

    fn cluster_bytes(&self) -> u64 {
        self.sectors_per_cluster * self.bytes_per_sector
    }

    /// Byte offset of cluster `n` (n >= 2).
    fn cluster_offset(&self, n: u32) -> u64 {
        self.cluster_heap_offset + (n as u64 - 2) * self.sectors_per_cluster * self.bytes_per_sector
    }

    fn is_valid_cluster(&self, n: u32) -> bool {
        n >= 2 && (n as u64) < self.cluster_count + 2
    }
}

/// A slice of FAT #0 held in memory -- same rationale as `fat::FatWindow`:
/// a long fragmented chain's entries are mostly adjacent.
struct FatWindow {
    start: u64, // offset of data[0] from the start of FAT #0
    data: Vec<u8>,
}

pub struct ExFatFs {
    source: Arc<dyn DataSource>,
    geom: Geometry,
    fat_window: Mutex<Option<FatWindow>>,
}

impl ExFatFs {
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

    /// The 4-byte FAT entry at `cluster`, served from the cached window and
    /// reloading it when the range falls outside.
    fn fat_entry(&self, cluster: u32) -> Result<u32, ForensicsError> {
        let rel = cluster as u64 * 4;
        if rel + 4 > self.geom.fat_size_bytes {
            return Err(fs_err("FAT entry past the end of the FAT"));
        }
        let mut guard = self
            .fat_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let hit = guard
            .as_ref()
            .is_some_and(|w| rel >= w.start && rel + 4 <= w.start + w.data.len() as u64);
        if !hit {
            let start = rel - rel % 4;
            let end = start
                .saturating_add(FAT_WINDOW)
                .min(self.geom.fat_size_bytes);
            let data = self.read(self.geom.fat_start + start, end - start)?;
            *guard = Some(FatWindow { start, data });
        }
        let Some(w) = guard.as_ref() else {
            return Err(fs_err("FAT window unavailable"));
        };
        let at = (rel - w.start) as usize;
        let slice = w
            .data
            .get(at..at + 4)
            .ok_or_else(|| fs_err("FAT entry outside the loaded window"))?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    /// Byte-for-byte comparison of FAT copy 0 against copy 1 -- `None` when
    /// there's only one (the common case; a second copy is the rare
    /// "TexFAT" staging arrangement). Same forensic value as FAT's own.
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

    /// Follows a FAT-tracked cluster chain from `first` -- only ever called
    /// for a fragmented entry (`NoFatChain` clear) or the root, which has no
    /// stream extension to carry that flag and so is always FAT-tracked.
    /// Stops at end-of-chain/bad/invalid, or once `cap` clusters are
    /// collected (directory reads only, see `alloc_runs`); `seen.insert`
    /// alone already bounds this to the volume's cluster count, so a loop
    /// can't spin forever even uncapped.
    fn cluster_chain(&self, first: u32, cap: Option<usize>) -> Result<Vec<u32>, ForensicsError> {
        let mut chain = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut cur = first;
        let cap = cap.unwrap_or(usize::MAX);
        while self.geom.is_valid_cluster(cur) && seen.insert(cur) && chain.len() < cap {
            chain.push(cur);
            let next = self.fat_entry(cur)?;
            if next >= FAT_EOC || next == FAT_BAD || next < 2 {
                break;
            }
            cur = next;
        }
        Ok(chain)
    }

    /// Coalesces a cluster chain into contiguous `(volume_offset, len)` runs
    /// -- shared by every reader that reassembles an entry's content.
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

    /// Concatenates the bytes backing `runs`, capped at `MAX_DIR_BYTES`.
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

    /// The run-list backing one allocation: `first_cluster`'s own contiguous
    /// extent (sized from `data_length`) if `no_fat_chain`, else its FAT
    /// chain. The single entry point both a directory's own bytes (root or
    /// not) and a file's content are read through — `is_dir` only bounds a
    /// **directory** read at `MAX_DIR_BYTES`, never a file's, which must
    /// read in full regardless of size.
    fn alloc_runs(
        &self,
        first_cluster: u32,
        no_fat_chain: bool,
        data_length: u64,
        is_dir: bool,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        if !self.geom.is_valid_cluster(first_cluster) {
            return Ok(Vec::new());
        }
        let cluster_bytes = self.geom.cluster_bytes().max(1);
        let dir_cluster_cap = (MAX_DIR_BYTES / cluster_bytes) + 1;
        if no_fat_chain {
            let mut count = data_length.div_ceil(cluster_bytes).max(1);
            if is_dir {
                count = count.min(dir_cluster_cap);
            }
            // One contiguous run, cut at the volume's last cluster: never a
            // cluster at a time (4 billion of them for a forged length).
            let left = self.geom.cluster_count + 2 - u64::from(first_cluster);
            let count = count.min(left);
            if count == 0 {
                return Ok(Vec::new());
            }
            return Ok(vec![(
                self.geom.cluster_offset(first_cluster),
                count * cluster_bytes,
            )]);
        }
        let cap = is_dir.then_some(dir_cluster_cap as usize);
        Ok(self.cluster_runs(&self.cluster_chain(first_cluster, cap)?))
    }

    /// Resolves `path` to the directory it names: its own allocation
    /// (root's, or a subdirectory's own Stream Extension fields), its own
    /// entry address and its parent's (the latter only ever needed to
    /// synthesize a `".."` navigation row -- see [`Self::read_dir`]). `[]` →
    /// the root.
    fn resolve_dir(&self, segments: &[&str]) -> Result<ResolvedDir, ForensicsError> {
        let mut dir = ResolvedDir {
            first_cluster: self.geom.root_cluster,
            no_fat_chain: false,
            data_length: 0,
            address: ROOT_ADDRESS.to_string(),
            parent_address: None,
            deleted: false,
        };
        for seg in segments {
            let runs =
                self.alloc_runs(dir.first_cluster, dir.no_fat_chain, dir.data_length, true)?;
            let data = self.read_runs(&runs)?;
            let entries = parse_entries(&data);
            // A live directory of that name wins; a *deleted* one is only
            // entered when there is none (best-effort recovery, see
            // `recovered_dir_is_plausible`).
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
            if entry.deleted && !self.recovered_dir_is_plausible(entry) {
                return Err(fs_err(format!(
                    "deleted directory {seg}: its content has been overwritten"
                )));
            }
            let address = slot_address(&runs, entry.slot);
            dir = ResolvedDir {
                first_cluster: entry.first_cluster,
                // A deleted directory's FAT chain is freed, but its Stream
                // Extension still records the size: read it as the
                // contiguous extent that size implies.
                no_fat_chain: entry.no_fat_chain || entry.deleted,
                data_length: entry.logical_size,
                parent_address: Some(std::mem::replace(&mut dir.address, address.clone())),
                address,
                deleted: dir.deleted || entry.deleted,
            };
        }
        Ok(dir)
    }

    /// Whether a deleted directory's recorded extent still starts with a
    /// directory entry set (a File Directory Entry, in use or not) and has a
    /// sane size -- its clusters may since have been reused by anything.
    fn recovered_dir_is_plausible(&self, entry: &RawEntry) -> bool {
        if entry.logical_size == 0 || entry.logical_size > MAX_DIR_BYTES {
            return false;
        }
        let Ok(head) = self.read(self.geom.cluster_offset(entry.first_cluster), 32) else {
            return false;
        };
        head[0] & !ENTRY_IN_USE == ENTRY_TYPE_FILE
    }

    /// The entry set at an `exfat:<hex>` address (the absolute offset of its
    /// primary File Directory Entry), read straight off the volume -- an
    /// entry's identity independent of any path, so a deleted entry, a
    /// homonym, or anything under a deleted directory opens exactly. `None`
    /// for a non-hex address (`exfat:root`, virtual files) or an offset that
    /// doesn't hold a File Directory Entry.
    fn entry_at_address(&self, address: &str) -> Option<RawEntry> {
        let offset = u64::from_str_radix(address.strip_prefix("exfat:")?, 16).ok()?;
        if !offset.is_multiple_of(DIR_ENTRY_SIZE as u64) {
            return None;
        }
        let primary = self.read(offset, DIR_ENTRY_SIZE as u64).ok()?;
        if primary[0] & !ENTRY_IN_USE != ENTRY_TYPE_FILE {
            return None;
        }
        let set_len = (1 + primary[1] as u64) * DIR_ENTRY_SIZE as u64;
        parse_entries(&self.read(offset, set_len).ok()?)
            .into_iter()
            .next()
    }

    /// Resolves `path` to its own directory entry set (file or directory,
    /// live or deleted) by looking it up in its **parent's** raw listing.
    /// Several entries can share a name (deleted ones especially): `address`
    /// picks the one whose own record sits there, else the first match.
    fn find_entry(&self, path: &str, address: Option<&str>) -> Result<RawEntry, ForensicsError> {
        if let Some(entry) = address.and_then(|a| self.entry_at_address(a)) {
            return Ok(entry);
        }
        let segments = path_segments(path);
        let (name, parent) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let dir = self.resolve_dir(parent)?;
        let runs = self.alloc_runs(dir.first_cluster, dir.no_fat_chain, dir.data_length, true)?;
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

    fn to_dir_entry(&self, raw: RawEntry, address: String) -> DirEntry {
        let cluster_bytes = self.geom.cluster_bytes();
        let clusters_used = if self.geom.is_valid_cluster(raw.first_cluster) {
            if raw.no_fat_chain {
                raw.logical_size.div_ceil(cluster_bytes.max(1)).max(1)
            } else {
                let cap = raw
                    .is_dir
                    .then_some((MAX_DIR_BYTES / cluster_bytes.max(1)) as usize + 1);
                self.cluster_chain(raw.first_cluster, cap)
                    .map(|c| c.len() as u64)
                    .unwrap_or(0)
            }
        } else {
            0
        };
        let filesystem_metadata = exfat_metadata_fields(&raw);
        DirEntry {
            time_basis: None,
            children: None,
            name: raw.name,
            is_dir: raw.is_dir,
            logical_size: raw.logical_size,
            physical_size: clusters_used * cluster_bytes,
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

    /// The root's Allocation Bitmap record (entry type `0x81`) -- its own
    /// `(first_cluster, data_length)`, always FAT-chained like the root
    /// itself (it has no Stream Extension to carry a `NoFatChain` flag).
    /// `None` only on a structurally broken volume (every valid exFAT
    /// volume has exactly one).
    fn bitmap_location(&self) -> Result<Option<(u32, u64)>, ForensicsError> {
        let runs = self.alloc_runs(self.geom.root_cluster, false, 0, true)?;
        let data = self.read_runs(&runs)?;
        for chunk in data.chunks_exact(DIR_ENTRY_SIZE) {
            if chunk[0] == 0x00 {
                break;
            }
            if chunk[0] & !ENTRY_IN_USE == ENTRY_TYPE_BITMAP {
                return Ok(Some((u32le(chunk, 20), u64le(chunk, 24))));
            }
        }
        Ok(None)
    }

    /// Free bytes and free cluster count, read from the Allocation Bitmap
    /// (the FAT itself only ever describes fragmented allocations, never
    /// overall free/used status -- see the module doc comment). Read in
    /// full rather than windowed: at one bit per cluster the whole bitmap
    /// is already far smaller than an equivalent 32-bit-entry FAT.
    fn free_space(&self) -> Result<(u64, u64), ForensicsError> {
        let Some((first_cluster, data_length)) = self.bitmap_location()? else {
            return Ok((0, 0));
        };
        // Unbounded (`is_dir: false`): a partial read would undercount.
        let runs = self.alloc_runs(first_cluster, false, data_length, false)?;
        let bitmap = self.read_runs(&runs)?;
        let free = crate::filesystem::count_free_bits(&bitmap, self.geom.cluster_count);
        Ok((free * self.geom.cluster_bytes(), free))
    }

    /// The root's Volume Label record (entry type `0x83`) -- `None` when the
    /// volume has none (an empty/absent label entry is valid exFAT, unlike
    /// FAT's always-present-but-blank field).
    fn volume_label(&self) -> Result<Option<String>, ForensicsError> {
        let runs = self.alloc_runs(self.geom.root_cluster, false, 0, true)?;
        let data = self.read_runs(&runs)?;
        for chunk in data.chunks_exact(DIR_ENTRY_SIZE) {
            if chunk[0] == 0x00 {
                break;
            }
            if chunk[0] & !ENTRY_IN_USE == ENTRY_TYPE_LABEL {
                let char_count = (chunk[1] as usize).min(11);
                if char_count == 0 {
                    return Ok(None);
                }
                let units: Vec<u16> = (0..char_count).map(|i| u16le(chunk, 2 + i * 2)).collect();
                let label = String::from_utf16_lossy(&units).trim().to_string();
                return Ok((!label.is_empty()).then_some(label));
            }
        }
        Ok(None)
    }

    /// The "virtual files for analysis" this module exposes at the root
    /// (§9, matching `fat`'s own set) -- the boot sector, each FAT copy, and
    /// the volume's free space concatenated.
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
            // Concatenates every free cluster in ascending order, exactly
            // like `fat`'s own "Free space" -- built from the same bitmap
            // `free_space()` counts, not a separate scan.
            let Some((bitmap_cluster, bitmap_len)) = self.bitmap_location()? else {
                return Ok(None);
            };
            let bitmap_runs = self.alloc_runs(bitmap_cluster, false, bitmap_len, false)?;
            let bitmap = self.read_runs(&bitmap_runs)?;
            let free_clusters: Vec<u32> = (0..g.cluster_count as u32)
                .filter(|&c| {
                    let byte = bitmap.get((c / 8) as usize).copied().unwrap_or(0);
                    byte & (1 << (c % 8)) == 0
                })
                .map(|c| c + 2)
                .collect();
            let runs = self.cluster_runs(&free_clusters);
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

impl FileSystem for ExFatFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["read-only", "hidden", "system", "archive", "directory"]
    }

    /// exFAT matches names case-insensitively, through the volume's own
    /// Up-case Table.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Insensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let g = &self.geom;
        let cluster_size = g.cluster_bytes();
        let total = g.cluster_count * cluster_size;
        // Best-effort, like `fat::FatFs::info`: a read failure here (a
        // truncated/damaged image) degrades to "unknown" for these fields
        // alone rather than failing the whole "Propriétés FS" view.
        let (free_bytes, free_clusters) = self.free_space().unwrap_or((0, 0));
        let label = self.volume_label().unwrap_or(None);
        let fats_identical = self.fats_identical().unwrap_or(None);
        let used_bytes = total.saturating_sub(free_bytes);
        let mut properties = vec![
            FsProperty::text(
                "exfatVersion",
                format!("{}.{:02}", g.revision >> 8, g.revision & 0xFF),
            ),
            FsProperty::byte_count("totalBytes", g.total_sectors * g.bytes_per_sector),
            FsProperty::number("sectorCount", g.total_sectors),
            FsProperty::number("usableSectors", g.cluster_count * g.sectors_per_cluster),
            FsProperty::number(
                "firstDataSector",
                g.cluster_heap_offset / g.bytes_per_sector,
            ),
            FsProperty::bytes("usedBytes", used_bytes),
            FsProperty::bytes("freeBytes", free_bytes),
            FsProperty::bytes("clusterSize", cluster_size),
            FsProperty::bytes("bytesPerSector", g.bytes_per_sector),
            FsProperty::number("sectorsPerCluster", g.sectors_per_cluster),
            FsProperty::number("numFats", g.num_fats),
            FsProperty::maybe_flag("fatsIdentical", fats_identical),
            FsProperty::bytes("fatSizeBytes", g.fat_size_bytes),
            FsProperty::number("totalClusters", g.cluster_count),
            FsProperty::ratio("freeClusters", free_clusters, g.cluster_count),
            // exFAT's root is an ordinary cluster chain with no fixed
            // capacity of its own -- same as FAT32's.
            FsProperty::not_applicable("rootEntryCount"),
            FsProperty::flag("cleanShutdown", !g.volume_dirty),
            FsProperty::flag("ioErrorFree", !g.media_failure),
        ];
        // The boot sector's own "percent in use" hint (`0xFF` = unknown).
        if let Some(p) = g.percent_in_use.filter(|&p| p <= 100) {
            properties.push(FsProperty::number("exfatPercentInUse", p as u64));
        }
        properties.extend(serial_rows(g.volume_serial_raw));
        Ok(FsInfo {
            time_basis: TimeBasis::Local,
            fs_type: "exFAT".to_string(),
            label,
            total_bytes: total,
            used_bytes,
            free_bytes,
            properties,
            // exFAT records no creation date for the volume itself.
            created: None,
        })
    }

    fn root_address(&self) -> String {
        ROOT_ADDRESS.to_string()
    }

    fn deleted_dir_is_intact(&self, address: &str) -> bool {
        self.entry_at_address(address).is_some_and(|e| {
            e.is_dir
                && self.geom.is_valid_cluster(e.first_cluster)
                && self.recovered_dir_is_plausible(&e)
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let segments = path_segments(path);
        let dir = self.resolve_dir(&segments)?;
        let runs = self.alloc_runs(dir.first_cluster, dir.no_fat_chain, dir.data_length, true)?;
        let data = self.read_runs(&runs)?;
        let mut out: Vec<DirEntry> = parse_entries(&data)
            .into_iter()
            .map(|e| {
                let address = slot_address(&runs, e.slot);
                let mut entry = self.to_dir_entry(e, address);
                // Under a deleted directory nothing is reachable any more,
                // whatever its own record still says.
                entry.deleted |= dir.deleted;
                entry
            })
            .collect();
        if segments.is_empty() {
            out.extend(self.virtual_root_entries()?);
        } else if let Some(parent_address) = dir.parent_address {
            // Navigation convenience only, on explicit request -- exFAT has
            // no on-disk `".."` record at all (see the module doc comment).
            // Its address is the parent's own *real* address, so opening or
            // tagging it acts on the parent directory itself.
            out.push(DirEntry {
                time_basis: None,
                children: None,
                name: "..".to_string(),
                is_dir: true,
                logical_size: 0,
                physical_size: 0,
                created: None,
                modified: None,
                accessed: None,
                attributes: Vec::new(),
                node_id: 0,
                clusters_used: 0,
                deleted: false,
                recovery_status: None,
                virtual_file: false,
                filesystem_metadata: Vec::new(),
                extended_attributes: Vec::new(),
                address: parent_address,
            });
        }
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
            // The root, opened as a file like any directory (§9).
            [] => {
                let runs = self.alloc_runs(self.geom.root_cluster, false, 0, true)?;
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
            [name] if address.is_none_or(|a| a.starts_with(VIRTUAL_ADDRESS_PREFIX)) => {
                if let Some(source) = self.open_virtual_root_file(name)? {
                    return Ok(source);
                }
            }
            _ => {}
        }
        let entry = self.find_entry(path, address)?;
        let runs = self.alloc_runs(
            entry.first_cluster,
            entry.no_fat_chain,
            entry.logical_size,
            entry.is_dir,
        )?;
        let size = if entry.is_dir {
            runs.iter().map(|(_, len)| len).sum()
        } else {
            entry.logical_size
        };
        // Past `ValidDataLength` a file reads as zeros (what the volume's
        // driver returns), not as whatever its clusters held before.
        let runs = if entry.is_dir {
            runs
        } else {
            zeros_past(runs, entry.valid_data_length, size)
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
        let (first_cluster, no_fat_chain, data_length) = if path_segments(path).is_empty() {
            (self.geom.root_cluster, false, 0)
        } else {
            let entry = self.find_entry(path, address)?;
            if !entry.is_dir {
                return Err(fs_err(format!("{path} is not a directory")));
            }
            (entry.first_cluster, entry.no_fat_chain, entry.logical_size)
        };
        let runs = self.alloc_runs(first_cluster, no_fat_chain, data_length, true)?;
        let data = self.read_runs(&runs)?;
        Ok(parse_entries(&data)
            .into_iter()
            .map(|e| {
                let address = slot_address(&runs, e.slot);
                self.to_dir_entry(e, address)
            })
            .collect())
    }
}

/// `runs` cut at `valid` bytes, the rest up to `size` a hole (zeros).
fn zeros_past(runs: Vec<(u64, u64)>, valid: u64, size: u64) -> Vec<(u64, u64)> {
    if valid >= size {
        return runs;
    }
    let mut out = Vec::new();
    let mut left = valid;
    for (offset, len) in runs {
        if left == 0 {
            break;
        }
        let take = len.min(left);
        out.push((offset, take));
        left -= take;
    }
    out.push((super::RUN_HOLE, size - valid));
    out
}

/// `RawEntry` address format (`DirEntry::address`): the absolute byte
/// offset, within the volume, of the entry's own File Directory Entry (the
/// *primary* record of its set) -- unique even for two deleted entries
/// shown under the same recovered name.
const ROOT_ADDRESS: &str = "exfat:root";
const VIRTUAL_ADDRESS_PREFIX: &str = "exfat:virtual:";

fn virtual_address(name: &str) -> String {
    format!("{VIRTUAL_ADDRESS_PREFIX}{name}")
}

/// Maps a record's offset within a directory's concatenated data back
/// through the runs that data was read from.
fn slot_address(runs: &[(u64, u64)], slot: usize) -> String {
    let mut logical = slot as u64;
    for &(offset, len) in runs {
        if logical < len {
            return format!("exfat:{:x}", offset + logical);
        }
        logical -= len;
    }
    format!("exfat:slot:{slot}") // unreachable for data actually read from `runs`
}

/// A resolved directory: just its own allocation. Unlike `fat::ResolvedDir`
/// its own entry address and its parent's (`None` for the root).
struct ResolvedDir {
    first_cluster: u32,
    no_fat_chain: bool,
    data_length: u64,
    address: String,
    parent_address: Option<String>,
    /// This directory, or one of its ancestors, is deleted.
    deleted: bool,
}

// --- directory entry parsing ---------------------------------------------

struct RawEntry {
    /// Byte offset of this entry set's own File Directory Entry (the
    /// primary record) within its directory's concatenated data -- turned
    /// into a volume-absolute address by `slot_address`.
    slot: usize,
    name: String,
    is_dir: bool,
    attributes: u16,
    first_cluster: u32,
    /// Stream Extension's own `NoFatChain` flag: `first_cluster`'s extent is
    /// `logical_size` bytes contiguous, never FAT-tracked.
    no_fat_chain: bool,
    /// Stream Extension's `DataLength` -- the entry's allocated size, shown
    /// as its file size (matching Explorer/`ValidDataLength`-agnostic
    /// convention; the rare sparse-file case where the two differ isn't
    /// modeled).
    logical_size: u64,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    deleted: bool,
    /// `Create10msIncrement`/`LastModified10msIncrement` -- sub-second
    /// remainder (0-199, i.e. up to +1990ms) on top of `created`/
    /// `modified`'s own 2-second exFAT granularity. exFAT has no
    /// equivalent field for `accessed`.
    create_10ms: u8,
    modified_10ms: u8,
    /// `Create/LastModified/LastAccessedUtcOffset` -- bit 7 set means
    /// valid, bits 0-6 a signed count of 15-minute increments from UTC.
    /// exFAT is the only FAT-family format that ever records a real UTC
    /// offset alongside a timestamp (FAT/NTFS's own times are naive local/
    /// always-UTC respectively, never per-file zoned).
    create_utc_offset: u8,
    modified_utc_offset: u8,
    accessed_utc_offset: u8,
    /// Stream Extension's `NameHash` -- the volume's own case-folded hash
    /// of the name, used internally for lookups.
    name_hash: u16,
    /// The primary entry's own `SetChecksum` -- a checksum over every byte
    /// of the whole entry set (primary + every secondary), recomputed by
    /// the volume on write. Shown verbatim, not recomputed/verified here.
    set_checksum: u16,
    /// Stream Extension's `ValidDataLength` -- the actually-written prefix
    /// of `logical_size` for a sparse file (trailing bytes past this point
    /// read as zero without occupying allocation); equal to `logical_size`
    /// for an ordinary file.
    valid_data_length: u64,
}

/// Parses a directory's raw bytes into entry sets: a File Directory Entry
/// (primary) followed by its own `SecondaryCount` secondaries (a Stream
/// Extension, then 1+ File Name records) — unlike FAT, exFAT's continuation
/// records *follow* the primary they belong to rather than precede it, so
/// this looks ahead by `SecondaryCount` instead of accumulating backwards.
/// Stops at the first all-zero entry (end of directory). Any other kind of
/// primary record (Allocation Bitmap, Up-case Table, Volume Label, Volume
/// GUID, ...) is skipped -- not a file/directory of its own.
fn parse_entries(data: &[u8]) -> Vec<RawEntry> {
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = data.chunks_exact(DIR_ENTRY_SIZE).collect();
    let mut i = 0usize;
    while i < chunks.len() {
        let chunk = chunks[i];
        let type_byte = chunk[0];
        if type_byte == 0x00 {
            break;
        }
        if type_byte & !ENTRY_IN_USE != ENTRY_TYPE_FILE {
            i += 1;
            continue;
        }
        let primary_slot = i;
        let deleted = type_byte & ENTRY_IN_USE == 0;
        let secondary_count = chunk[1] as usize;
        let attributes = u16le(chunk, 4);
        let created = exfat_datetime(u32le(chunk, 8));
        let modified = exfat_datetime(u32le(chunk, 12));
        let accessed = exfat_datetime(u32le(chunk, 16));

        let take = secondary_count.min(chunks.len().saturating_sub(i + 1));
        let mut stream: Option<&[u8]> = None;
        let mut name_units: Vec<u16> = Vec::new();
        for k in 1..=take {
            let sec = chunks[i + k];
            let sec_kind = sec[0] & !ENTRY_IN_USE;
            if sec_kind == ENTRY_TYPE_STREAM {
                stream = Some(sec);
            } else if sec_kind == ENTRY_TYPE_NAME {
                for p in (2..32).step_by(2) {
                    name_units.push(u16le(sec, p));
                }
            }
        }
        i = primary_slot + 1 + take;

        // A set with no Stream Extension is malformed (or truncated by a
        // corrupt directory) -- nothing to recover a name/allocation from.
        let Some(stream) = stream else { continue };
        let name_length = (stream[3] as usize).min(name_units.len());
        let name = String::from_utf16_lossy(&name_units[..name_length]);
        if name.is_empty() {
            continue;
        }

        out.push(RawEntry {
            slot: primary_slot * DIR_ENTRY_SIZE,
            name,
            is_dir: attributes & ATTR_DIRECTORY != 0,
            attributes,
            first_cluster: u32le(stream, 20),
            no_fat_chain: stream[1] & FLAG_NO_FAT_CHAIN != 0,
            logical_size: u64le(stream, 24),
            created,
            modified,
            accessed,
            deleted,
            create_10ms: chunk[20],
            modified_10ms: chunk[21],
            create_utc_offset: chunk[22],
            modified_utc_offset: chunk[23],
            accessed_utc_offset: chunk[24],
            name_hash: u16le(stream, 4),
            set_checksum: u16le(chunk, 2),
            valid_data_length: u64le(stream, 8),
        });
    }
    out
}

/// exFAT packs a timestamp the same way FAT does (date word high, time word
/// low) into one 32-bit field instead of two separate ones.
fn exfat_datetime(raw: u32) -> Option<String> {
    if raw == 0 {
        return None;
    }
    fat_datetime((raw >> 16) as u16, (raw & 0xFFFF) as u16)
}

/// One `*UtcOffset` byte -- bit 7 set means the offset is valid, bits 0-6 a
/// signed count of 15-minute increments from UTC (two's complement over 7
/// bits). `None` when the offset was never recorded (bit 7 clear), the
/// common case for a volume written by a tool that only fills in the local
/// timestamp.
fn exfat_utc_offset(raw: u8) -> Option<String> {
    const VALID: u8 = 0x80;
    if raw & VALID == 0 {
        return None;
    }
    // 7-bit two's complement (-64..=63): a raw value of 64 or above
    // represents a negative offset, `-128` bringing it back into range.
    let raw7 = (raw & 0x7F) as i32;
    let quarters = if raw7 >= 64 { raw7 - 128 } else { raw7 };
    let total_minutes = quarters * 15;
    let sign = if total_minutes < 0 { '-' } else { '+' };
    let mins = total_minutes.abs();
    Some(format!("{sign}{:02}:{:02}", mins / 60, mins % 60))
}

/// The "Métadonnées" tab's rows beyond the common fields (§9): the real
/// UTC offset recorded alongside each timestamp -- exFAT is the only
/// FAT-family format that ever records one (FAT's own times are naive
/// local, NTFS's always UTC; neither carries a per-file zone) -- the
/// sub-second remainder for create/modified, and the Stream Extension's
/// own name hash / valid data length.
fn exfat_metadata_fields(raw: &RawEntry) -> Vec<MetadataField> {
    let mut fields = Vec::new();
    if let Some(off) = exfat_utc_offset(raw.create_utc_offset) {
        fields.push(MetadataField::new("Created, UTC offset", off));
    }
    if let Some(off) = exfat_utc_offset(raw.modified_utc_offset) {
        fields.push(MetadataField::new("Modified, UTC offset", off));
    }
    if let Some(off) = exfat_utc_offset(raw.accessed_utc_offset) {
        fields.push(MetadataField::new("Accessed, UTC offset", off));
    }
    if raw.created.is_some() && raw.create_10ms != 0 {
        fields.push(MetadataField::new(
            "Created, sub-second remainder",
            format!("+{} ms", raw.create_10ms as u32 * 10),
        ));
    }
    if raw.modified.is_some() && raw.modified_10ms != 0 {
        fields.push(MetadataField::new(
            "Modified, sub-second remainder",
            format!("+{} ms", raw.modified_10ms as u32 * 10),
        ));
    }
    if raw.valid_data_length != raw.logical_size {
        fields.push(MetadataField::new(
            "Valid data length (sparse)",
            raw.valid_data_length.to_string(),
        ));
    }
    fields.push(MetadataField::new(
        "Name hash",
        format!("0x{:04X}", raw.name_hash),
    ));
    fields.push(MetadataField::new(
        "Entry set checksum",
        format!("0x{:04X}", raw.set_checksum),
    ));
    fields
}

fn attr_names(attr: u16) -> Vec<&'static str> {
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

// --- helpers --------------------------------------------------------------

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64le(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}
fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}
fn io_err(e: std::io::Error) -> ForensicsError {
    ForensicsError::FileSystem(format!("read error: {e}"))
}
