//! ReFS (Resilient File System, Windows 8.1 / Server 2012 R2 and later) --
//! read-only, format 3.x.
//!
//! Microsoft publishes no specification; the layout below is libyal's
//! `libfsrefs` description, **corrected against a real 3.14 volume**
//! (Windows 11, 4 KiB clusters) wherever it differed -- the differences are
//! flagged `3.14:` and detailed in `docs/architecture-details.md`, "ReFS".
//!
//! A volume is a forest of B+-trees ("ministore") of 16 KiB pages:
//!
//! * the volume header (`ReFS` at 3, `FSRS` at 16) gives the geometry;
//! * the superblock (`SUPB`, cluster 30) lists the checkpoints (`CHKP`); the
//!   one with the highest sequence number wins, an older one is the fallback;
//! * a checkpoint references the tables by 4-cluster block references. **The
//!   references are virtual**: the container table (table 0xB) maps
//!   `vcn >> (log2(container clusters) + 1)` to the container's first
//!   physical cluster (3.14: a container takes the lower half of a stride of
//!   twice its size; the low two strides are identity-mapped). The container
//!   table itself is referenced physically;
//! * the object table (table 2) maps an object identifier to the page of its
//!   tree: 0x500 the volume (0x510 its name), 0x600 the root directory,
//!   0x701 and above the other directories;
//! * a directory tree holds, under key type 0x30, one record per entry: a
//!   directory (entry type 2, value = the child's object identifier and
//!   dates), or a file (entry type 1, value = an embedded node: a 128-byte
//!   header with dates, attributes, identifier, size, then the attribute
//!   records -- the unnamed `$DATA` (0x80) and the named streams (0xB0), each
//!   resident or a list of runs).
//!
//! **Evidence is only read.** Nothing here sizes an allocation from a disk
//! value without a bound, every walk has a depth and a page cap, and a
//! structural anomaly is an `Err`, never a panic. Page checksums are not
//! verified (a reader of evidence reports what is there; a mismatch would
//! only hide a page worth seeing).
//!
//! **Not covered**, reported as such rather than guessed: format 1.x (24-byte
//! block references), clusters other than 4 KiB (the page layout on 64 KiB
//! clusters is not verified), run lists that branch out of their embedded
//! node, deleted entries and the older checkpoint's state.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use super::container::{StaticContainer, StaticEntry};
use super::{
    path_segments, ChildInfo, ChildKind, DirEntry, FileSystem, FileSystemParser, FsInfo,
    FsProperty, MetadataField, NameCompare, RunFileSource, TimeBasis, RUN_HOLE,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::partition_view::PartitionViewSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// A metadata page: 16 KiB, i.e. four 4 KiB clusters.
const PAGE: usize = 16 * 1024;
/// The only cluster size the page layout was verified on.
const CLUSTER: u64 = 4096;
const PAGE_CLUSTERS: usize = PAGE / CLUSTER as usize;
/// The v3 metadata block header (signature, four block numbers, table id).
const BLOCK_HEADER: usize = 80;
/// Deepest tree followed, pages visited by one walk, containers loaded,
/// checkpoint tables considered: all far beyond any real volume, so a loop
/// or a lying field ends in an `Err` rather than in memory or time.
const MAX_DEPTH: usize = 16;
const MAX_PAGES: usize = 1 << 22;
const MAX_CONTAINERS: usize = 1 << 22;
const MAX_REFS: usize = 64;
const MAX_RUNS: usize = 1 << 22;
/// Pages kept in memory per mount (16 KiB each).
const CACHE_PAGES: usize = 256;
/// A directory opened "as a file": at most this many of its pages.
const RAW_DIR_PAGES: usize = 256;

const ROOT_DIRECTORY: u64 = 0x600;
const BOOT_NAME: &str = "Boot sector";
const VOLUME_OBJECT: u64 = 0x500;
const VOLUME_NAME_KEY: u64 = 0x510;
const TABLE_OBJECTS: u64 = 2;
const TABLE_CONTAINERS: u64 = 0xB;
const SUPERBLOCK_CLUSTER: u64 = 30;

/// An attribute record's key marker: the data is in the record / in a node.
const ATTR_RESIDENT: u32 = 0x8000_0001;
const ATTR_NONRESIDENT: u32 = 0x8000_0002;
/// A directory tree's record type for a file's own record (hard links).
const FILE_RECORD: u32 = 0x8000_0040;
const ATTR_DATA: u16 = 0x80;
const ATTR_NAMED_DATA: u16 = 0xB0;

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// A directory's file identifiers and the names each has in it.
type NamesById = HashMap<u64, Vec<String>>;

/// A 4-cluster block reference's first numbers (the 48-byte reference's
/// checksum descriptor is not read).
type BlockRef = [u64; PAGE_CLUSTERS];

fn block_ref(b: &[u8], at: usize) -> Option<BlockRef> {
    let mut out = [0u64; PAGE_CLUSTERS];
    for (i, n) in out.iter_mut().enumerate() {
        *n = le64(b, at.checked_add(i * 8)?)?;
    }
    Some(out)
}

/// The volume header's fields.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Header {
    sector_size: u64,
    sectors: u64,
    cluster_size: u64,
    major: u8,
    minor: u8,
    serial: u64,
    /// Bytes per container; `0` when the volume has none (3.1) or the field
    /// is not written.
    container_bytes: u64,
}

fn parse_header(b: &[u8]) -> Option<Header> {
    if b.get(3..7)? != b"ReFS" || b.get(16..20)? != b"FSRS" {
        return None;
    }
    let sector_size = u64::from(le32(b, 32)?);
    let per_cluster = u64::from(le32(b, 36)?);
    let sectors = le64(b, 24)?;
    if !(512..=4096).contains(&sector_size)
        || !sector_size.is_power_of_two()
        || per_cluster == 0
        || !per_cluster.is_power_of_two()
        || sectors == 0
    {
        return None;
    }
    let cluster_size = sector_size.checked_mul(per_cluster)?;
    if !(4096..=65536).contains(&cluster_size) {
        return None;
    }
    Some(Header {
        sector_size,
        sectors,
        cluster_size,
        major: *b.get(40)?,
        minor: *b.get(41)?,
        serial: le64(b, 56)?,
        container_bytes: le64(b, 64)?,
    })
}

/// Whether the volume starting at `start` has a ReFS volume header: what
/// `partition::detect_filesystem` asks to name the partition's filesystem.
pub(crate) fn probe_signature(source: &dyn DataSource, start: u64) -> bool {
    start
        .checked_add(512)
        .and_then(|end| source.read_range(start..end).ok())
        .is_some_and(|b| parse_header(&b).is_some())
}

/// A node of a tree: the page's (or embedded value's) records.
struct Node<'a> {
    flags: u8,
    /// The offsets array: low 16 bits are the record's offset from the node
    /// header (the upper bits are a cached key in a stream node).
    offsets: Vec<usize>,
    buf: &'a [u8],
}

struct Record<'a> {
    key: &'a [u8],
    value: &'a [u8],
    flags: u16,
}

impl<'a> Node<'a> {
    /// The node whose header offset (relative to itself) is the `u32` at
    /// `base` -- 80 in a page, 0 in a value that embeds a node.
    fn parse(buf: &'a [u8], base: usize) -> Option<Self> {
        let at = base.checked_add(le32(buf, base)? as usize)?;
        let start = le32(buf, at.checked_add(16)?)? as usize;
        let count = le32(buf, at.checked_add(20)?)? as usize;
        // Four bytes per offset: the count is bounded by the buffer itself.
        if count > buf.len() / 4 {
            return None;
        }
        let array = at.checked_add(start)?;
        let mut offsets = Vec::with_capacity(count);
        for i in 0..count {
            let raw = le32(buf, array.checked_add(i * 4)?)?;
            offsets.push(at.checked_add((raw & 0xFFFF) as usize)?);
        }
        Some(Self {
            flags: *buf.get(at.checked_add(13)?)?,
            offsets,
            buf,
        })
    }

    fn is_branch(&self) -> bool {
        self.flags & 0x01 != 0
    }

    fn is_stream(&self) -> bool {
        self.flags & 0x04 != 0
    }

    /// The generic records: size, key offset/size, flags, value offset/size
    /// (all but the first relative to the record).
    fn records(&self) -> Vec<Record<'a>> {
        (0..self.offsets.len())
            .filter_map(|i| self.record_at(i))
            .collect()
    }

    /// The `index`th record, if it is well formed.
    fn record_at(&self, index: usize) -> Option<Record<'a>> {
        let r = *self.offsets.get(index)?;
        let ko = usize::from(le16(self.buf, r.checked_add(4)?)?);
        let ks = usize::from(le16(self.buf, r.checked_add(6)?)?);
        let flags = le16(self.buf, r.checked_add(8)?)?;
        let vo = usize::from(le16(self.buf, r.checked_add(10)?)?);
        let vs = usize::from(le16(self.buf, r.checked_add(12)?)?);
        let key = self
            .buf
            .get(r.checked_add(ko)?..r.checked_add(ko)?.checked_add(ks)?)?;
        let value = self
            .buf
            .get(r.checked_add(vo)?..r.checked_add(vo)?.checked_add(vs)?)?;
        Some(Record { key, value, flags })
    }
}

/// One run of a file: `count` clusters from virtual cluster `vcn`, standing
/// for file clusters from `logical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    vcn: u64,
    logical: u64,
    count: u32,
    /// Sparse: nothing is stored, the clusters read as zeros (3.14: bit 0x20
    /// of the record's tag, `0x60` against `0x40`/`0x50`).
    hole: bool,
}

/// An attribute holding data: resident bytes, or runs.
enum Stream {
    Resident(Vec<u8>),
    Runs(Vec<Run>),
    /// The runs could not be read: opening the stream says why.
    Unreadable(String),
}

/// A directory entry, decoded.
#[derive(Debug, Clone)]
struct Entry {
    name: String,
    is_dir: bool,
    /// A directory's object identifier; a file's own identifier.
    id: u64,
    created: Option<String>,
    modified: Option<String>,
    entry_modified: Option<String>,
    accessed: Option<String>,
    attributes: u32,
    size: u64,
    allocated: u64,
    /// The embedded node of a file (its attribute records).
    node: Vec<u8>,
    /// How many named streams the file carries.
    named_streams: u32,
    /// A hard link: the directory object holding the file's own record
    /// (key `0x80000040`, file identifier, directory), which carries the
    /// size, the data and the streams -- the entry only names it.
    link_dir: Option<u64>,
}

/// FILETIME (100 ns since 1601, UTC) as the project's usual text.
fn filetime(ticks: u64) -> Option<String> {
    i64::try_from(ticks).ok()?;
    crate::dates::text_of_filetime(ticks)
}

/// A name or stream name: UTF-16, unpaired surrogates tolerated.
fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

const ATTRIBUTE_NAMES: [(u32, &str); 12] = [
    (0x1, "read-only"),
    (0x2, "hidden"),
    (0x4, "system"),
    (0x20, "archive"),
    (0x40, "device"),
    (0x100, "temporary"),
    (0x200, "sparse"),
    (0x400, "reparse-point"),
    (0x1000, "offline"),
    (0x2000, "not-content-indexed"),
    (0x4000, "encrypted"),
    (0x8000, "integrity-stream"),
];

fn attribute_list(flags: u32) -> Vec<&'static str> {
    ATTRIBUTE_NAMES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|&(_, name)| name)
        .collect()
}

/// Sorts a (sub)tree's key the way the object table does: by the identifier
/// (the upper 64 bits of the 16-byte key), then the lower.
fn object_key(key: &[u8]) -> Option<(u64, u64)> {
    Some((le64(key, 8)?, le64(key, 0)?))
}

pub struct ReFs {
    source: Arc<dyn DataSource>,
    header: Header,
    /// Container record identifier -> first physical cluster.
    containers: HashMap<u64, u64>,
    /// `log2(clusters per container) + 1`; `None`: no container table, every
    /// cluster number is physical.
    shift: Option<u32>,
    container_clusters: u64,
    /// The first record identifier: below it, clusters are physical.
    first_container: u64,
    objects: BlockRef,
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
    /// Directory object -> file identifier -> the names it has there, for
    /// the last few directories opened by address.
    names: Mutex<HashMap<u64, Arc<NamesById>>>,
}

impl ReFs {
    fn read_cluster(&self, physical: u64, out: &mut [u8]) -> Result<(), ForensicsError> {
        let offset = physical
            .checked_mul(self.header.cluster_size)
            .ok_or_else(|| fs_err("cluster number out of range"))?;
        let mut done = 0;
        while done < out.len() {
            let n = self
                .source
                .read_at(offset + done as u64, &mut out[done..])
                .map_err(|e| fs_err(format!("read at cluster {physical}: {e}")))?;
            if n == 0 {
                return Err(fs_err(format!("cluster {physical} is past the volume")));
            }
            done += n;
        }
        Ok(())
    }

    /// Clusters from `vcn` to the end of its container (unbounded where
    /// numbers are physical).
    fn clusters_left(&self, vcn: u64) -> u64 {
        match self.shift {
            Some(shift) if (vcn >> shift) >= self.first_container => {
                self.container_clusters - (vcn & ((1u64 << shift) - 1)).min(self.container_clusters)
            }
            _ => u64::MAX,
        }
    }

    /// A virtual cluster number as a physical one.
    fn physical(&self, vcn: u64) -> Result<u64, ForensicsError> {
        let Some(shift) = self.shift else {
            return Ok(vcn);
        };
        let index = vcn >> shift;
        if index < self.first_container {
            return Ok(vcn);
        }
        let offset = vcn & ((1u64 << shift) - 1);
        if offset >= self.container_clusters {
            return Err(fs_err(format!(
                "virtual cluster {vcn:#x} is in no container"
            )));
        }
        let start = self
            .containers
            .get(&index)
            .ok_or_else(|| fs_err(format!("virtual cluster {vcn:#x}: unknown container")))?;
        start
            .checked_add(offset)
            .ok_or_else(|| fs_err("container start out of range"))
    }

    /// The page behind a block reference (`virtual`: its numbers go through
    /// the container table), its header checked against the reference.
    fn page_with(
        &self,
        r: &BlockRef,
        virtual_numbers: bool,
    ) -> Result<Arc<Vec<u8>>, ForensicsError> {
        let key = r[0];
        {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if virtual_numbers {
                if let Some(page) = cache.get(&key) {
                    if le64(page, 32) == Some(key) {
                        return Ok(Arc::clone(page));
                    }
                }
            }
        }
        let mut page = vec![0u8; PAGE];
        for (i, &n) in r.iter().enumerate() {
            let physical = if virtual_numbers {
                self.physical(n)?
            } else {
                n
            };
            self.read_cluster(
                physical,
                &mut page[i * CLUSTER as usize..(i + 1) * CLUSTER as usize],
            )?;
        }
        if page.get(..4) != Some(b"MSB+") || le64(&page, 32) != Some(key) {
            return Err(fs_err(format!("block {key:#x} is not a metadata page")));
        }
        let page = Arc::new(page);
        if virtual_numbers {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.len() >= CACHE_PAGES {
                cache.clear();
            }
            cache.insert(key, Arc::clone(&page));
        }
        Ok(page)
    }

    fn page(&self, r: &BlockRef) -> Result<Arc<Vec<u8>>, ForensicsError> {
        self.page_with(r, true)
    }

    /// Visits every leaf record of the tree rooted at `root`, in order.
    /// `visit` returns `false` to stop.
    fn walk(
        &self,
        root: &BlockRef,
        visit: &mut dyn FnMut(&Record) -> bool,
    ) -> Result<(), ForensicsError> {
        self.walk_pages(root, &mut |_page, node| {
            for record in node.records() {
                if !visit(&record) {
                    return false;
                }
            }
            true
        })
    }

    /// The same, a leaf page at a time.
    fn walk_pages(
        &self,
        root: &BlockRef,
        visit: &mut dyn FnMut(&[u8], &Node) -> bool,
    ) -> Result<(), ForensicsError> {
        let mut seen: HashSet<u64> = HashSet::new();
        // Depth-first, children pushed in reverse so they come out in order.
        let mut stack = vec![(*root, 0usize)];
        while let Some((r, depth)) = stack.pop() {
            if depth > MAX_DEPTH || seen.len() >= MAX_PAGES || !seen.insert(r[0]) {
                return Err(fs_err("tree too deep, too large or cyclic"));
            }
            let page = self.page(&r)?;
            let node =
                Node::parse(&page, BLOCK_HEADER).ok_or_else(|| fs_err("damaged tree node"))?;
            if node.is_branch() {
                let children: Vec<BlockRef> = node
                    .records()
                    .iter()
                    .filter_map(|rec| block_ref(rec.value, 0))
                    .collect();
                for child in children.into_iter().rev() {
                    stack.push((child, depth + 1));
                }
            } else if !visit(&page, &node) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// The tree of object `id`, from the object table.
    fn object(&self, id: u64) -> Result<BlockRef, ForensicsError> {
        // Descent: the key of a branch record is the largest key below it,
        // the last record has none.
        let mut current = self.objects;
        for _ in 0..=MAX_DEPTH {
            let page = self.page(&current)?;
            let node =
                Node::parse(&page, BLOCK_HEADER).ok_or_else(|| fs_err("damaged object table"))?;
            let records = node.records();
            if node.is_branch() {
                let next = records
                    .iter()
                    .find(|r| r.key.is_empty() || object_key(r.key).is_some_and(|k| k >= (id, 0)));
                match next.and_then(|r| block_ref(r.value, 0)) {
                    Some(child) => current = child,
                    None => break,
                }
            } else {
                for r in &records {
                    if object_key(r.key) == Some((id, 0)) {
                        return object_ref(r.value).ok_or_else(|| fs_err("damaged object record"));
                    }
                }
                break;
            }
        }
        // A tree that does not order the way the descent assumed: look at
        // every record before saying the object is absent.
        let mut found = None;
        self.walk(&self.objects, &mut |r| {
            if object_key(r.key) == Some((id, 0)) {
                found = object_ref(r.value);
                return false;
            }
            true
        })?;
        found.ok_or_else(|| fs_err(format!("no such object: {id:#x}")))
    }

    fn volume_name(&self) -> Option<String> {
        let root = self.object(VOLUME_OBJECT).ok()?;
        let mut name = None;
        self.walk(&root, &mut |r| {
            if le64(r.key, 0) == Some(VOLUME_NAME_KEY) && r.key.len() == 8 {
                name = Some(utf16(r.value));
                return false;
            }
            true
        })
        .ok()?;
        name.filter(|n| !n.is_empty())
    }

    /// Calls `visit` for every entry of directory `id` until it returns
    /// `false`. The entry carries its node; a caller that keeps entries
    /// drops it.
    fn each_entry(
        &self,
        id: u64,
        visit: &mut dyn FnMut(Entry) -> bool,
    ) -> Result<(), ForensicsError> {
        let root = self.object(id)?;
        let mut links: Vec<Entry> = Vec::new();
        let mut go_on = true;
        self.walk(&root, &mut |r| match parse_entry(r) {
            Some(entry) if entry.link_dir.is_some() => {
                links.push(entry);
                true
            }
            Some(entry) => {
                go_on = visit(entry);
                go_on
            }
            None => true,
        })?;
        if !go_on {
            return Ok(());
        }
        self.resolve_links(links, visit)
    }

    /// Gives each hard link the record it names: one pass over each
    /// directory object that holds some (usually the entry's own).
    fn resolve_links(
        &self,
        links: Vec<Entry>,
        visit: &mut dyn FnMut(Entry) -> bool,
    ) -> Result<(), ForensicsError> {
        let mut by_dir: HashMap<u64, Vec<Entry>> = HashMap::new();
        for link in links {
            by_dir
                .entry(link.link_dir.unwrap_or(0))
                .or_default()
                .push(link);
        }
        for (dir, mut pending) in by_dir {
            let mut records: HashMap<u64, Vec<u8>> = HashMap::new();
            if let Ok(root) = self.object(dir) {
                let wanted: HashSet<u64> = pending.iter().map(|e| e.id).collect();
                // Best effort: a damaged tree leaves some links unresolved
                // (listed with no size), it does not hide the others.
                let _ = self.walk(&root, &mut |r| {
                    if le32(r.key, 0) == Some(FILE_RECORD)
                        && r.key.len() == 24
                        && le64(r.key, 16) == Some(dir)
                    {
                        if let Some(id) = le64(r.key, 8).filter(|id| wanted.contains(id)) {
                            records.insert(id, r.value.to_vec());
                        }
                    }
                    records.len() < wanted.len()
                });
            }
            for mut entry in pending.drain(..) {
                if let Some(value) = records.get(&entry.id) {
                    fill_from_record(&mut entry, value);
                }
                if !visit(entry) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The first entry of directory `id` for which `matches` holds.
    fn find_where(
        &self,
        id: u64,
        matches: &dyn Fn(&Entry) -> bool,
    ) -> Result<Option<Entry>, ForensicsError> {
        let mut found = None;
        self.each_entry(id, &mut |e| {
            if matches(&e) {
                found = Some(e);
                return false;
            }
            true
        })?;
        Ok(found)
    }

    fn find(&self, dir: u64, name: &str) -> Result<Entry, ForensicsError> {
        self.find_named(dir, name)?
            .ok_or_else(|| fs_err(format!("no such entry: {name}")))
    }

    /// The entry called `name` in directory `dir`: by descent (a directory's
    /// entries are ordered by their upcased name), and, should the descent
    /// not find it -- a tree ordered another way -- by looking at every entry.
    fn find_named(&self, dir: u64, name: &str) -> Result<Option<Entry>, ForensicsError> {
        let cmp = self.name_compare();
        if let Some(entry) = self.descend_to(dir, name, cmp)? {
            return Ok(Some(entry));
        }
        self.find_where(dir, &|e| cmp.eq(&e.name, name))
    }

    fn descend_to(
        &self,
        dir: u64,
        name: &str,
        cmp: NameCompare,
    ) -> Result<Option<Entry>, ForensicsError> {
        let target: Vec<u16> = name.encode_utf16().map(upcase).collect();
        let mut current = self.object(dir)?;
        for _ in 0..=MAX_DEPTH {
            let page = self.page(&current)?;
            let node =
                Node::parse(&page, BLOCK_HEADER).ok_or_else(|| fs_err("damaged directory"))?;
            let records = node.records();
            if node.is_branch() {
                // A branch record's key is the largest below it.
                let next = records.iter().find(|r| {
                    r.key.is_empty()
                        || compare_entry_key(r.key, &target) != std::cmp::Ordering::Less
                });
                match next.and_then(|r| block_ref(r.value, 0)) {
                    Some(child) => current = child,
                    None => return Ok(None),
                }
                continue;
            }
            for r in &records {
                let Some(entry) = parse_entry(r) else {
                    continue;
                };
                if !cmp.eq(&entry.name, name) {
                    continue;
                }
                if entry.link_dir.is_none() {
                    return Ok(Some(entry));
                }
                let mut resolved = None;
                self.resolve_links(vec![entry], &mut |e| {
                    resolved = Some(e);
                    false
                })?;
                return Ok(resolved);
            }
            return Ok(None);
        }
        Ok(None)
    }

    /// The names a file has in directory `dir`, by identifier.
    fn names_in(&self, dir: u64) -> Result<Arc<NamesById>, ForensicsError> {
        if let Some(known) = self
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&dir)
        {
            return Ok(Arc::clone(known));
        }
        let root = self.object(dir)?;
        let mut index: HashMap<u64, Vec<String>> = HashMap::new();
        self.walk(&root, &mut |r| {
            if let Some(e) = parse_entry(r).filter(|e| !e.is_dir) {
                index.entry(e.id).or_default().push(e.name);
            }
            true
        })?;
        let index = Arc::new(index);
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        if names.len() >= 4 {
            names.clear();
        }
        names.insert(dir, Arc::clone(&index));
        Ok(index)
    }

    /// The file `id` of directory `dir` (under the name `link` hashes to,
    /// for a hard link).
    fn find_by_id(
        &self,
        dir: u64,
        id: u64,
        link: Option<u64>,
    ) -> Result<Option<Entry>, ForensicsError> {
        let index = self.names_in(dir)?;
        for name in index.get(&id).into_iter().flatten() {
            if link.is_some_and(|h| name_hash(name) != h) {
                continue;
            }
            if let Some(e) = self.find_named(dir, name)? {
                if !e.is_dir && e.id == id && (link.is_none() || e.link_dir.is_some()) {
                    return Ok(Some(e));
                }
            }
        }
        Ok(None)
    }

    /// The directory object at `segments`.
    fn resolve_dir(&self, segments: &[&str]) -> Result<u64, ForensicsError> {
        let mut dir = ROOT_DIRECTORY;
        for seg in segments {
            let entry = self.find(dir, seg)?;
            if !entry.is_dir {
                return Err(fs_err(format!("not a directory: {seg}")));
            }
            dir = entry.id;
        }
        Ok(dir)
    }

    /// The entry at `path`, found by `address` first (`refs:<dir>:<file>`).
    fn locate(&self, path: &str, address: Option<&str>) -> Result<Located, ForensicsError> {
        match address.and_then(parse_address) {
            Some(Address::Dir(id)) => {
                self.object(id)?;
                return Ok(Located::Dir(id));
            }
            Some(Address::File { dir, id, link }) => {
                if let Some(entry) = self.find_by_id(dir, id, link)? {
                    return Ok(Located::File(Box::new(entry)));
                }
            }
            Some(Address::BootSector) => return Ok(Located::Boot),
            None => {}
        }
        let segments = path_segments(path);
        let Some((last, parents)) = segments.split_last() else {
            return Ok(Located::Dir(ROOT_DIRECTORY));
        };
        let dir = self.resolve_dir(parents)?;
        let entry = match self.find(dir, last) {
            Ok(entry) => entry,
            Err(_) if parents.is_empty() && *last == BOOT_NAME => return Ok(Located::Boot),
            Err(e) => return Err(e),
        };
        Ok(if entry.is_dir {
            Located::Dir(entry.id)
        } else {
            Located::File(Box::new(entry))
        })
    }

    /// The data attributes of a file: `(stream name, stream)`, the unnamed
    /// one under `""`.
    fn streams(&self, entry: &Entry) -> Vec<(String, u64, Stream)> {
        let Some(node) = Node::parse(&entry.node, 0) else {
            return Vec::new();
        };
        let records = node.records();
        let runs = |value: &[u8]| {
            let mut runs = Vec::new();
            match self.runs_of(value, 0, 0, &mut runs, &mut HashSet::new()) {
                Ok(()) => Stream::Runs(runs),
                Err(e) => Stream::Unreadable(e.to_string()),
            }
        };
        let mut out = Vec::new();
        for r in &records {
            let (Some(marker), Some(kind)) = (le32(r.key, 8), le16(r.key, 12)) else {
                continue;
            };
            let named = kind == ATTR_NAMED_DATA;
            let name = match kind {
                ATTR_DATA => String::new(),
                ATTR_NAMED_DATA => utf16(r.key.get(16..).unwrap_or_default()),
                _ => continue,
            };
            let size = if named {
                le64(r.value, 32).unwrap_or(0)
            } else {
                entry.size
            };
            let stream = if named {
                // 3.14: a named stream's record says by bit 0x10000000 of its
                // first word that the data is elsewhere; its runs are in a
                // record of their own, whose key repeats the token held at
                // 60. Otherwise the data follows the header.
                if le32(r.value, 0).is_some_and(|f| f & 0x1000_0000 != 0) {
                    le64(r.value, 60).filter(|&t| t != 0).and_then(|token| {
                        records
                            .iter()
                            .find(|o| o.flags & 1 != 0 && holds_token(o.key, token))
                            .map(|o| runs(o.value))
                    })
                } else {
                    Some(Stream::Resident(resident_bytes(r.value)))
                }
            } else {
                match marker {
                    ATTR_RESIDENT => Some(Stream::Resident(resident_bytes(r.value))),
                    // The record holding the runs embeds a node; the one next
                    // to it (no embedded flag) is bookkeeping.
                    ATTR_NONRESIDENT if r.flags & 1 != 0 => Some(runs(r.value)),
                    _ => None,
                }
            };
            if let Some(stream) = stream {
                out.push((name, size, stream));
            }
        }
        out
    }

    /// The runs of a non-resident stream: a stream node of 24-byte records
    /// (virtual cluster u64, tag u32, logical cluster u64, count u32), at
    /// the top of the embedded node or, when it branches, in the pages its
    /// records (key, block reference) name. `seen` holds the pages walked: one
    /// met twice (a page naming itself) ends the walk, as in [`Self::walk_pages`].
    fn runs_of(
        &self,
        buf: &[u8],
        base: usize,
        depth: usize,
        out: &mut Vec<Run>,
        seen: &mut HashSet<u64>,
    ) -> Result<(), ForensicsError> {
        let node = Node::parse(buf, base).ok_or_else(|| fs_err("damaged run list"))?;
        if !node.is_stream() || depth > MAX_DEPTH {
            return Err(fs_err("unexpected run list"));
        }
        if node.is_branch() {
            for rec in node.records() {
                let child = block_ref(rec.value, 0).ok_or_else(|| fs_err("damaged run list"))?;
                if seen.len() >= MAX_PAGES || !seen.insert(child[0]) {
                    return Err(fs_err("run list too large or cyclic"));
                }
                let page = self.page(&child)?;
                self.runs_of(&page, BLOCK_HEADER, depth + 1, out, seen)?;
            }
            return Ok(());
        }
        for &at in &node.offsets {
            let run = (|| {
                let tag = le32(buf, at.checked_add(8)?)?;
                Some(Run {
                    vcn: le64(buf, at)?,
                    logical: le64(buf, at.checked_add(12)?)?,
                    count: le32(buf, at.checked_add(20)?)?,
                    hole: tag & 0x20 != 0,
                })
            })()
            .ok_or_else(|| fs_err("damaged run list"))?;
            if out.len() >= MAX_RUNS {
                return Err(fs_err("too many runs"));
            }
            out.push(run);
        }
        Ok(())
    }

    /// `size` bytes of a stream as a `DataSource`.
    fn open_stream(
        &self,
        stream: Stream,
        size: u64,
        name: String,
        entry: &Entry,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        match stream {
            Stream::Resident(mut bytes) => {
                bytes.truncate(usize::try_from(size).unwrap_or(usize::MAX));
                Ok(Box::new(BytesSource::named(bytes, name)))
            }
            Stream::Unreadable(why) => Err(fs_err(why)),
            Stream::Runs(runs) => {
                let byte_runs = self.byte_runs(&runs, size)?;
                Ok(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    byte_runs,
                    size,
                    name,
                    entry.created.clone(),
                    entry.modified.clone(),
                    entry.accessed.clone(),
                )))
            }
        }
    }

    /// Runs as `(volume byte offset, length)` in file order: split at the
    /// containers' ends, the gaps between runs (and a tail past the last)
    /// being holes.
    fn byte_runs(&self, runs: &[Run], size: u64) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let cluster = self.header.cluster_size;
        let mut sorted: Vec<Run> = runs.iter().filter(|r| !r.hole).copied().collect();
        sorted.sort_by_key(|r| r.logical);
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut position = 0u64; // file byte reached
        for run in sorted {
            let start = run
                .logical
                .checked_mul(cluster)
                .ok_or_else(|| fs_err("run out of range"))?;
            if start >= size {
                break;
            }
            if start < position {
                return Err(fs_err("overlapping runs"));
            }
            if start > position {
                out.push((RUN_HOLE, start - position));
                position = start;
            }
            let (mut vcn, mut left) = (run.vcn, u64::from(run.count));
            while left > 0 {
                let physical = self.physical(vcn)?;
                let room = self.clusters_left(vcn);
                let take = left.min(room.max(1));
                let bytes = take
                    .checked_mul(cluster)
                    .ok_or_else(|| fs_err("run out of range"))?;
                let offset = physical
                    .checked_mul(cluster)
                    .ok_or_else(|| fs_err("run out of range"))?;
                out.push((offset, bytes));
                position = position.saturating_add(bytes);
                vcn += take;
                left -= take;
                if out.len() > MAX_RUNS {
                    return Err(fs_err("too many runs"));
                }
            }
        }
        if position < size {
            out.push((RUN_HOLE, size - position));
        }
        Ok(out)
    }

    /// The volume's first sector as a file of the root.
    fn boot_entry(&self) -> DirEntry {
        let size = self.header.sector_size;
        DirEntry {
            time_basis: None,
            children: None,
            name: BOOT_NAME.to_string(),
            is_dir: false,
            logical_size: size,
            physical_size: size,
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
            address: "refs:virtual:boot".to_string(),
        }
    }

    /// A directory object's own record (key type 0x10): the embedded node
    /// with its attributes.
    fn base_record(&self, id: u64) -> Option<Vec<u8>> {
        let root = self.object(id).ok()?;
        let mut found = None;
        self.walk(&root, &mut |r| {
            if le32(r.key, 0) == Some(0x10) && r.flags & 1 != 0 {
                found = Some(r.value.to_vec());
                return false;
            }
            true
        })
        .ok()?;
        found
    }

    fn dir_raw(&self, id: u64) -> Result<Vec<u8>, ForensicsError> {
        let root = self.object(id)?;
        let mut bytes = Vec::new();
        let mut pages = 0;
        self.walk_pages(&root, &mut |page, _| {
            bytes.extend_from_slice(page);
            pages += 1;
            pages < RAW_DIR_PAGES
        })?;
        Ok(bytes)
    }

    fn dir_entry(&self, dir: u64, e: &Entry) -> DirEntry {
        let streams = e.named_streams;
        let mut attributes = attribute_list(e.attributes);
        if e.is_dir {
            attributes.retain(|a| *a != "archive");
        }
        let cluster = self.header.cluster_size;
        let mut metadata = vec![
            MetadataField::new("Object ID", format!("{:#x}", e.id)),
            MetadataField::new("Attribute flags", format!("{:#010x}", e.attributes)),
        ];
        if let Some(d) = &e.entry_modified {
            metadata.push(MetadataField::timestamp("Entry modified", d.clone()));
        }
        DirEntry {
            time_basis: None,
            children: (streams > 0).then_some(ChildInfo {
                kind: ChildKind::Ads,
                count: Some(streams),
            }),
            name: e.name.clone(),
            is_dir: e.is_dir,
            logical_size: if e.is_dir { 0 } else { e.size },
            physical_size: if e.is_dir { 0 } else { e.allocated },
            created: e.created.clone(),
            modified: e.modified.clone(),
            accessed: e.accessed.clone(),
            attributes,
            node_id: e.id,
            clusters_used: if e.is_dir {
                0
            } else {
                e.allocated.div_ceil(cluster)
            },
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: metadata,
            extended_attributes: Vec::new(),
            address: if e.is_dir {
                format!("refs:{:x}", e.id)
            } else {
                match e.link_dir {
                    Some(_) => format!("refs:{dir:x}:{:x}:{:x}", e.id, name_hash(&e.name)),
                    None => format!("refs:{dir:x}:{:x}", e.id),
                }
            },
        }
    }

    fn listing(&self, dir: u64) -> Result<Vec<DirEntry>, ForensicsError> {
        let mut out = Vec::new();
        self.each_entry(dir, &mut |mut e| {
            e.node = Vec::new();
            out.push(self.dir_entry(dir, &e));
            true
        })?;
        out.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(out)
    }
}

enum Located {
    Dir(u64),
    File(Box<Entry>),
    Boot,
}

enum Address {
    Dir(u64),
    /// The volume's first sector, shown as a file.
    BootSector,
    /// `link`: the hash of the name, for a hard link (the same file under
    /// several names must not share one address).
    File {
        dir: u64,
        id: u64,
        link: Option<u64>,
    },
}

/// FNV-1a over the name's UTF-16 bytes: tells a file's names apart in an
/// address.
fn name_hash(name: &str) -> u64 {
    name.encode_utf16()
        .flat_map(u16::to_le_bytes)
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        })
}

fn parse_address(addr: &str) -> Option<Address> {
    let rest = addr.strip_prefix("refs:")?;
    if rest == "virtual:boot" {
        return Some(Address::BootSector);
    }
    let mut parts = rest.split(':');
    let first = u64::from_str_radix(parts.next()?, 16).ok()?;
    let Some(id) = parts.next() else {
        return Some(Address::Dir(first));
    };
    Some(Address::File {
        dir: first,
        id: u64::from_str_radix(id, 16).ok()?,
        link: match parts.next() {
            Some(h) => Some(u64::from_str_radix(h, 16).ok()?),
            None => None,
        },
    })
}

/// An object record's block reference (3.x: at 32 of the value).
fn object_ref(value: &[u8]) -> Option<BlockRef> {
    block_ref(value, 32)
}

/// A directory record as an entry (entry records, key type 0x30, only).
fn parse_entry(r: &Record) -> Option<Entry> {
    if le16(r.key, 0)? != 0x30 {
        return None;
    }
    let kind = le16(r.key, 2)?;
    let name = utf16(r.key.get(4..)?);
    if name.is_empty() {
        return None;
    }
    match kind {
        // A directory entry names a directory object (file identifier 0); a
        // hard-linked file is also an entry of type 2, with its identifier
        // first and the directory that holds its record second.
        2 => {
            let file = le64(r.value, 0)?;
            let target = le64(r.value, 8)?;
            Some(Entry {
                name,
                is_dir: file == 0,
                id: if file == 0 { target } else { file },
                link_dir: (file != 0).then_some(target),
                created: filetime(le64(r.value, 16)?),
                modified: filetime(le64(r.value, 24)?),
                entry_modified: filetime(le64(r.value, 32)?),
                accessed: filetime(le64(r.value, 40)?),
                attributes: le32(r.value, 64)?,
                size: 0,
                allocated: 0,
                node: Vec::new(),
                named_streams: 0,
            })
        }
        1 => {
            let mut entry = Entry {
                name,
                is_dir: false,
                id: 0,
                created: None,
                modified: None,
                entry_modified: None,
                accessed: None,
                attributes: 0,
                size: 0,
                allocated: 0,
                node: Vec::new(),
                named_streams: 0,
                link_dir: None,
            };
            fill_from_record(&mut entry, r.value)?;
            let header = usize::from(le16(r.value, 4)?);
            let h = |off: usize| le64(r.value, header.checked_add(off)?);
            entry.created = filetime(h(0)?);
            entry.modified = filetime(h(8)?);
            entry.entry_modified = filetime(h(16)?);
            entry.accessed = filetime(h(24)?);
            Some(entry)
        }
        _ => None,
    }
}

/// Whether the 8-byte-aligned words of `key` (past its first 16 bytes) hold
/// `token`.
fn holds_token(key: &[u8], token: u64) -> bool {
    key.get(16..)
        .unwrap_or_default()
        .chunks_exact(8)
        .any(|w| u64::from_le_bytes(w.try_into().unwrap_or([0; 8])) == token)
}

/// A file's own record (an entry's value, or a hard link's target): the
/// header data of the embedded node starts where the tree header says (40).
/// 3.14: attributes at 32, identifier at 40, size at 48, allocated size at
/// 56. Names and dates of a link stay the link's.
fn fill_from_record(entry: &mut Entry, value: &[u8]) -> Option<()> {
    let header = usize::from(le16(value, 4)?);
    let h = |off: usize| le64(value, header.checked_add(off)?);
    if entry.link_dir.is_none() {
        entry.id = h(40)?;
    }
    entry.attributes = le32(value, header.checked_add(32)?)?;
    entry.size = h(48)?;
    entry.allocated = h(56)?;
    entry.named_streams = count_named_streams(value);
    entry.node = value.to_vec();
    Some(())
}

/// How many named data attributes an embedded file node holds.
fn count_named_streams(value: &[u8]) -> u32 {
    Node::parse(value, 0).map_or(0, |node| {
        node.records()
            .iter()
            .filter(|r| le16(r.key, 12) == Some(ATTR_NAMED_DATA))
            .count() as u32
    })
}

/// The bytes of a resident stream: a header (size at 32, the offset of the
/// data minus 12 at 12 -- 48 on 3.14, so the data starts at 60), then the
/// data.
fn resident_bytes(value: &[u8]) -> Vec<u8> {
    let size = le64(value, 32).unwrap_or(0);
    let start = le32(value, 12)
        .and_then(|o| (o as usize).checked_add(12))
        .unwrap_or(60);
    let data = value.get(start..).unwrap_or_default();
    data[..data.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec()
}

impl FileSystem for ReFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        ATTRIBUTE_NAMES.iter().map(|&(_, n)| n).collect()
    }

    /// ReFS is case-insensitive (it keeps the case of a name, the volume's
    /// upcase table folds it); Windows creates no case-sensitive directory
    /// here.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Insensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let h = &self.header;
        let total = h.sectors.saturating_mul(h.sector_size);
        let mut properties = vec![
            FsProperty::byte_count("totalBytes", total),
            FsProperty::bytes("blockSize", h.cluster_size),
            FsProperty::text("refsVersion", format!("{}.{}", h.major, h.minor)),
            FsProperty::text("refsSerial", format!("{:016X}", h.serial)),
        ];
        if h.container_bytes > 0 {
            properties.push(FsProperty::bytes("refsContainerSize", h.container_bytes));
        }
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: format!("ReFS {}.{}", h.major, h.minor),
            label: self.volume_name(),
            total_bytes: total,
            used_bytes: 0,
            free_bytes: 0,
            properties,
            created: None,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        match self.locate(path, None)? {
            Located::Dir(id) => {
                let mut listing = self.listing(id)?;
                if id == ROOT_DIRECTORY {
                    listing.push(self.boot_entry());
                }
                Ok(listing)
            }
            Located::File(_) | Located::Boot => Err(fs_err("not a directory")),
        }
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        match self.locate(path, address)? {
            Located::Dir(id) => Ok(Box::new(BytesSource::named(
                self.dir_raw(id)?,
                format!("object {id:#x}"),
            ))),
            Located::Boot => Ok(Box::new(PartitionViewSource::new(
                Arc::clone(&self.source),
                0,
                self.header.sector_size,
                BOOT_NAME.to_string(),
            ))),
            Located::File(entry) => {
                let name = entry.name.clone();
                let stream = self
                    .streams(&entry)
                    .into_iter()
                    .find(|(n, _, _)| n.is_empty());
                match stream {
                    Some((_, size, stream)) => self.open_stream(stream, size, name, &entry),
                    // A file with no data attribute is empty; one that has
                    // size and none is damaged, not empty.
                    None if entry.size == 0 => Ok(Box::new(BytesSource::named(Vec::new(), name))),
                    None => Err(fs_err("the file's data attribute is missing")),
                }
            }
        }
    }

    fn root_address(&self) -> String {
        format!("refs:{ROOT_DIRECTORY:x}")
    }

    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        let mut fields = Vec::new();
        let node = match self.locate(path, address)? {
            Located::File(entry) => {
                fields.push(MetadataField::new("File ID", format!("{:#x}", entry.id)));
                if let Some(dir) = entry.link_dir {
                    fields.push(MetadataField::new(
                        "Hard link",
                        format!("record in directory object {dir:#x}"),
                    ));
                }
                let names: Vec<String> = self
                    .streams(&entry)
                    .into_iter()
                    .filter(|(n, _, _)| !n.is_empty())
                    .map(|(n, size, _)| format!(":{n} ({size} bytes)"))
                    .collect();
                if !names.is_empty() {
                    fields.push(MetadataField::new("Named streams", names.join(", ")));
                }
                entry.node
            }
            Located::Dir(id) => self.base_record(id).unwrap_or_default(),
            Located::Boot => Vec::new(),
        };
        if let Some((tag, target)) = reparse_of(&node) {
            let kind = match tag {
                0xA000_000C => "symbolic link".to_string(),
                0xA000_0003 => "mount point".to_string(),
                other => format!("{other:#010x}"),
            };
            fields.push(MetadataField::new("Reparse point", kind));
            if let Some(target) = target {
                fields.push(MetadataField::new("Reparse target", target));
            }
        }
        Ok(fields)
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        match self.locate(path, address)? {
            Located::Dir(id) => self.listing(id),
            Located::File(_) | Located::Boot => Err(fs_err("not a directory")),
        }
    }

    /// A file's named streams, as a small filesystem of their own.
    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        let Some(Address::File { dir, id, link }) = parse_address(address) else {
            return Ok(None);
        };
        let Some(entry) = self.find_by_id(dir, id, link)? else {
            return Ok(None);
        };
        let mut elements = Vec::new();
        for (name, size, stream) in self.streams(&entry) {
            if name.is_empty() {
                continue;
            }
            let shown = format!(":{name}");
            // A stream whose runs cannot be read is left out of the list
            // rather than hiding the others.
            let Ok(opened) = self.open_stream(stream, size, shown.clone(), &entry) else {
                continue;
            };
            let source: Arc<dyn DataSource> = Arc::from(opened);
            elements.push(StaticEntry {
                address: format!("ads:{}", hex(name.as_bytes())),
                attributes: vec!["ADS"],
                source,
                name: shown,
                raw: Vec::new(),
                nested: None,
            });
        }
        Ok((!elements.is_empty())
            .then(|| Box::new(StaticContainer::new(elements)) as Box<dyn FileSystem>))
    }
}

/// The simple uppercase of one UTF-16 unit (what the volume's upcase table
/// does for the names that matter), the unit itself when it has none.
fn upcase(unit: u16) -> u16 {
    let Some(c) = char::from_u32(u32::from(unit)) else {
        return unit;
    };
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u16::try_from(u32::from(u)).unwrap_or(unit),
        _ => unit,
    }
}

/// Where a directory tree key stands against the entry name `target`
/// (upcased): keys are ordered by record type, then, among entry records, by
/// the upcased name.
fn compare_entry_key(key: &[u8], target: &[u16]) -> std::cmp::Ordering {
    let kind = le16(key, 0).unwrap_or(0);
    if kind != 0x30 {
        return kind.cmp(&0x30);
    }
    let name = key.get(4..).unwrap_or_default();
    let units = name
        .chunks_exact(2)
        .map(|c| upcase(u16::from_le_bytes([c[0], c[1]])));
    units.cmp(target.iter().copied())
}

/// The reparse point of a file's (or directory's) embedded node: its tag and,
/// for a symbolic link or a mount point, the target it names. 3.14: a
/// resident attribute 0xC0 whose value holds the REPARSE_DATA_BUFFER at 12
/// (tag, data length u16, reserved u16), then, for a link, the offsets and
/// lengths of the substitute and print names, flags (symlink only) and the
/// names.
fn reparse_of(node: &[u8]) -> Option<(u32, Option<String>)> {
    let node = Node::parse(node, 0)?;
    let record = node
        .records()
        .into_iter()
        .find(|r| le16(r.key, 12) == Some(0xC0) && le32(r.key, 8) == Some(ATTR_RESIDENT))?;
    let v = record.value;
    let tag = le32(v, 12)?;
    let (names, fixed) = match tag {
        0xA000_000C => (20, 12),
        0xA000_0003 => (20, 8),
        _ => return Some((tag, None)),
    };
    let sub_offset = usize::from(le16(v, names)?);
    let sub_length = usize::from(le16(v, names + 2)?);
    let print_offset = usize::from(le16(v, names + 4)?);
    let print_length = usize::from(le16(v, names + 6)?);
    let buffer = v.get(names + fixed..)?;
    // The print name is what the user typed; the substitute name is the
    // target as the system resolves it.
    let pick = |off: usize, len: usize| buffer.get(off..off.checked_add(len)?).map(utf16);
    let target = pick(print_offset, print_length)
        .filter(|t| !t.is_empty())
        .or_else(|| pick(sub_offset, sub_length));
    Some((tag, target))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The superblock's checkpoint block numbers, the newest checkpoint first.
fn checkpoints(
    source: &dyn DataSource,
    header: &Header,
) -> Result<Vec<(u64, u64)>, ForensicsError> {
    let read = |cluster: u64| -> Result<Vec<u8>, ForensicsError> {
        let mut page = vec![0u8; PAGE];
        for i in 0..PAGE_CLUSTERS as u64 {
            let at = cluster
                .checked_add(i)
                .and_then(|c| c.checked_mul(header.cluster_size))
                .ok_or_else(|| fs_err("cluster out of range"))?;
            let part = &mut page[(i * CLUSTER) as usize..((i + 1) * CLUSTER) as usize];
            source
                .read_at(at, part)
                .ok()
                .filter(|&n| n == part.len())
                .ok_or_else(|| fs_err("metadata past the volume"))?;
        }
        Ok(page)
    };
    let superblock = read(SUPERBLOCK_CLUSTER)?;
    if superblock.get(..4) != Some(b"SUPB") {
        return Err(fs_err("no ReFS superblock"));
    }
    let at =
        le32(&superblock, BLOCK_HEADER + 32).ok_or_else(|| fs_err("damaged superblock"))? as usize;
    let count = (le32(&superblock, BLOCK_HEADER + 36).unwrap_or(0) as usize).min(MAX_REFS);
    let mut found = Vec::new();
    for i in 0..count {
        let Some(number) = at.checked_add(i * 8).and_then(|o| le64(&superblock, o)) else {
            break;
        };
        // 3.14: the checkpoint's sequence number heads its trailer (96).
        if let Ok(page) = read(number) {
            if page.get(..4) == Some(b"CHKP") && le64(&page, 32) == Some(number) {
                found.push((le64(&page, 96).unwrap_or(0), number));
            }
        }
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.0));
    if found.is_empty() {
        return Err(fs_err("no readable ReFS checkpoint"));
    }
    Ok(found)
}

/// A checkpoint's table references: the offsets array of its trailer (3.14:
/// count at 144, offsets from 148), each pointing to a 4-number reference.
fn table_refs(checkpoint: &[u8]) -> Vec<BlockRef> {
    let count = (le32(checkpoint, 144).unwrap_or(0) as usize).min(MAX_REFS);
    (0..count)
        .filter_map(|i| le32(checkpoint, 148 + i * 4))
        .filter(|&o| o != 0)
        .filter_map(|o| block_ref(checkpoint, o as usize))
        .filter(|r| r[0] != 0)
        .collect()
}

impl ReFs {
    fn open(source: Arc<dyn DataSource>) -> Result<Self, ForensicsError> {
        let head = source
            .read_range(0..512)
            .map_err(|e| fs_err(format!("volume header: {e}")))?;
        let header = parse_header(&head).ok_or_else(|| fs_err("not a ReFS volume"))?;
        if header.major != 3 {
            return Err(fs_err(format!(
                "ReFS {}.{}: only format 3.x is read",
                header.major, header.minor
            )));
        }
        if header.cluster_size != CLUSTER {
            return Err(fs_err(format!(
                "ReFS with {}-byte clusters: only 4096 is read",
                header.cluster_size
            )));
        }
        let mut last = fs_err("no ReFS checkpoint could be used");
        for (_, number) in checkpoints(source.as_ref(), &header)? {
            match Self::from_checkpoint(Arc::clone(&source), header.clone(), number) {
                Ok(fs) => return Ok(fs),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn from_checkpoint(
        source: Arc<dyn DataSource>,
        header: Header,
        number: u64,
    ) -> Result<Self, ForensicsError> {
        let mut fs = ReFs {
            source,
            header,
            containers: HashMap::new(),
            shift: None,
            container_clusters: 0,
            first_container: 0,
            objects: [0; PAGE_CLUSTERS],
            cache: Mutex::new(HashMap::new()),
            names: Mutex::new(HashMap::new()),
        };
        let mut page = vec![0u8; PAGE];
        for i in 0..PAGE_CLUSTERS as u64 {
            fs.read_cluster(
                number + i,
                &mut page[(i * CLUSTER) as usize..((i + 1) * CLUSTER) as usize],
            )?;
        }
        let refs = table_refs(&page);
        // The container table is referenced by physical numbers: find it
        // among the references (the others are virtual and read as noise).
        let containers = refs.iter().find(|r| {
            fs.page_with(r, false)
                .is_ok_and(|p| le64(&p, 72) == Some(TABLE_CONTAINERS))
        });
        if let Some(root) = containers {
            fs.load_containers(root)?;
        }
        let objects = refs
            .iter()
            .find(|r| {
                fs.page(r)
                    .is_ok_and(|p| le64(&p, 72) == Some(TABLE_OBJECTS))
            })
            .ok_or_else(|| fs_err("no object table in the checkpoint"))?;
        fs.objects = *objects;
        // The root directory must exist for the volume to be browsable.
        fs.object(ROOT_DIRECTORY)?;
        Ok(fs)
    }

    fn load_containers(&mut self, root: &BlockRef) -> Result<(), ForensicsError> {
        let mut containers = HashMap::new();
        let mut size = 0u64;
        let mut error = None;
        // The physical tree: read without the (still empty) container map.
        let mut stack = vec![(*root, 0usize)];
        let mut seen = HashSet::new();
        while let Some((r, depth)) = stack.pop() {
            if depth > MAX_DEPTH || seen.len() >= MAX_PAGES || !seen.insert(r[0]) {
                return Err(fs_err("container table too deep, too large or cyclic"));
            }
            let page = self.page_with(&r, false)?;
            let node = Node::parse(&page, BLOCK_HEADER)
                .ok_or_else(|| fs_err("damaged container table"))?;
            if node.is_branch() {
                let children: Vec<BlockRef> = node
                    .records()
                    .iter()
                    .filter_map(|rec| block_ref(rec.value, 0))
                    .collect();
                stack.extend(children.into_iter().rev().map(|c| (c, depth + 1)));
                continue;
            }
            for rec in node.records() {
                // Container record: identifier at 0, first cluster at 144,
                // size in clusters at 152.
                let (Some(id), Some(start), Some(clusters)) = (
                    le64(rec.value, 0),
                    le64(rec.value, 144),
                    le64(rec.value, 152),
                ) else {
                    error = Some(fs_err("damaged container record"));
                    continue;
                };
                if containers.len() >= MAX_CONTAINERS {
                    return Err(fs_err("too many containers"));
                }
                size = size.max(clusters);
                containers.insert(id, start);
            }
        }
        if containers.is_empty() {
            return Err(error.unwrap_or_else(|| fs_err("empty container table")));
        }
        if size == 0 || !size.is_power_of_two() || size >= 1 << 40 {
            return Err(fs_err("unexpected container size"));
        }
        self.container_clusters = size;
        self.shift = Some(size.trailing_zeros() + 1);
        self.first_container = containers.keys().copied().min().unwrap_or(0);
        self.containers = containers;
        Ok(())
    }
}

pub struct ReFsParser;

impl FileSystemParser for ReFsParser {
    fn name(&self) -> &'static str {
        "ReFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        probe_signature(source, 0)
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        Ok(Box::new(ReFs::open(source)?))
    }
}

#[cfg(test)]
mod tests;
