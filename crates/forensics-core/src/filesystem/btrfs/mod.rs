//! Btrfs (Fedora's default since 33, openSUSE, Synology...). Read-only,
//! hand-written like `ext`, little-endian throughout; the layout is the one
//! the kernel's "On-disk Format" documentation gives.
//!
//! **Superblock** at 64 KiB (`_BHRfS_M`): the logical address of the *root
//! tree* and of the *chunk tree*, the node size, and `sys_chunk_array`, the few
//! chunks (logical -> physical) needed to read the chunk tree itself. The chunk
//! tree then gives every other chunk: a logical address maps to
//! `stripe[0].offset + (logical - chunk start)` -- right for the single, DUP and
//! (one-device) RAID1 profiles; a striped profile (RAID0/5/6/10) or a volume
//! of several devices is refused rather than guessed.
//!
//! **Trees** are B-trees of one node size. A node is a 101-byte header (the
//! level at 100, the item count at 96) then, in a leaf, 25-byte items (key
//! `objectid u64, type u8, offset u64`, data offset from the end of the
//! header, size), in an internal node 33-byte key pointers (key, child's
//! logical address, generation). Everything is found by a ranged descent
//! (`Tree::range`): the *root tree* names every subtree (`ROOT_ITEM`, type
//! 132, the object id being the tree's); the top-level subvolume is tree 5.
//!
//! **Subvolumes are directories**: a directory entry (`DIR_INDEX`, type 96)
//! whose location key is a `ROOT_ITEM` is the root directory (inode 256) of
//! another tree, listed as a folder of the tree that holds it (Fedora's `root`
//! and `home`, and every snapshot). Addresses are `btrfs:<tree>:<inode>`.
//!
//! **Content**: `EXTENT_DATA` items keyed by file offset -- *inline* (the bytes
//! are in the item), *regular* (a logical address, an offset in it and a
//! length) or *prealloc* (zeros); a missing range is a hole. A compressed
//! extent (zlib, zstd) is compressed whole and decompressed on read, the last
//! one kept. Checksums are not verified; deleted files are not recovered
//! (copy-on-write may leave old trees; not read).
//!
//! Bounded: nodes are cached (a fixed number), the descent depth and the number
//! of extents per file are capped, and no allocation follows a size on disk
//! without one of them.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::{Arc, Mutex, PoisonError};

use super::{
    path_segments, DirEntry, FileSystem, FileSystemParser, FsInfo, FsProperty, MetadataField,
    NameCompare, TimeBasis,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

const SB_OFFSET: u64 = 0x10000;
const MAGIC: &[u8; 8] = b"_BHRfS_M";
const HEADER: usize = 101;
const MAX_LEVEL: u8 = 9;
const MAX_NODE: u64 = 64 * 1024;
const MAX_EXTENTS: usize = 8 * 1024 * 1024;
const MAX_VISITS: u32 = 4_000_000;
const NODE_CACHE: usize = 2048;
const MAX_EXTENT_RAM: u64 = 128 * 1024 * 1024;
/// The most a compressed extent takes on disk (the kernel's
/// `BTRFS_MAX_COMPRESSED`, 128 KiB), with room.
const MAX_COMPRESSED_DISK: u64 = 1 << 20;

const FS_TREE: u64 = 5;
const ROOT_DIR_INODE: u64 = 256;
const T_INODE_ITEM: u8 = 1;
const T_DIR_INDEX: u8 = 96;
const T_EXTENT_DATA: u8 = 108;
const T_ROOT_ITEM: u8 = 132;
const T_CHUNK_ITEM: u8 = 228;
const CHUNK_TREE_OBJECTID: u64 = 256;
const RAID_STRIPED: u64 = 0x8 | 0x40 | 0x80 | 0x100;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

/// `(objectid, type, offset)`, ordered as the trees are.
type Key = (u64, u8, u64);

fn key_at(b: &[u8], at: usize) -> Key {
    (
        le64(b, at),
        b.get(at + 8).copied().unwrap_or(0),
        le64(b, at + 9),
    )
}

#[derive(Debug, Clone)]
struct Superblock {
    fsid: [u8; 16],
    generation: u64,
    root: u64,
    chunk_root: u64,
    total_bytes: u64,
    bytes_used: u64,
    num_devices: u64,
    sector_size: u64,
    node_size: u64,
    incompat: u64,
    csum_type: u16,
    label: String,
    sys_chunks: Vec<u8>,
}

impl Superblock {
    fn parse(source: &dyn DataSource) -> Result<Self, ForensicsError> {
        let b = source
            .read_range(SB_OFFSET..SB_OFFSET + 4096)
            .map_err(|e| fs_err(e.to_string()))?;
        if b.len() < 2859 || &b[64..72] != MAGIC {
            return Err(fs_err("not a Btrfs superblock"));
        }
        let node_size = u64::from(le32(&b, 148));
        let sector_size = u64::from(le32(&b, 144));
        let sys_len = le32(&b, 160) as usize;
        if !node_size.is_power_of_two()
            || !(4096..=MAX_NODE).contains(&node_size)
            || !sector_size.is_power_of_two()
            || sector_size < 512
            || sys_len > 2048
            || le64(&b, 80) == 0
            || le64(&b, 88) == 0
        {
            return Err(fs_err("Btrfs: invalid superblock"));
        }
        let mut fsid = [0u8; 16];
        fsid.copy_from_slice(&b[32..48]);
        Ok(Self {
            fsid,
            generation: le64(&b, 72),
            root: le64(&b, 80),
            chunk_root: le64(&b, 88),
            total_bytes: le64(&b, 112),
            bytes_used: le64(&b, 120),
            num_devices: le64(&b, 136),
            sector_size,
            node_size,
            incompat: le64(&b, 188),
            csum_type: le16(&b, 196),
            label: String::from_utf8_lossy(
                &b[299..555]
                    .iter()
                    .copied()
                    .take_while(|&c| c != 0)
                    .collect::<Vec<u8>>(),
            )
            .into_owned(),
            sys_chunks: b[811..811 + sys_len].to_vec(),
        })
    }
}

pub struct BtrfsParser;

impl FileSystemParser for BtrfsParser {
    fn name(&self) -> &'static str {
        "Btrfs"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Superblock::parse(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let sb = Superblock::parse(source.as_ref())?;
        if sb.num_devices > 1 {
            return Err(fs_err(
                "Btrfs: volumes of several devices are not supported",
            ));
        }
        let fs = BtrfsFs {
            source,
            sb,
            chunks: Mutex::new(BTreeMap::new()),
            cache: Mutex::new(HashMap::new()),
            roots: Mutex::new(HashMap::new()),
        };
        fs.load_chunks()?;
        Ok(Box::new(BtrfsVolume(Arc::new(fs))))
    }
}

#[derive(Debug, Clone, Copy)]
struct Chunk {
    length: u64,
    physical: u64,
}

/// What a tree search hands back for one item.
type Item<'a> = (Key, &'a [u8]);

pub struct BtrfsFs {
    source: Arc<dyn DataSource>,
    sb: Superblock,
    /// logical start -> chunk.
    chunks: Mutex<BTreeMap<u64, Chunk>>,
    cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
    /// tree id -> logical address of its root node.
    roots: Mutex<HashMap<u64, u64>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl BtrfsFs {
    /// The chunks of `sys_chunk_array`, then the chunk tree's.
    fn load_chunks(&self) -> Result<(), ForensicsError> {
        let a = &self.sb.sys_chunks;
        let mut at = 0usize;
        while at + 17 + 48 <= a.len() {
            let key = key_at(a, at);
            let chunk = &a[at + 17..];
            let stripes = usize::from(le16(chunk, 44));
            let size = 48 + stripes * 32;
            if key.1 != T_CHUNK_ITEM || stripes == 0 || size > chunk.len() {
                break;
            }
            self.add_chunk(key.2, chunk)?;
            at += 17 + size;
        }
        let mut found: Vec<(u64, Vec<u8>)> = Vec::new();
        self.range(
            self.sb.chunk_root,
            (CHUNK_TREE_OBJECTID, T_CHUNK_ITEM, 0),
            (CHUNK_TREE_OBJECTID, T_CHUNK_ITEM, u64::MAX),
            &mut |(k, d)| {
                found.push((k.2, d.to_vec()));
                true
            },
        )?;
        for (start, data) in found {
            self.add_chunk(start, &data)?;
        }
        if lock(&self.chunks).is_empty() {
            return Err(fs_err("Btrfs: no chunk could be read"));
        }
        Ok(())
    }

    fn add_chunk(&self, start: u64, c: &[u8]) -> Result<(), ForensicsError> {
        let length = le64(c, 0);
        let kind = le64(c, 24);
        if kind & RAID_STRIPED != 0 {
            return Err(fs_err(
                "Btrfs: a striped profile (RAID0/5/6/10) is not supported",
            ));
        }
        if le16(c, 44) == 0 || c.len() < 48 + 32 {
            return Ok(());
        }
        lock(&self.chunks).insert(
            start,
            Chunk {
                length,
                physical: le64(c, 48 + 8),
            },
        );
        Ok(())
    }

    /// `len` bytes at a logical address, read chunk by chunk.
    fn read_logical(&self, mut logical: u64, mut len: u64) -> Result<Vec<u8>, ForensicsError> {
        let mut out = Vec::new();
        while len > 0 {
            let (start, chunk) = {
                let chunks = lock(&self.chunks);
                let (s, c) = chunks
                    .range(..=logical)
                    .next_back()
                    .ok_or_else(|| fs_err("Btrfs: address outside every chunk"))?;
                (*s, *c)
            };
            let within = logical - start;
            if within >= chunk.length {
                return Err(fs_err("Btrfs: address outside every chunk"));
            }
            let n = len.min(chunk.length - within);
            let at = chunk
                .physical
                .checked_add(within)
                .ok_or_else(|| fs_err("Btrfs: address overflow"))?;
            let end = at
                .checked_add(n)
                .ok_or_else(|| fs_err("Btrfs: address overflow"))?;
            let got = self
                .source
                .read_range(at..end)
                .map_err(|e| fs_err(format!("read error: {e}")))?;
            // Past the end of the image (a truncated acquisition): what is not
            // there is not zeros.
            if (got.len() as u64) < n {
                return Err(fs_err("Btrfs: data past the end of the image"));
            }
            out.extend_from_slice(&got);
            logical += n;
            len -= n;
        }
        Ok(out)
    }

    fn node(&self, logical: u64) -> Result<Arc<Vec<u8>>, ForensicsError> {
        if let Some(n) = lock(&self.cache).get(&logical) {
            return Ok(Arc::clone(n));
        }
        let b = self.read_logical(logical, self.sb.node_size)?;
        if b.len() < HEADER || le64(&b, 48) != logical {
            return Err(fs_err("Btrfs: not a tree node"));
        }
        let b = Arc::new(b);
        let mut cache = lock(&self.cache);
        if cache.len() >= NODE_CACHE {
            cache.clear();
        }
        cache.insert(logical, Arc::clone(&b));
        Ok(b)
    }

    /// Calls `f` with every item of the tree rooted at `root` whose key is in
    /// `[from, to]`, in order; `f` returns `false` to stop.
    fn range(
        &self,
        root: u64,
        from: Key,
        to: Key,
        f: &mut dyn FnMut(Item) -> bool,
    ) -> Result<(), ForensicsError> {
        let mut visits = 0;
        self.descend(root, None, from, to, f, &mut visits)
            .map(|_| ())
    }

    /// Returns whether to go on.
    fn descend(
        &self,
        at: u64,
        level: Option<u8>,
        from: Key,
        to: Key,
        f: &mut dyn FnMut(Item) -> bool,
        visits: &mut u32,
    ) -> Result<bool, ForensicsError> {
        *visits += 1;
        if *visits > MAX_VISITS {
            return Err(fs_err("Btrfs: tree walk too long"));
        }
        let node = self.node(at)?;
        let lvl = node[100];
        let count = le32(&node, 96) as usize;
        if lvl > MAX_LEVEL || level.is_some_and(|l| lvl + 1 != l) {
            return Err(fs_err("Btrfs: damaged tree node"));
        }
        if lvl == 0 {
            for i in 0..count.min((node.len() - HEADER) / 25) {
                let it = HEADER + i * 25;
                let key = key_at(&node, it);
                if key > to {
                    return Ok(false);
                }
                if key < from {
                    continue;
                }
                let off = HEADER + le32(&node, it + 17) as usize;
                let size = le32(&node, it + 21) as usize;
                let Some(data) = node.get(off..off.saturating_add(size)) else {
                    continue;
                };
                if !f((key, data)) {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let n = count.min((node.len() - HEADER) / 33);
        for i in 0..n {
            let p = HEADER + i * 33;
            let key = key_at(&node, p);
            if key > to {
                return Ok(false);
            }
            // The child covers [key, next key): skip it when it ends before `from`.
            if i + 1 < n && key_at(&node, p + 33) <= from {
                continue;
            }
            if !self.descend(le64(&node, p + 17), Some(lvl), from, to, f, visits)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The root node of tree `id`.
    fn tree_root(&self, id: u64) -> Result<u64, ForensicsError> {
        if let Some(r) = lock(&self.roots).get(&id) {
            return Ok(*r);
        }
        let mut found = None;
        self.range(
            self.sb.root,
            (id, T_ROOT_ITEM, 0),
            (id, T_ROOT_ITEM, u64::MAX),
            &mut |(_, d)| {
                found = Some(le64(d, 176));
                true
            },
        )?;
        let r = found
            .filter(|&r| r != 0)
            .ok_or_else(|| fs_err(format!("Btrfs: no tree {id}")))?;
        lock(&self.roots).insert(id, r);
        Ok(r)
    }

    fn inode(&self, tree: u64, ino: u64) -> Result<Inode, ForensicsError> {
        let root = self.tree_root(tree)?;
        let mut out = None;
        self.range(
            root,
            (ino, T_INODE_ITEM, 0),
            (ino, T_INODE_ITEM, 0),
            &mut |(_, d)| {
                out = Some(Inode::parse(tree, ino, d));
                false
            },
        )?;
        out.ok_or_else(|| fs_err(format!("Btrfs: no inode {ino}")))
    }

    /// The entries of a directory: name, the tree and inode they lead to.
    fn children(&self, tree: u64, dir: u64) -> Result<Vec<(String, u64, u64)>, ForensicsError> {
        let root = self.tree_root(tree)?;
        let mut out = Vec::new();
        let mut err = None;
        self.range(
            root,
            (dir, T_DIR_INDEX, 0),
            (dir, T_DIR_INDEX, u64::MAX),
            &mut |(_, d)| {
                let name_len = usize::from(le16(d, 27));
                let Some(name) = d.get(30..30 + name_len) else {
                    return true;
                };
                let loc = key_at(d, 0);
                let name = String::from_utf8_lossy(name).into_owned();
                if loc.1 == T_ROOT_ITEM {
                    // A subvolume: the root directory of tree `loc.0`.
                    match self.subvolume_root_dir(loc.0) {
                        Ok(r) => out.push((name, loc.0, r)),
                        Err(e) => err = Some(e),
                    }
                } else if loc.1 == T_INODE_ITEM {
                    out.push((name, tree, loc.0));
                }
                out.len() < 50_000_000
            },
        )?;
        let _ = err; // a subvolume whose root is unreadable is left out
        Ok(out)
    }

    fn subvolume_root_dir(&self, id: u64) -> Result<u64, ForensicsError> {
        let mut dir = ROOT_DIR_INODE;
        self.range(
            self.sb.root,
            (id, T_ROOT_ITEM, 0),
            (id, T_ROOT_ITEM, u64::MAX),
            &mut |(_, d)| {
                dir = le64(d, 168).max(1);
                true
            },
        )?;
        Ok(dir)
    }

    fn lookup(&self, tree: u64, dir: u64, name: &str) -> Result<(u64, u64), ForensicsError> {
        self.children(tree, dir)?
            .into_iter()
            .find(|(n, ..)| n == name)
            .map(|(_, t, i)| (t, i))
            .ok_or_else(|| fs_err(format!("no such entry: {name}")))
    }

    fn resolve(&self, segments: &[&str]) -> Result<(u64, u64), ForensicsError> {
        let mut cur = (FS_TREE, ROOT_DIR_INODE);
        for seg in segments {
            cur = self.lookup(cur.0, cur.1, seg)?;
        }
        Ok(cur)
    }

    fn to_dir_entry(&self, name: String, inode: &Inode) -> DirEntry {
        let mut attributes = Vec::new();
        if inode.mode & S_IFMT == S_IFLNK {
            attributes.push("symlink");
        }
        if !inode.is_dir() && inode.nlink > 1 {
            attributes.push("hard link");
        }
        DirEntry {
            time_basis: None,
            children: None,
            name,
            is_dir: inode.is_dir(),
            logical_size: inode.size,
            physical_size: inode.nbytes,
            created: inode.otime.clone(),
            modified: inode.mtime.clone(),
            accessed: inode.atime.clone(),
            attributes,
            node_id: inode.ino,
            clusters_used: inode.nbytes / self.sb.sector_size.max(1),
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: metadata_fields(inode),
            extended_attributes: Vec::new(),
            address: format!("btrfs:{}:{}", inode.tree, inode.ino),
        }
    }

    /// A file's extents.
    fn extents(&self, tree: u64, ino: u64) -> Result<Vec<FileExtent>, ForensicsError> {
        let root = self.tree_root(tree)?;
        let mut out = Vec::new();
        self.range(
            root,
            (ino, T_EXTENT_DATA, 0),
            (ino, T_EXTENT_DATA, u64::MAX),
            &mut |((_, _, off), d)| {
                if d.len() >= 21 {
                    let kind = d[20];
                    let ex = FileExtent {
                        file_off: off,
                        ram_bytes: le64(d, 8),
                        compression: d[16],
                        kind,
                        disk_bytenr: le64(d, 21),
                        disk_len: le64(d, 29),
                        offset: le64(d, 37),
                        num_bytes: le64(d, 45),
                        inline: (kind == 0).then(|| d[21..].to_vec()),
                    };
                    out.push(ex);
                }
                out.len() < MAX_EXTENTS
            },
        )?;
        Ok(out)
    }

    fn open_inode(self: &Arc<Self>, inode: &Inode) -> Result<Box<dyn DataSource>, ForensicsError> {
        let name = format!("inode {}", inode.ino);
        match inode.mode & S_IFMT {
            S_IFREG | S_IFLNK => {}
            _ => return Ok(Box::new(BytesSource::named(Vec::new(), name))),
        }
        let extents = self.extents(inode.tree, inode.ino)?;
        Ok(Box::new(BtrfsFile {
            fs: Arc::clone(self),
            extents,
            size: inode.size,
            last: Mutex::new(None),
            metadata: SourceMetadata {
                display_name: name,
                backend_kind: BackendKind::FsFile,
                origin_path: None,
                size: inode.size,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: self.source.metadata().readonly_verified,
                // The file's dates, as the other volumes' file sources carry them.
                platform_attributes: [
                    ("created", &inode.otime),
                    ("modified", &inode.mtime),
                    ("accessed", &inode.atime),
                ]
                .into_iter()
                .filter_map(|(k, v)| v.clone().map(|v| (k.to_string(), v)))
                .collect(),
            },
        }))
    }
}

#[derive(Debug, Clone)]
struct FileExtent {
    file_off: u64,
    ram_bytes: u64,
    compression: u8,
    /// 0 inline, 1 regular, 2 prealloc.
    kind: u8,
    disk_bytenr: u64,
    disk_len: u64,
    offset: u64,
    num_bytes: u64,
    inline: Option<Vec<u8>>,
}

impl FileExtent {
    /// The file bytes this extent covers.
    fn len(&self) -> u64 {
        if self.kind == 0 {
            self.ram_bytes
        } else {
            self.num_bytes
        }
    }
}

fn decompress(kind: u8, data: &[u8], ram: u64) -> Result<Vec<u8>, ForensicsError> {
    if ram > MAX_EXTENT_RAM {
        return Err(fs_err("Btrfs: extent too large"));
    }
    let mut out = Vec::with_capacity(ram.min(1 << 20) as usize);
    match kind {
        0 => return Ok(data.to_vec()),
        1 => {
            flate2::read::ZlibDecoder::new(data)
                .take(ram)
                .read_to_end(&mut out)
                .map_err(|e| fs_err(format!("Btrfs: zlib: {e}")))?;
        }
        3 => {
            ruzstd::decoding::StreamingDecoder::new(data)
                .map_err(|e| fs_err(format!("Btrfs: zstd: {e}")))?
                .take(ram)
                .read_to_end(&mut out)
                .map_err(|e| fs_err(format!("Btrfs: zstd: {e}")))?;
        }
        _ => return Err(fs_err("Btrfs: LZO compression is not supported")),
    }
    // The tail of an extent that decompresses short is zeros.
    if (out.len() as u64) < ram {
        out.resize(ram as usize, 0);
    }
    Ok(out)
}

struct BtrfsFile {
    fs: Arc<BtrfsFs>,
    extents: Vec<FileExtent>,
    size: u64,
    /// The last compressed extent read: (index, bytes).
    last: Mutex<Option<(usize, Arc<Vec<u8>>)>>,
    metadata: SourceMetadata,
}

impl BtrfsFile {
    fn extent_bytes(&self, i: usize, from: u64, buf: &mut [u8]) -> Result<(), ForensicsError> {
        let e = &self.extents[i];
        match (e.kind, e.compression) {
            (2, _) => buf.fill(0),
            (0, c) => {
                let data = e.inline.as_deref().unwrap_or_default();
                let bytes = if c == 0 {
                    std::borrow::Cow::Borrowed(data)
                } else {
                    std::borrow::Cow::Owned(decompress(c, data, e.ram_bytes)?)
                };
                copy_range(&bytes, from, buf);
            }
            (_, 0) => {
                if e.disk_bytenr == 0 {
                    buf.fill(0);
                } else {
                    let at = e
                        .disk_bytenr
                        .checked_add(e.offset)
                        .and_then(|a| a.checked_add(from))
                        .ok_or_else(|| fs_err("Btrfs: extent address overflow"))?;
                    let b = self.fs.read_logical(at, buf.len() as u64)?;
                    buf.copy_from_slice(&b);
                }
            }
            (_, c) => {
                // A compressed extent is at most 128 KiB on disk: a record
                // saying more is damaged, not read whole.
                if e.disk_len > MAX_COMPRESSED_DISK {
                    return Err(fs_err("Btrfs: compressed extent too large"));
                }
                let bytes = {
                    let mut last = lock(&self.last);
                    match last.as_ref() {
                        Some((j, b)) if *j == i => Arc::clone(b),
                        _ => {
                            let raw = self.fs.read_logical(e.disk_bytenr, e.disk_len)?;
                            let b = Arc::new(decompress(c, &raw, e.ram_bytes)?);
                            *last = Some((i, Arc::clone(&b)));
                            b
                        }
                    }
                };
                copy_range(&bytes, e.offset.saturating_add(from), buf);
            }
        }
        Ok(())
    }
}

/// `data[at..]` into `buf`, zeros past its end.
fn copy_range(data: &[u8], at: u64, buf: &mut [u8]) {
    let at = usize::try_from(at).unwrap_or(usize::MAX).min(data.len());
    let n = buf.len().min(data.len() - at);
    buf[..n].copy_from_slice(&data[at..at + n]);
    buf[n..].fill(0);
}

impl DataSource for BtrfsFile {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        let buf = &mut buf[..want];
        buf.fill(0); // a hole reads as zeros
        let mut done = 0usize;
        // The first extent that may cover `offset`.
        let mut i = self
            .extents
            .partition_point(|e| e.file_off.saturating_add(e.len()) <= offset);
        while done < want && i < self.extents.len() {
            let e = &self.extents[i];
            let pos = offset + done as u64;
            if e.file_off > pos {
                // A hole up to the extent.
                done = ((e.file_off - offset) as usize).min(want);
                continue;
            }
            let from = pos - e.file_off;
            if from >= e.len() {
                // An extent ending before here (two that overlap: a damaged tree).
                i += 1;
                continue;
            }
            let n = ((e.len() - from) as usize).min(want - done);
            self.extent_bytes(i, from, &mut buf[done..done + n])
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            done += n;
            i += 1;
        }
        Ok(want)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

#[derive(Debug, Clone)]
struct Inode {
    tree: u64,
    ino: u64,
    size: u64,
    nbytes: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    flags: u64,
    generation: u64,
    atime: Option<String>,
    ctime: Option<String>,
    mtime: Option<String>,
    otime: Option<String>,
}

fn stamp(d: &[u8], at: usize) -> Option<String> {
    let secs = le64(d, at) as i64;
    (secs != 0 || le32(d, at + 8) != 0)
        .then(|| crate::util::unix_seconds_text(secs))
        .flatten()
}

impl Inode {
    fn parse(tree: u64, ino: u64, d: &[u8]) -> Self {
        Self {
            tree,
            ino,
            generation: le64(d, 0),
            size: le64(d, 16),
            nbytes: le64(d, 24),
            nlink: le32(d, 40),
            uid: le32(d, 44),
            gid: le32(d, 48),
            mode: le32(d, 52),
            flags: le64(d, 64),
            atime: stamp(d, 112),
            ctime: stamp(d, 124),
            mtime: stamp(d, 136),
            otime: stamp(d, 148),
        }
    }

    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

const INODE_FLAGS: &[(u64, &str)] = &[
    (0x1, "nodatasum"),
    (0x2, "nodatacow"),
    (0x4, "readonly"),
    (0x8, "nocompress"),
    (0x10, "prealloc"),
    (0x20, "sync"),
    (0x40, "immutable"),
    (0x80, "append"),
    (0x100, "nodump"),
    (0x200, "noatime"),
    (0x400, "dirsync"),
    (0x800, "compress"),
];

fn metadata_fields(i: &Inode) -> Vec<MetadataField> {
    let mut f = vec![
        MetadataField::new("Owner UID", i.uid.to_string()),
        MetadataField::new("Group GID", i.gid.to_string()),
        MetadataField::new("Permissions", format!("{:04o}", i.mode & 0o7777)),
        MetadataField::new("Link count", i.nlink.to_string()),
        MetadataField::new("Subvolume", i.tree.to_string()),
        MetadataField::new("Generation", i.generation.to_string()),
    ];
    if let Some(c) = &i.ctime {
        f.push(MetadataField::timestamp("Inode change time (ctime)", c));
    }
    let names: Vec<&str> = INODE_FLAGS
        .iter()
        .filter(|&&(bit, _)| i.flags & bit != 0)
        .map(|&(_, n)| n)
        .collect();
    if !names.is_empty() {
        f.push(MetadataField::new("Flags", names.join(", ")));
    }
    f
}

fn features(incompat: u64) -> String {
    const NAMES: &[(u64, &str)] = &[
        (0x1, "mixed-backref"),
        (0x2, "default-subvol"),
        (0x4, "mixed-groups"),
        (0x8, "compress-lzo"),
        (0x10, "compress-zstd"),
        (0x20, "big-metadata"),
        (0x40, "extended-iref"),
        (0x80, "raid56"),
        (0x100, "skinny-metadata"),
        (0x200, "no-holes"),
        (0x400, "metadata-uuid"),
        (0x800, "raid1c34"),
        (0x1000, "zoned"),
    ];
    let mut v: Vec<String> = NAMES
        .iter()
        .filter(|&&(b, _)| incompat & b != 0)
        .map(|&(_, n)| n.to_string())
        .collect();
    let unknown = incompat & !NAMES.iter().fold(0, |a, &(b, _)| a | b);
    if unknown != 0 {
        v.push(format!("0x{unknown:X}"));
    }
    v.join(", ")
}

fn parse_address(addr: &str) -> Option<(u64, u64)> {
    let (t, i) = addr.strip_prefix("btrfs:")?.split_once(':')?;
    Some((t.parse().ok()?, i.parse().ok()?))
}

/// The `FileSystem` handed to the registry: needs `Arc<BtrfsFs>` to open files,
/// so the volume is wrapped.
struct BtrfsVolume(Arc<BtrfsFs>);

impl FileSystem for BtrfsVolume {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["symlink", "hard link"]
    }

    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let sb = &self.0.sb;
        let used = sb.bytes_used.min(sb.total_bytes);
        let mut p = vec![
            FsProperty::byte_count("totalBytes", sb.total_bytes),
            FsProperty::bytes("blockSize", sb.sector_size),
            FsProperty::bytes("btrfsNodeSize", sb.node_size),
            FsProperty::number("btrfsGeneration", sb.generation),
            FsProperty::number("btrfsDevices", sb.num_devices),
            FsProperty::text("btrfsChecksum", csum_name(sb.csum_type)),
            FsProperty::text("btrfsFeatures", features(sb.incompat)),
        ];
        if sb.fsid != [0; 16] {
            p.push(FsProperty::text(
                "volumeUuid",
                crate::util::uuid_lower(&sb.fsid),
            ));
        }
        // The top-level directory's creation time is the filesystem's.
        let created = self
            .0
            .inode(FS_TREE, ROOT_DIR_INODE)
            .ok()
            .and_then(|i| i.otime)
            .map(|timestamp| super::FsCreated {
                timestamp,
                source: "top-level subvolume (otime)".to_string(),
                basis: TimeBasis::Utc,
            });
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: "Btrfs".to_string(),
            label: (!sb.label.is_empty()).then(|| sb.label.clone()),
            total_bytes: sb.total_bytes,
            used_bytes: used,
            free_bytes: sb.total_bytes - used,
            properties: p,
            created,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let (tree, ino) = self.0.resolve(&path_segments(path))?;
        let dir = self.0.inode(tree, ino)?;
        if !dir.is_dir() {
            return Err(fs_err("Btrfs: not a directory"));
        }
        let mut out = vec![self.0.to_dir_entry(".".into(), &dir)];
        for (name, t, i) in self.0.children(tree, ino)? {
            let Ok(child) = self.0.inode(t, i) else {
                continue;
            };
            out.push(self.0.to_dir_entry(name, &child));
        }
        out.sort_by(|a, b| {
            super::dot_rank(&a.name)
                .cmp(&super::dot_rank(&b.name))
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
        let (tree, ino) = match address.and_then(parse_address) {
            Some(a) => a,
            None => self.0.resolve(&path_segments(path))?,
        };
        let inode = self.0.inode(tree, ino)?;
        if inode.is_dir() {
            // A directory opened as a file: its names, one per line.
            let names: Vec<String> = self
                .0
                .children(tree, ino)?
                .into_iter()
                .map(|(n, ..)| n)
                .collect();
            return Ok(Box::new(BytesSource::named(
                names.join("\n").into_bytes(),
                format!("inode {ino}"),
            )));
        }
        self.0.open_inode(&inode)
    }

    fn root_address(&self) -> String {
        format!("btrfs:{FS_TREE}:{ROOT_DIR_INODE}")
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        let (tree, ino) = match address.and_then(parse_address) {
            Some(a) => a,
            None => self.0.resolve(&path_segments(path))?,
        };
        Ok(self
            .0
            .children(tree, ino)?
            .into_iter()
            .filter_map(|(n, t, i)| self.0.inode(t, i).ok().map(|c| self.0.to_dir_entry(n, &c)))
            .collect())
    }
}

fn csum_name(t: u16) -> &'static str {
    match t {
        0 => "crc32c",
        1 => "xxhash",
        2 => "sha256",
        3 => "blake2",
        _ => "unknown",
    }
}
