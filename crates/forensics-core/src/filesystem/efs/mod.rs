//! EFS, the "Extent File System" of SGI's IRIX before XFS (the default of
//! IRIX 5.x and earlier, still on many Indy/Indigo disks). Read-only,
//! hand-written like `ext`; the layout is the one Linux's `fs/efs` documents.
//! Everything is big-endian, in **512-byte blocks**.
//!
//! **Superblock** at block 1 (`fs_magic` `0x072959`, or `0x07295A` for a
//! grown filesystem): size, the first cylinder group's block (`fs_firstcg`),
//! blocks per group (`fs_cgfsize`), inode blocks per group (`fs_cgisize`),
//! number of groups. **Inodes** are 128 bytes, four per block, at the start
//! of each group: inode `n` is in group `n / (cgisize * 4)`, block
//! `firstcg + group * cgfsize + (n % (cgisize * 4)) / 4`, slot `n & 3`; the
//! root is inode 2.
//!
//! **Content** is a list of *extents* (8 bytes: a zero magic byte, a 24-bit
//! block, a length byte, a 24-bit file offset in blocks). Up to 12 sit in the
//! inode; with more, the inode's first extent gives (in its offset field) the
//! number of *indirect* extents, each naming blocks that hold 64 extents
//! apiece. A gap between extents is a hole. **Directories** are files of
//! 512-byte blocks (`0xBEEF`, the first-used offset, the slot count, then one
//! byte per slot giving its entry's offset in 2-byte units); an entry is the
//! inode number (4), the name length (1) and the name.
//!
//! Deleted files are not recoverable (the inode is cleared); no
//! `scan_unreachable`. Bounded like the other readers: extents, directory
//! bytes and symlink targets are capped, and an extent outside the volume is
//! an error.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use super::{
    path_segments, DirEntry, FileSystem, FileSystemParser, FsInfo, FsProperty, MetadataField,
    NameCompare, RunFileSource, TimeBasis, RUN_HOLE,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const BLOCK: u64 = 512;
const INODE_SIZE: u64 = 128;
const ROOT_INODE: u32 = 2;
const MAGIC_OLD: u32 = 0x0007_2959;
const MAGIC_NEW: u32 = 0x0007_295A;
const DIRECT_EXTENTS: usize = 12;
const MAX_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SYMLINK: u64 = 1024;
const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFBLK: u16 = 0o060000;
const S_IFLNK: u16 = 0o120000;

fn be16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be24(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 3)
        .map_or(0, |s| u64::from_be_bytes([0, 0, 0, 0, 0, s[0], s[1], s[2]]))
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

#[derive(Debug, Clone)]
struct Superblock {
    size: u64,
    first_cg: u64,
    cg_fsize: u64,
    cg_isize: u64,
    cg_count: u64,
    dirty: u16,
    time: u32,
    label: String,
    free_blocks: u32,
    free_inodes: u32,
}

impl Superblock {
    fn parse(source: &dyn DataSource) -> Result<Self, ForensicsError> {
        let b = source
            .read_range(BLOCK..BLOCK + 128)
            .map_err(|e| fs_err(e.to_string()))?;
        if b.len() < 64 || !matches!(be32(&b, 28), MAGIC_OLD | MAGIC_NEW) {
            return Err(fs_err("not an EFS superblock"));
        }
        let sb = Self {
            size: u64::from(be32(&b, 0)),
            first_cg: u64::from(be32(&b, 4)),
            cg_fsize: u64::from(be32(&b, 8)),
            cg_isize: u64::from(be16(&b, 12)),
            cg_count: u64::from(be16(&b, 18)),
            dirty: be16(&b, 20),
            time: be32(&b, 24),
            label: String::from_utf8_lossy(
                &b[32..38]
                    .iter()
                    .copied()
                    .take_while(|&c| c != 0)
                    .collect::<Vec<u8>>(),
            )
            .into_owned(),
            free_blocks: be32(&b, 48),
            free_inodes: be32(&b, 52),
        };
        // Sizes that cannot be (and would overflow the arithmetic below).
        if sb.size == 0
            || sb.size >= 1 << 31
            || sb.first_cg < 2
            || sb.cg_fsize == 0
            || sb.cg_isize == 0
            || sb.cg_isize > sb.cg_fsize
            || sb.cg_count == 0
            || sb.first_cg >= sb.size
        {
            return Err(fs_err("EFS: invalid geometry"));
        }
        Ok(sb)
    }

    fn inodes_per_group(&self) -> u64 {
        self.cg_isize * 4
    }

    fn inode_offset(&self, n: u32) -> Option<u64> {
        let n = u64::from(n);
        let ipg = self.inodes_per_group();
        let group = n / ipg;
        if group >= self.cg_count {
            return None;
        }
        let block = self.first_cg + group * self.cg_fsize + (n % ipg) / 4;
        (block < self.size).then(|| block * BLOCK + (n & 3) * INODE_SIZE)
    }
}

pub struct EfsParser;

/// Whether `start` (a partition's first byte) holds an EFS superblock, for the
/// partition table's "detected filesystem" column.
pub(crate) fn probe_signature(source: &dyn DataSource, start: u64) -> bool {
    source
        .read_range(start + BLOCK + 28..start + BLOCK + 32)
        .is_ok_and(|b| matches!(be32(&b, 0), MAGIC_OLD | MAGIC_NEW))
}

impl FileSystemParser for EfsParser {
    fn name(&self) -> &'static str {
        "EFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Superblock::parse(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let sb = Superblock::parse(source.as_ref())?;
        Ok(Box::new(EfsFs { source, sb }))
    }
}

#[derive(Debug, Clone, Copy)]
struct Extent {
    block: u64,
    len: u64,
    /// File offset, in blocks.
    off: u64,
}

fn decode_extent(b: &[u8]) -> Option<Extent> {
    (b.len() >= 8 && b[0] == 0).then(|| Extent {
        block: be24(b, 1),
        len: u64::from(b[4]),
        off: be24(b, 5),
    })
}

#[derive(Debug, Clone)]
struct Inode {
    ino: u32,
    mode: u16,
    nlink: i16,
    uid: u16,
    gid: u16,
    size: u64,
    atime: u32,
    mtime: u32,
    ctime: u32,
    generation: u32,
    numextents: usize,
    /// The 96 bytes after the header: extents or device numbers.
    union: Vec<u8>,
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

pub struct EfsFs {
    source: Arc<dyn DataSource>,
    sb: Superblock,
}

fn date(secs: u32) -> Option<String> {
    (secs != 0)
        .then(|| crate::util::unix_seconds_text(i64::from(secs as i32)))
        .flatten()
}

impl EfsFs {
    fn read(&self, off: u64, len: u64) -> Result<Vec<u8>, ForensicsError> {
        self.source
            .read_range(off..off.saturating_add(len))
            .map_err(|e| fs_err(format!("read error: {e}")))
    }

    fn read_inode(&self, ino: u32) -> Result<Inode, ForensicsError> {
        let at = self
            .sb
            .inode_offset(ino)
            .ok_or_else(|| fs_err(format!("EFS: inode {ino} is outside the volume")))?;
        let d = self.read(at, INODE_SIZE)?;
        if d.len() < INODE_SIZE as usize {
            return Err(fs_err("EFS: truncated inode"));
        }
        Ok(Inode {
            ino,
            mode: be16(&d, 0),
            nlink: be16(&d, 2) as i16,
            uid: be16(&d, 4),
            gid: be16(&d, 6),
            size: u64::from(be32(&d, 8)),
            atime: be32(&d, 12),
            mtime: be32(&d, 16),
            ctime: be32(&d, 20),
            generation: be32(&d, 24),
            numextents: usize::from(be16(&d, 28)),
            union: d[32..].to_vec(),
        })
    }

    /// A file's extents, ascending by file offset.
    fn extents(&self, inode: &Inode) -> Result<Vec<Extent>, ForensicsError> {
        let mut out = Vec::new();
        if inode.numextents <= DIRECT_EXTENTS {
            for rec in inode.union.chunks_exact(8).take(inode.numextents) {
                out.extend(decode_extent(rec));
            }
        } else {
            // The first extent's offset field counts the indirect extents.
            let indirect = (be24(&inode.union, 5) as usize).min(DIRECT_EXTENTS);
            'outer: for rec in inode.union.chunks_exact(8).take(indirect) {
                let Some(ind) = decode_extent(rec) else {
                    continue;
                };
                for k in 0..ind.len {
                    let at = (ind.block + k)
                        .checked_mul(BLOCK)
                        .filter(|&a| a < self.sb.size * BLOCK)
                        .ok_or_else(|| fs_err("EFS: indirect extent outside the volume"))?;
                    for rec in self.read(at, BLOCK)?.chunks_exact(8) {
                        if out.len() >= inode.numextents {
                            break 'outer;
                        }
                        out.extend(decode_extent(rec));
                        if out.len() >= inode.numextents {
                            break 'outer;
                        }
                    }
                }
            }
        }
        out.sort_by_key(|e| e.off);
        Ok(out)
    }

    fn runs(&self, extents: &[Extent], size: u64) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let blocks = size.div_ceil(BLOCK);
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut cursor = 0u64;
        for e in extents {
            if e.off >= blocks {
                break;
            }
            if e.len == 0 || e.off + e.len <= cursor {
                continue;
            }
            let skip = cursor.saturating_sub(e.off);
            let off = e.off + skip;
            let len = (e.len - skip).min(blocks - off);
            let block = e.block + skip;
            if block + len > self.sb.size {
                return Err(fs_err("EFS: extent outside the volume"));
            }
            push(&mut runs, RUN_HOLE, (off - cursor) * BLOCK);
            push(&mut runs, block * BLOCK, len * BLOCK);
            cursor = off + len;
        }
        push(&mut runs, RUN_HOLE, (blocks - cursor.min(blocks)) * BLOCK);
        Ok(runs)
    }

    fn read_runs(&self, runs: &[(u64, u64)], cap: u64) -> Result<Vec<u8>, ForensicsError> {
        let mut out = Vec::new();
        for &(off, len) in runs {
            let len = len.min(cap.saturating_sub(out.len() as u64));
            if len == 0 {
                break;
            }
            if off == RUN_HOLE {
                out.resize(out.len() + len as usize, 0);
            } else {
                out.extend_from_slice(&self.read(off, len)?);
            }
        }
        Ok(out)
    }

    fn dir_entries(&self, dir: &Inode) -> Result<Vec<(u32, String)>, ForensicsError> {
        if !dir.is_dir() {
            return Err(fs_err("EFS: not a directory"));
        }
        let size = dir.size.min(MAX_DIR_BYTES);
        let runs = self.runs(&self.extents(dir)?, size)?;
        let data = self.read_runs(&runs, size.div_ceil(BLOCK) * BLOCK)?;
        let mut out = Vec::new();
        for blk in data.chunks_exact(BLOCK as usize) {
            if be16(blk, 0) != 0xBEEF {
                continue;
            }
            for i in 0..usize::from(blk[3]) {
                let off = usize::from(blk[4 + i]) << 1;
                let nl = usize::from(blk.get(off + 4).copied().unwrap_or(0));
                if off == 0 || nl == 0 || off + 5 + nl > blk.len() {
                    continue;
                }
                out.push((
                    be32(blk, off),
                    String::from_utf8_lossy(&blk[off + 5..off + 5 + nl]).into_owned(),
                ));
            }
        }
        Ok(out)
    }

    fn lookup(&self, dir: &Inode, name: &str) -> Result<u32, ForensicsError> {
        self.dir_entries(dir)?
            .into_iter()
            .find(|(_, n)| n != "." && n != ".." && n == name)
            .map(|(i, _)| i)
            .ok_or_else(|| fs_err(format!("no such entry: {name}")))
    }

    fn resolve_dir(&self, segments: &[&str]) -> Result<u32, ForensicsError> {
        let mut cur = ROOT_INODE;
        for seg in segments {
            cur = self.lookup(&self.read_inode(cur)?, seg)?;
        }
        Ok(cur)
    }

    fn find_entry(&self, segments: &[&str]) -> Result<u32, ForensicsError> {
        let (name, parent) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        self.lookup(&self.read_inode(self.resolve_dir(parent)?)?, name)
    }

    fn to_dir_entry(&self, name: String, inode: &Inode) -> DirEntry {
        let mut attributes = Vec::new();
        if inode.mode & S_IFMT == S_IFLNK {
            attributes.push("symlink");
        }
        if !inode.is_dir() && inode.nlink > 1 {
            attributes.push("hard link");
        }
        let blocks: u64 = self
            .extents(inode)
            .map(|e| e.iter().map(|x| x.len).sum())
            .unwrap_or(0);
        DirEntry {
            time_basis: None,
            children: None,
            name,
            is_dir: inode.is_dir(),
            logical_size: inode.size,
            physical_size: blocks * BLOCK,
            created: None,
            modified: date(inode.mtime),
            accessed: date(inode.atime),
            attributes,
            node_id: u64::from(inode.ino),
            clusters_used: blocks,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: metadata_fields(inode),
            extended_attributes: Vec::new(),
            address: format!("efs:inode:{}", inode.ino),
        }
    }

    fn open_inode(&self, inode: &Inode) -> Result<Box<dyn DataSource>, ForensicsError> {
        let name = format!("inode {}", inode.ino);
        if matches!(inode.mode & S_IFMT, S_IFCHR | S_IFBLK) {
            return Ok(Box::new(BytesSource::named(Vec::new(), name)));
        }
        let extents = self.extents(inode)?;
        if inode.mode & S_IFMT == S_IFLNK {
            let size = inode.size.min(MAX_SYMLINK);
            let runs = self.runs(&extents, size)?;
            let mut t = self.read_runs(&runs, size)?;
            t.truncate(size as usize);
            return Ok(Box::new(BytesSource::dated(t, name, date(inode.mtime))));
        }
        let runs = self.runs(&extents, inode.size)?;
        Ok(Box::new(RunFileSource::new(
            Arc::clone(&self.source),
            runs,
            inode.size,
            name,
            None,
            date(inode.mtime),
            date(inode.atime),
        )))
    }
}

fn push(runs: &mut Vec<(u64, u64)>, off: u64, len: u64) {
    if len == 0 {
        return;
    }
    match runs.last_mut() {
        Some((o, l)) if off == RUN_HOLE && *o == RUN_HOLE => *l += len,
        Some((o, l)) if off != RUN_HOLE && *o != RUN_HOLE && *o + *l == off => *l += len,
        _ => runs.push((off, len)),
    }
}

fn metadata_fields(inode: &Inode) -> Vec<MetadataField> {
    let mut f = vec![
        MetadataField::new("Owner UID", inode.uid.to_string()),
        MetadataField::new("Group GID", inode.gid.to_string()),
        MetadataField::new("Permissions", format!("{:04o}", inode.mode & 0o7777)),
        MetadataField::new("Link count", inode.nlink.to_string()),
        MetadataField::new("Extents", inode.numextents.to_string()),
    ];
    if let Some(c) = date(inode.ctime) {
        f.push(MetadataField::timestamp("Inode change time (ctime)", c));
    }
    if inode.generation != 0 {
        f.push(MetadataField::new(
            "File version",
            inode.generation.to_string(),
        ));
    }
    f
}

fn parse_address(addr: &str) -> Option<u32> {
    addr.strip_prefix("efs:inode:")?.parse().ok()
}

impl FileSystem for EfsFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["symlink", "hard link"]
    }

    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let sb = &self.sb;
        let total_bytes = sb.size * BLOCK;
        let free = u64::from(sb.free_blocks).min(sb.size);
        let inodes = sb.cg_count * sb.inodes_per_group();
        let mut p = vec![
            FsProperty::byte_count("totalBytes", total_bytes),
            FsProperty::bytes("blockSize", BLOCK),
            FsProperty::number("totalBlocks", sb.size),
            FsProperty::ratio("freeBlocks", free, sb.size),
            FsProperty::number("inodeCount", inodes),
            FsProperty::ratio("freeInodes", u64::from(sb.free_inodes).min(inodes), inodes),
            FsProperty::bytes("inodeSize", INODE_SIZE),
            FsProperty::number("efsCylinderGroups", sb.cg_count),
            FsProperty::number("blocksPerGroup", sb.cg_fsize),
            FsProperty::flag("extCleanUnmount", sb.dirty == 0),
        ];
        if let Some(t) = date(sb.time) {
            p.push(FsProperty::timestamp("extLastWrite", t));
        }
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: "EFS".to_string(),
            label: (!sb.label.is_empty()).then(|| sb.label.clone()),
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free * BLOCK),
            free_bytes: free * BLOCK,
            properties: p,
            created: None,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let dir = self.read_inode(self.resolve_dir(&path_segments(path))?)?;
        let mut out: Vec<DirEntry> = Vec::new();
        for (ino, name) in self.dir_entries(&dir)? {
            let Ok(child) = self.read_inode(ino) else {
                continue;
            };
            out.push(self.to_dir_entry(name, &child));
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
        let segments = path_segments(path);
        let ino = match address.and_then(parse_address) {
            Some(n) => n,
            None if segments.is_empty() => ROOT_INODE,
            None => self.find_entry(&segments)?,
        };
        self.open_inode(&self.read_inode(ino)?)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(
            (self.sb.cg_count * self.sb.inodes_per_group())
                .saturating_sub(u64::from(self.sb.free_inodes)),
        )
    }

    fn root_address(&self) -> String {
        format!("efs:inode:{ROOT_INODE}")
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        let ino = match address.and_then(parse_address) {
            Some(n) => n,
            None => self.resolve_dir(&path_segments(path))?,
        };
        let dir = self.read_inode(ino)?;
        Ok(self
            .dir_entries(&dir)?
            .into_iter()
            .filter_map(|(i, n)| self.read_inode(i).ok().map(|c| self.to_dir_entry(n, &c)))
            .collect())
    }
}
