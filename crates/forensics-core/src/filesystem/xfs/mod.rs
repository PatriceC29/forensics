//! XFS (SGI's journaling filesystem: IRIX since 1994, Linux since 2001; the
//! default of RHEL/CentOS/Rocky/Alma). Read-only, hand-written like `ext`:
//! the on-disk format is documented ("XFS Algorithms & Data Structures",
//! kernel.org) and everything here goes through [`DataSource`], by inode
//! number -- the address contract (`xfs:inode:<n>`).
//!
//! **Everything is big-endian**, and a volume is a row of *allocation
//! groups* (AG) of `sb_agblocks` blocks each. A block number ("fsb") is
//! `(ag << sb_agblklog) | block-in-ag`, not a linear number: the bits above
//! `agblklog` are the AG, which is why a short last AG leaves gaps. An inode
//! number packs the same way (`ag`, block in AG, slot in block), so an inode
//! is found by arithmetic alone: no inode table to read.
//!
//! **Versions.** v4 (CentOS 7, IRIX 6.5: `sb_versionnum` 4, feature bits in
//! the version word and `sb_features2`), v5 (the "CRC" format: feature words
//! in the superblock, v3 inodes with a creation time and a 64-bit inode
//! number, every block with a header); the IRIX filesystems (`sb_versionnum`
//! 1-4, v1 inodes, directory format 1 unless the dirv2 bit is set) share the
//! inode core and the block maps. Checksums are *not* verified: damaged
//! evidence is read as it is.
//!
//! **Content.** An inode's data fork is `local` (a short directory or
//! symlink target, in the inode), `extents` (an array of 16-byte records
//! `startoff/startblock/blockcount/unwritten`, in the inode) or `btree` (a
//! `bmdr` root in the inode, `BMAP`/`BMA3` blocks below). All converge on the
//! run list [`RunFileSource`] reads; an unwritten (preallocated) extent
//! reads as zeros, as it does for the kernel.
//!
//! **Directories** (v2): `local` (short form: header, then
//! name/offset/ftype/inode), one block (`XDB2`/`XDB3`: entries, then a hash
//! index and tail that are skipped), or several data blocks (`XD2D`/`XDD3`;
//! the hash/free-space blocks sit at file offsets above 32 GiB, and `di_size`
//! covers only the data blocks). The hash index is never needed: names are
//! found by walking the entries, as `ext` does. Directory format 1 (the
//! IRIX filesystems made before dirv2 became the default, which includes the
//! 6.5 ones of the Octane image tested) is read too: short form in the inode,
//! else leaf blocks (`0xFEEB`), each holding its own entries and names.
//!
//! **Deleted files are not recoverable from the volume**: the kernel zeroes
//! an inode's mode, size and fork when it frees it (the journal may still
//! hold the old copy; that is not read). So there is no `scan_unreachable`.
//!
//! **Bounded**: the inode of a damaged image can say anything -- extents are
//! capped in number, B-tree walks in depth and visited blocks, directories in
//! bytes, and no allocation is sized by an on-disk value without one of them.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use super::{
    path_segments, DirEntry, FileSystem, FileSystemParser, FsCreated, FsInfo, FsProperty,
    MetadataField, NameCompare, RunFileSource, TimeBasis, RUN_HOLE,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const SB_MAGIC: &[u8; 4] = b"XFSB";

/// A directory's bytes read at once, one file's extents, the blocks one
/// B-tree walk may visit, a symlink target: far beyond any real volume.
const MAX_DIR_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTENTS: u64 = 8 * 1024 * 1024;
const MAX_TREE_BLOCKS: u32 = 2 * 1024 * 1024;
const MAX_TREE_LEVEL: u16 = 9;
const MAX_SYMLINK: u64 = 1024;
/// Allocation groups whose free-space counters are summed for the volume's
/// "free" figures (a bigger count keeps the superblock's own numbers).
const MAX_AG_SUM: u32 = 4096;

// sb_versionnum
const VER_NUMBITS: u16 = 0x000F;
const VER_DIRV2: u16 = 0x2000;
const VER_BORG: u16 = 0x4000; // ASCII case-insensitive names (IRIX)
const VER_MOREBITS: u16 = 0x8000;
const FEAT2_FTYPE: u32 = 0x0000_0200;
const FEAT2_LAZYSBCOUNT: u32 = 0x0000_0002;
const FEAT2_ATTR2: u32 = 0x0000_0008;
const FEAT2_PROJID32: u32 = 0x0000_0080;
// v5 incompat
const INCOMPAT_FTYPE: u32 = 0x1;
const INCOMPAT_SPINODES: u32 = 0x2;
const INCOMPAT_META_UUID: u32 = 0x4;
const INCOMPAT_BIGTIME: u32 = 0x8;
const INCOMPAT_NEEDSREPAIR: u32 = 0x10;
const INCOMPAT_NREXT64: u32 = 0x20;
const RO_FINOBT: u32 = 0x1;
const RO_RMAPBT: u32 = 0x2;
const RO_REFLINK: u32 = 0x4;
const RO_INOBTCNT: u32 = 0x8;

// Inode
const FMT_DEV: u8 = 0;
const FMT_LOCAL: u8 = 1;
const FMT_EXTENTS: u8 = 2;
const FMT_BTREE: u8 = 3;
const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFLNK: u16 = 0o120000;
const FLAG_REALTIME: u16 = 0x0001;
const FLAG_IMMUTABLE: u16 = 0x0008;
const FLAG_APPEND: u16 = 0x0010;
const FLAG2_BIGTIME: u64 = 0x08;
const FLAG2_NREXT64: u64 = 0x10;
const INODE_FLAGS: &[(u16, &str)] = &[
    (0x0001, "realtime"),
    (0x0002, "prealloc"),
    (0x0008, "immutable"),
    (0x0010, "append-only"),
    (0x0020, "sync"),
    (0x0040, "noatime"),
    (0x0080, "nodump"),
    (0x0100, "rtinherit"),
    (0x0200, "projinherit"),
    (0x0400, "nosymlinks"),
    (0x0800, "extsize"),
    (0x1000, "extszinherit"),
    (0x2000, "nodefrag"),
    (0x4000, "filestream"),
];

const DIR_FREE_TAG: u16 = 0xFFFF;
const MAGIC_BLOCK_V4: u32 = 0x5844_3242; // XD2B
const MAGIC_BLOCK_V5: u32 = 0x5844_4233; // XDB3
const MAGIC_DATA_V4: u32 = 0x5844_3244; // XD2D
const MAGIC_DATA_V5: u32 = 0x5844_4433; // XDD3
const MAGIC_BMAP_V4: u32 = 0x424D_4150; // BMAP
const MAGIC_BMAP_V5: u32 = 0x424D_4133; // BMA3
const MAGIC_SYMLINK: u32 = 0x5853_4C4D; // XSLM

fn be16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |s| {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

fn io_err(e: std::io::Error) -> ForensicsError {
    ForensicsError::FileSystem(format!("read error: {e}"))
}

pub struct XfsParser;

impl FileSystemParser for XfsParser {
    fn name(&self) -> &'static str {
        "XFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Superblock::parse(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let sb = Superblock::parse(source.as_ref())?;
        Ok(Box::new(XfsFs { source, sb }))
    }
}

/// The superblock, validated: every geometry field used to locate something
/// is checked against the others here, once.
#[derive(Debug, Clone)]
struct Superblock {
    block_size: u64,
    block_log: u8,
    dblocks: u64,
    uuid: [u8; 16],
    log_blocks: u32,
    root_ino: u64,
    ag_blocks: u64,
    ag_count: u32,
    version_word: u16,
    inode_size: u64,
    inopb_log: u8,
    ag_blk_log: u8,
    label: String,
    icount: u64,
    ifree: u64,
    fdblocks: u64,
    dir_blk_log: u8,
    features2: u32,
    incompat: u32,
    ro_compat: u32,
}

impl Superblock {
    fn parse(source: &dyn DataSource) -> Result<Self, ForensicsError> {
        let b = source.read_range(0..264).map_err(io_err)?;
        if b.get(..4) != Some(SB_MAGIC.as_slice()) || b.len() < 224 {
            return Err(fs_err("not an XFS superblock"));
        }
        let block_size = u64::from(be32(&b, 4));
        let version_word = be16(&b, 100);
        let version = version_word & VER_NUMBITS;
        let inode_size = u64::from(be16(&b, 104));
        let block_log = b[120];
        let inode_log = b[122];
        let inopb_log = b[123];
        let ag_blk_log = b[124];
        let dir_blk_log = b[192];
        let ag_blocks = u64::from(be32(&b, 84));
        let ag_count = be32(&b, 88);
        let dblocks = be64(&b, 8);
        if !(1..=5).contains(&version) {
            return Err(fs_err("unknown XFS version"));
        }
        if !(9..=16).contains(&block_log) || block_size != 1u64 << block_log {
            return Err(fs_err("XFS: invalid block size"));
        }
        if !(8..=11).contains(&inode_log)
            || inode_size != 1u64 << inode_log
            || u64::from(inopb_log) + u64::from(inode_log) != u64::from(block_log)
        {
            return Err(fs_err("XFS: invalid inode size"));
        }
        if ag_blocks == 0
            || ag_count == 0
            || ag_blk_log > 32
            || ag_blocks > 1u64 << ag_blk_log
            || u64::from(ag_blk_log) + u64::from(inopb_log) > 63
        {
            return Err(fs_err("XFS: invalid allocation group geometry"));
        }
        if dblocks == 0 || block_size << dir_blk_log > 65536 {
            return Err(fs_err("XFS: invalid size or directory block size"));
        }
        let v5 = version == 5;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[32..48]);
        Ok(Self {
            block_size,
            block_log,
            dblocks,
            uuid,
            log_blocks: be32(&b, 96),
            root_ino: be64(&b, 56),
            ag_blocks,
            ag_count,
            version_word,
            inode_size,
            inopb_log,
            ag_blk_log,
            label: String::from_utf8_lossy(
                &b[108..120]
                    .iter()
                    .copied()
                    .take_while(|&c| c != 0)
                    .collect::<Vec<u8>>(),
            )
            .into_owned(),
            icount: be64(&b, 128),
            ifree: be64(&b, 136),
            fdblocks: be64(&b, 144),
            dir_blk_log,
            features2: be32(&b, 200),
            ro_compat: if v5 { be32(&b, 212) } else { 0 },
            incompat: if v5 { be32(&b, 216) } else { 0 },
        })
    }

    fn version(&self) -> u16 {
        self.version_word & VER_NUMBITS
    }

    fn is_v5(&self) -> bool {
        self.version() == 5
    }

    fn has_more_bits(&self) -> bool {
        self.version_word & VER_MOREBITS != 0
    }

    /// Whether a directory entry carries the file type byte.
    fn has_ftype(&self) -> bool {
        if self.is_v5() {
            self.incompat & INCOMPAT_FTYPE != 0
        } else {
            self.has_more_bits() && self.features2 & FEAT2_FTYPE != 0
        }
    }

    fn dir_v2(&self) -> bool {
        self.is_v5() || self.version_word & VER_DIRV2 != 0
    }

    fn ascii_ci(&self) -> bool {
        self.version_word & VER_BORG != 0
    }

    fn dir_block_size(&self) -> u64 {
        self.block_size << self.dir_blk_log
    }

    fn fs_type(&self) -> String {
        match self.version() {
            5 => "XFS (v5)".to_string(),
            4 => "XFS (v4)".to_string(),
            n => format!("XFS (v{n}, IRIX)"),
        }
    }

    fn features(&self) -> String {
        let mut names: Vec<String> = Vec::new();
        let mut flag = |on: bool, n: &str| {
            if on {
                names.push(n.to_string());
            }
        };
        flag(self.is_v5(), "crc");
        flag(self.dir_v2(), "dirv2");
        flag(self.has_ftype(), "ftype");
        flag(self.version_word & VER_BORG != 0, "ascii-ci");
        if self.has_more_bits() {
            flag(self.features2 & FEAT2_LAZYSBCOUNT != 0, "lazy-count");
            flag(self.features2 & FEAT2_ATTR2 != 0, "attr2");
            flag(self.features2 & FEAT2_PROJID32 != 0, "projid32bit");
        }
        flag(self.incompat & INCOMPAT_SPINODES != 0, "sparse-inodes");
        flag(self.incompat & INCOMPAT_META_UUID != 0, "meta-uuid");
        flag(self.incompat & INCOMPAT_BIGTIME != 0, "bigtime");
        flag(self.incompat & INCOMPAT_NEEDSREPAIR != 0, "needs-repair");
        flag(self.incompat & INCOMPAT_NREXT64 != 0, "large-extent-counts");
        flag(self.ro_compat & RO_FINOBT != 0, "finobt");
        flag(self.ro_compat & RO_RMAPBT != 0, "rmapbt");
        flag(self.ro_compat & RO_REFLINK != 0, "reflink");
        flag(self.ro_compat & RO_INOBTCNT != 0, "inobtcnt");
        names.join(", ")
    }

    /// A filesystem block number ("fsb": AG and block in it) as a byte
    /// offset in the volume, `None` when it names no block of the volume.
    fn fsb_offset(&self, fsb: u64) -> Option<u64> {
        let ag = fsb >> self.ag_blk_log;
        let in_ag = fsb & ((1u64 << self.ag_blk_log) - 1);
        if ag >= u64::from(self.ag_count) || in_ag >= self.ag_blocks {
            return None;
        }
        Some((ag * self.ag_blocks + in_ag) << self.block_log)
    }

    /// An inode number's byte offset.
    fn inode_offset(&self, ino: u64) -> Option<u64> {
        let slot = ino & ((1u64 << self.inopb_log) - 1);
        let fsb = ino >> self.inopb_log;
        self.fsb_offset(fsb)?.checked_add(slot * self.inode_size)
    }
}

/// One record of a file's block map.
#[derive(Debug, Clone, Copy)]
struct Extent {
    /// File offset, in blocks.
    off: u64,
    /// First block, an "fsb".
    start: u64,
    len: u64,
    /// Preallocated, never written: reads as zeros.
    unwritten: bool,
}

fn decode_extent(b: &[u8]) -> Extent {
    let l0 = be64(b, 0);
    let l1 = be64(b, 8);
    Extent {
        off: (l0 >> 9) & ((1u64 << 54) - 1),
        start: ((l0 & 0x1ff) << 43) | (l1 >> 21),
        len: l1 & 0x1f_ffff,
        unwritten: l0 >> 63 != 0,
    }
}

#[derive(Debug, Clone)]
struct Inode {
    ino: u64,
    mode: u16,
    version: u8,
    format: u8,
    nlink: u32,
    uid: u32,
    gid: u32,
    projid: u32,
    atime: Option<String>,
    mtime: Option<String>,
    ctime: Option<String>,
    crtime: Option<String>,
    size: u64,
    nblocks: u64,
    extsize: u32,
    nextents: u64,
    anextents: u32,
    forkoff: u8,
    flags: u16,
    flags2: u64,
    generation: u32,
    /// The data fork: what follows the inode core, up to the attribute fork.
    fork: Vec<u8>,
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

/// A date: seconds and nanoseconds since 1970 (signed), or -- with
/// `bigtime` -- unsigned nanoseconds since 1901-12-13.
fn stamp(b: &[u8], at: usize, bigtime: bool) -> Option<String> {
    let secs = if bigtime {
        let ns = be64(b, at);
        if ns == 0 {
            return None;
        }
        i64::try_from(ns / 1_000_000_000).ok()? - (1i64 << 31)
    } else {
        if be64(b, at) == 0 {
            return None;
        }
        i64::from(be32(b, at) as i32)
    };
    crate::util::unix_seconds_text(secs)
}

pub struct XfsFs {
    source: Arc<dyn DataSource>,
    sb: Superblock,
}

impl XfsFs {
    fn read(&self, off: u64, len: u64) -> Result<Vec<u8>, ForensicsError> {
        let end = off
            .checked_add(len)
            .ok_or_else(|| fs_err("XFS: offset out of range"))?;
        self.source.read_range(off..end).map_err(io_err)
    }

    fn read_inode(&self, ino: u64) -> Result<Inode, ForensicsError> {
        let at = self
            .sb
            .inode_offset(ino)
            .ok_or_else(|| fs_err(format!("XFS: inode {ino} is outside the volume")))?;
        let d = self.read(at, self.sb.inode_size)?;
        if d.len() < 100 || d[0] != b'I' || d[1] != b'N' {
            return Err(fs_err(format!("XFS: no inode at number {ino}")));
        }
        let version = d[4];
        let core = if version >= 3 { 176 } else { 100 };
        let inode_len = d.len();
        if core > inode_len {
            return Err(fs_err("XFS: inode too small"));
        }
        let forkoff = d[82];
        let fork_end = if forkoff == 0 {
            inode_len
        } else {
            (core + usize::from(forkoff) * 8).min(inode_len)
        };
        let flags2 = if version >= 3 { be64(&d, 120) } else { 0 };
        let bigtime = flags2 & FLAG2_BIGTIME != 0;
        let (nextents, anextents) = if flags2 & FLAG2_NREXT64 != 0 {
            (be64(&d, 24), be32(&d, 76))
        } else {
            (u64::from(be32(&d, 76)), u32::from(be16(&d, 80)))
        };
        let projid = u32::from(be16(&d, 20)) | (u32::from(be16(&d, 22)) << 16);
        Ok(Inode {
            ino,
            mode: be16(&d, 2),
            version,
            format: d[5],
            nlink: if version == 1 {
                u32::from(be16(&d, 6))
            } else {
                be32(&d, 16)
            },
            uid: be32(&d, 8),
            gid: be32(&d, 12),
            projid,
            atime: stamp(&d, 32, bigtime),
            mtime: stamp(&d, 40, bigtime),
            ctime: stamp(&d, 48, bigtime),
            crtime: (version >= 3).then(|| stamp(&d, 144, bigtime)).flatten(),
            size: be64(&d, 56),
            nblocks: be64(&d, 64),
            extsize: be32(&d, 72),
            nextents,
            anextents,
            forkoff,
            flags: be16(&d, 90),
            flags2,
            generation: be32(&d, 92),
            fork: d[core..fork_end].to_vec(),
        })
    }

    /// A file's block map, ascending by file offset.
    fn extents(&self, inode: &Inode) -> Result<Vec<Extent>, ForensicsError> {
        let mut out = Vec::new();
        match inode.format {
            FMT_EXTENTS => {
                let n = inode.nextents.min(MAX_EXTENTS) as usize;
                for rec in inode.fork.chunks_exact(16).take(n) {
                    out.push(decode_extent(rec));
                }
            }
            FMT_BTREE => {
                let level = be16(&inode.fork, 0);
                let numrecs = usize::from(be16(&inode.fork, 2));
                let max = inode.fork.len().saturating_sub(4) / 16;
                if level == 0 || level > MAX_TREE_LEVEL || numrecs > max {
                    return Err(fs_err("XFS: damaged block map root"));
                }
                let mut visits = 0u32;
                for i in 0..numrecs {
                    let ptr = be64(&inode.fork, 4 + max * 8 + i * 8);
                    self.collect_bmbt(ptr, level - 1, &mut out, &mut visits)?;
                }
            }
            _ => {}
        }
        out.sort_by_key(|e| e.off);
        Ok(out)
    }

    fn collect_bmbt(
        &self,
        fsb: u64,
        level: u16,
        out: &mut Vec<Extent>,
        visits: &mut u32,
    ) -> Result<(), ForensicsError> {
        *visits += 1;
        if *visits > MAX_TREE_BLOCKS {
            return Err(fs_err("XFS: block map too large"));
        }
        let at = self
            .sb
            .fsb_offset(fsb)
            .ok_or_else(|| fs_err("XFS: block map points outside the volume"))?;
        let b = self.read(at, self.sb.block_size)?;
        let hdr = match be32(&b, 0) {
            MAGIC_BMAP_V4 => 24,
            MAGIC_BMAP_V5 => 72,
            _ => return Err(fs_err("XFS: not a block map block")),
        };
        let numrecs = usize::from(be16(&b, 6));
        let max = b.len().saturating_sub(hdr) / 16;
        if be16(&b, 4) != level || numrecs > max {
            return Err(fs_err("XFS: damaged block map block"));
        }
        if level == 0 {
            for rec in b[hdr..].chunks_exact(16).take(numrecs) {
                if out.len() as u64 >= MAX_EXTENTS {
                    return Err(fs_err("XFS: too many extents"));
                }
                out.push(decode_extent(rec));
            }
        } else {
            for i in 0..numrecs {
                let ptr = be64(&b, hdr + max * 8 + i * 8);
                self.collect_bmbt(ptr, level - 1, out, visits)?;
            }
        }
        Ok(())
    }

    /// The run list covering the first `blocks` blocks of a file.
    fn runs(&self, extents: &[Extent], blocks: u64) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let bs = self.sb.block_size;
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut cursor = 0u64;
        for e in extents {
            if cursor >= blocks {
                break;
            }
            if e.off >= blocks {
                break; // ascending: nothing later is inside the file
            }
            if e.len == 0 || e.off.saturating_add(e.len) <= cursor {
                continue;
            }
            // An overlap with the previous extent (damaged): the first wins.
            let skip = cursor.saturating_sub(e.off);
            let off = e.off + skip;
            let len = (e.len - skip).min(blocks - off);
            push_hole(&mut runs, (off - cursor).saturating_mul(bs));
            if e.unwritten {
                push_hole(&mut runs, len.saturating_mul(bs));
            } else {
                let at = self
                    .sb
                    .fsb_offset(e.start + skip)
                    .ok_or_else(|| fs_err("XFS: extent points outside the volume"))?;
                // The extent must stay in its allocation group.
                let in_ag = (e.start + skip) & ((1u64 << self.sb.ag_blk_log) - 1);
                if in_ag + len > self.sb.ag_blocks {
                    return Err(fs_err("XFS: extent crosses an allocation group"));
                }
                push_real(&mut runs, at, len.saturating_mul(bs));
            }
            cursor = off + len;
        }
        push_hole(&mut runs, blocks.saturating_sub(cursor).saturating_mul(bs));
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

    /// A directory's data blocks, as one buffer.
    fn dir_data(&self, inode: &Inode) -> Result<Vec<u8>, ForensicsError> {
        let size = inode.size.min(MAX_DIR_BYTES);
        let blocks = size.div_ceil(self.sb.block_size);
        let runs = self.runs(&self.extents(inode)?, blocks)?;
        self.read_runs(&runs, size)
    }

    /// Every entry of a directory (with `.` and `..`).
    fn dir_entries(&self, dir: &Inode) -> Result<Vec<RawDirent>, ForensicsError> {
        if !dir.is_dir() {
            return Err(fs_err("XFS: not a directory"));
        }
        if !self.sb.dir_v2() {
            return self.dir_entries_v1(dir);
        }
        let ftype = self.sb.has_ftype();
        if dir.format == FMT_LOCAL {
            let len = usize::try_from(dir.size).unwrap_or(usize::MAX);
            return Ok(parse_shortform(
                dir.ino,
                &dir.fork[..len.min(dir.fork.len())],
                ftype,
            ));
        }
        let data = self.dir_data(dir)?;
        let block = self.sb.dir_block_size() as usize;
        let mut out = Vec::new();
        for chunk in data.chunks_exact(block) {
            parse_data_block(chunk, ftype, &mut out);
        }
        Ok(out)
    }

    /// A directory of format 1 (IRIX before 6.5.x's default change, and
    /// every filesystem of IRIX 5.3): short form in the inode, else blocks
    /// each holding its own entries (`0xFEEB` leaves; `0xFEBE` nodes of the
    /// hash tree are skipped, since every name is in some leaf).
    fn dir_entries_v1(&self, dir: &Inode) -> Result<Vec<RawDirent>, ForensicsError> {
        if dir.format == FMT_LOCAL {
            let len = usize::try_from(dir.size).unwrap_or(usize::MAX);
            return Ok(parse_shortform_v1(
                dir.ino,
                &dir.fork[..len.min(dir.fork.len())],
            ));
        }
        let data = self.dir_data(dir)?;
        let mut out = Vec::new();
        for chunk in data.chunks_exact(self.sb.block_size as usize) {
            parse_leaf_v1(chunk, &mut out);
        }
        Ok(out)
    }

    fn resolve_dir(&self, segments: &[&str]) -> Result<u64, ForensicsError> {
        let mut cur = self.sb.root_ino;
        for seg in segments {
            let inode = self.read_inode(cur)?;
            cur = self.lookup(&inode, seg)?;
        }
        Ok(cur)
    }

    fn lookup(&self, dir: &Inode, name: &str) -> Result<u64, ForensicsError> {
        let rule = self.name_compare();
        self.dir_entries(dir)?
            .into_iter()
            .find(|d| d.name != "." && d.name != ".." && rule.eq(&d.name, name))
            .map(|d| d.ino)
            .ok_or_else(|| fs_err(format!("no such entry: {name}")))
    }

    fn find_entry(&self, segments: &[&str]) -> Result<u64, ForensicsError> {
        let (name, parent) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let dir = self.read_inode(self.resolve_dir(parent)?)?;
        self.lookup(&dir, name)
    }

    fn to_dir_entry(&self, name: String, inode: &Inode) -> DirEntry {
        let is_dir = inode.is_dir();
        let mut attributes = Vec::new();
        if inode.flags & FLAG_IMMUTABLE != 0 {
            attributes.push("immutable");
        }
        if inode.flags & FLAG_APPEND != 0 {
            attributes.push("append-only");
        }
        if inode.mode & S_IFMT == S_IFLNK {
            attributes.push("symlink");
        }
        if !is_dir && inode.nlink > 1 {
            attributes.push("hard link");
        }
        DirEntry {
            time_basis: None,
            children: None,
            name,
            is_dir,
            logical_size: inode.size,
            physical_size: inode.nblocks.saturating_mul(self.sb.block_size),
            created: inode.crtime.clone(),
            modified: inode.mtime.clone(),
            accessed: inode.atime.clone(),
            attributes,
            node_id: inode.ino,
            clusters_used: inode.nblocks,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: metadata_fields(inode),
            extended_attributes: Vec::new(),
            address: format!("xfs:inode:{}", inode.ino),
        }
    }

    fn open_inode(&self, inode: &Inode) -> Result<Box<dyn DataSource>, ForensicsError> {
        let name = format!("inode {}", inode.ino);
        if inode.flags & FLAG_REALTIME != 0 && inode.format != FMT_LOCAL {
            return Err(fs_err("XFS: the file is on the realtime device"));
        }
        match inode.format {
            FMT_LOCAL => {
                let n = usize::try_from(inode.size).unwrap_or(usize::MAX);
                let bytes = inode.fork[..n.min(inode.fork.len())].to_vec();
                Ok(Box::new(BytesSource::dated(
                    bytes,
                    name,
                    inode.mtime.clone(),
                )))
            }
            FMT_DEV => Ok(Box::new(BytesSource::named(Vec::new(), name))),
            _ => {
                let extents = self.extents(inode)?;
                if inode.mode & S_IFMT == S_IFLNK {
                    return Ok(Box::new(BytesSource::dated(
                        self.remote_symlink(inode, &extents)?,
                        name,
                        inode.mtime.clone(),
                    )));
                }
                let blocks = inode.size.div_ceil(self.sb.block_size);
                let runs = self.runs(&extents, blocks)?;
                Ok(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    runs,
                    inode.size,
                    name,
                    inode.crtime.clone(),
                    inode.mtime.clone(),
                    inode.atime.clone(),
                )))
            }
        }
    }

    /// A target too long for the inode, in blocks -- each led by a 56-byte
    /// header on a v5 volume.
    fn remote_symlink(&self, inode: &Inode, extents: &[Extent]) -> Result<Vec<u8>, ForensicsError> {
        let size = inode.size.min(MAX_SYMLINK * 4) as usize;
        let mut out = Vec::new();
        for e in extents.iter().take(16) {
            for k in 0..e.len.min(16) {
                let at = self
                    .sb
                    .fsb_offset(e.start + k)
                    .ok_or_else(|| fs_err("XFS: symlink block outside the volume"))?;
                let b = self.read(at, self.sb.block_size)?;
                if self.sb.is_v5() || be32(&b, 0) == MAGIC_SYMLINK {
                    let n = be32(&b, 8) as usize;
                    out.extend_from_slice(b.get(56..56 + n).unwrap_or_default());
                } else {
                    out.extend_from_slice(&b);
                }
                if out.len() >= size {
                    out.truncate(size);
                    return Ok(out);
                }
            }
        }
        out.truncate(size);
        Ok(out)
    }

    /// Free blocks and inodes: the sum of the allocation groups' own
    /// counters (exact), since the superblock's are only written at a clean
    /// unmount on a lazy-count volume.
    fn counters(&self) -> (u64, u64, u64) {
        let (mut free, mut icount, mut ifree) = (0u64, 0u64, 0u64);
        if self.sb.ag_count <= MAX_AG_SUM {
            let sect = 512u64;
            let mut ok = true;
            for ag in 0..u64::from(self.sb.ag_count) {
                let base = ag * self.sb.ag_blocks * self.sb.block_size;
                let (Ok(agf), Ok(agi)) =
                    (self.read(base + sect, 64), self.read(base + 2 * sect, 64))
                else {
                    ok = false;
                    break;
                };
                if agf.get(..4) != Some(b"XAGF".as_slice())
                    || agi.get(..4) != Some(b"XAGI".as_slice())
                {
                    ok = false;
                    break;
                }
                free += u64::from(be32(&agf, 52));
                icount += u64::from(be32(&agi, 16));
                ifree += u64::from(be32(&agi, 28));
            }
            if ok {
                return (free, icount, ifree);
            }
        }
        (self.sb.fdblocks, self.sb.icount, self.sb.ifree)
    }
}

fn push_hole(runs: &mut Vec<(u64, u64)>, len: u64) {
    if len == 0 {
        return;
    }
    match runs.last_mut() {
        Some((off, l)) if *off == RUN_HOLE => *l += len,
        _ => runs.push((RUN_HOLE, len)),
    }
}

fn push_real(runs: &mut Vec<(u64, u64)>, off: u64, len: u64) {
    if len == 0 {
        return;
    }
    match runs.last_mut() {
        Some((last_off, last_len)) if *last_off != RUN_HOLE && *last_off + *last_len == off => {
            *last_len += len
        }
        _ => runs.push((off, len)),
    }
}

struct RawDirent {
    ino: u64,
    name: String,
}

/// A short-form directory (in the inode): a header with the parent, then the
/// entries. `.` and `..` are not stored; they are made up here.
fn parse_shortform(own: u64, b: &[u8], ftype: bool) -> Vec<RawDirent> {
    let count = usize::from(*b.first().unwrap_or(&0));
    let wide = b.get(1).copied().unwrap_or(0) != 0;
    let isz = if wide { 8 } else { 4 };
    let num = |at: usize| -> u64 {
        if wide {
            be64(b, at)
        } else {
            u64::from(be32(b, at))
        }
    };
    let mut out = vec![
        RawDirent {
            ino: own,
            name: ".".into(),
        },
        RawDirent {
            ino: num(2),
            name: "..".into(),
        },
    ];
    let mut pos = 2 + isz;
    for _ in 0..count {
        let Some(&nl) = b.get(pos) else { break };
        let nl = usize::from(nl);
        let name_at = pos + 3;
        let ino_at = name_at + nl + usize::from(ftype);
        if ino_at + isz > b.len() {
            break;
        }
        if nl > 0 {
            out.push(RawDirent {
                ino: num(ino_at),
                name: String::from_utf8_lossy(&b[name_at..name_at + nl]).into_owned(),
            });
        }
        pos = ino_at + isz;
    }
    out
}

/// A format-1 short-form directory: the parent (8 bytes) and a count, then
/// per entry the inode (8 bytes), the name length and the name.
fn parse_shortform_v1(own: u64, b: &[u8]) -> Vec<RawDirent> {
    let count = usize::from(b.get(8).copied().unwrap_or(0));
    let mut out = vec![
        RawDirent {
            ino: own,
            name: ".".into(),
        },
        RawDirent {
            ino: be64(b, 0),
            name: "..".into(),
        },
    ];
    let mut pos = 9;
    for _ in 0..count {
        let Some(&nl) = b.get(pos + 8) else { break };
        let nl = usize::from(nl);
        if pos + 9 + nl > b.len() {
            break;
        }
        if nl > 0 {
            out.push(RawDirent {
                ino: be64(b, pos),
                name: String::from_utf8_lossy(&b[pos + 9..pos + 9 + nl]).into_owned(),
            });
        }
        pos += 9 + nl;
    }
    out
}

/// A format-1 leaf block: a 32-byte header (the generic `forw`/`back`/magic
/// info first), 8-byte entries (hash, name offset, name length) and, from
/// the end of the block, the names, each led by its 8-byte inode number.
fn parse_leaf_v1(b: &[u8], out: &mut Vec<RawDirent>) {
    if be16(b, 8) != 0xFEEB {
        return;
    }
    let count = usize::from(be16(b, 12)).min(b.len().saturating_sub(32) / 8);
    for i in 0..count {
        let e = 32 + i * 8;
        let at = usize::from(be16(b, e + 4));
        let nl = usize::from(b.get(e + 6).copied().unwrap_or(0));
        if nl == 0 || at < 32 + count * 8 || at + 8 + nl > b.len() {
            continue;
        }
        out.push(RawDirent {
            ino: be64(b, at),
            name: String::from_utf8_lossy(&b[at + 8..at + 8 + nl]).into_owned(),
        });
    }
}

/// The entries of one directory data block (`XD2B`/`XDB3`, which end with a
/// hash index and a tail, or `XD2D`/`XDD3`); anything else (a hole, a freed
/// block) holds none.
fn parse_data_block(b: &[u8], ftype: bool, out: &mut Vec<RawDirent>) {
    let (hdr, has_tail) = match be32(b, 0) {
        MAGIC_BLOCK_V4 => (16, true),
        MAGIC_BLOCK_V5 => (64, true),
        MAGIC_DATA_V4 => (16, false),
        MAGIC_DATA_V5 => (64, false),
        _ => return,
    };
    let mut end = b.len();
    if has_tail {
        let count = be32(b, b.len().saturating_sub(8)) as usize;
        end = b
            .len()
            .saturating_sub(8)
            .saturating_sub(count.saturating_mul(8));
    }
    let mut pos = hdr;
    while pos + 8 <= end {
        if be16(b, pos) == DIR_FREE_TAG {
            let len = usize::from(be16(b, pos + 2));
            if len < 8 || len % 8 != 0 {
                break;
            }
            pos += len;
            continue;
        }
        let ino = be64(b, pos);
        let nl = usize::from(b.get(pos + 8).copied().unwrap_or(0));
        let need = (8 + 1 + nl + usize::from(ftype) + 2).next_multiple_of(8);
        if pos + need > end {
            break;
        }
        if nl > 0 {
            out.push(RawDirent {
                ino,
                name: String::from_utf8_lossy(&b[pos + 9..pos + 9 + nl]).into_owned(),
            });
        }
        pos += need;
    }
}

fn metadata_fields(inode: &Inode) -> Vec<MetadataField> {
    let mut f = vec![
        MetadataField::new("Owner UID", inode.uid.to_string()),
        MetadataField::new("Group GID", inode.gid.to_string()),
        MetadataField::new("Permissions", format!("{:04o}", inode.mode & 0o7777)),
        MetadataField::new("Link count", inode.nlink.to_string()),
    ];
    if let Some(c) = &inode.ctime {
        f.push(MetadataField::timestamp("Inode change time (ctime)", c));
    }
    f.push(MetadataField::new(
        "Allocated blocks",
        inode.nblocks.to_string(),
    ));
    f.push(MetadataField::new(
        "Data fork",
        match inode.format {
            FMT_DEV => "device",
            FMT_LOCAL => "in the inode",
            FMT_EXTENTS => "extent list",
            FMT_BTREE => "B+tree",
            _ => "other",
        },
    ));
    f.push(MetadataField::new("Extents", inode.nextents.to_string()));
    f.push(MetadataField::new(
        "Inode version",
        inode.version.to_string(),
    ));
    if inode.generation != 0 {
        f.push(MetadataField::new(
            "File version (di_gen)",
            inode.generation.to_string(),
        ));
    }
    if inode.projid != 0 {
        f.push(MetadataField::new("Project ID", inode.projid.to_string()));
    }
    if inode.extsize != 0 {
        f.push(MetadataField::new(
            "Extent size hint (blocks)",
            inode.extsize.to_string(),
        ));
    }
    if inode.forkoff != 0 || inode.anextents != 0 {
        f.push(MetadataField::new(
            "Extended attributes",
            format!("{} extents", inode.anextents),
        ));
    }
    let names: Vec<&str> = INODE_FLAGS
        .iter()
        .filter(|&&(bit, _)| inode.flags & bit != 0)
        .map(|&(_, n)| n)
        .collect();
    if !names.is_empty() {
        f.push(MetadataField::new("Flags", names.join(", ")));
    }
    if inode.flags2 & 0x2 != 0 {
        f.push(MetadataField::new("Reflinked", "yes"));
    }
    f
}

fn parse_address(addr: &str) -> Option<u64> {
    addr.strip_prefix("xfs:inode:")?.parse().ok()
}

impl FileSystem for XfsFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["immutable", "append-only", "symlink", "hard link"]
    }

    /// Case-sensitive, except on an IRIX volume made with `mkfs -n version=ci`.
    fn name_compare(&self) -> NameCompare {
        if self.sb.ascii_ci() {
            NameCompare::Insensitive
        } else {
            NameCompare::Sensitive
        }
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let sb = &self.sb;
        let (free, icount, ifree) = self.counters();
        let total_bytes = sb.dblocks.saturating_mul(sb.block_size);
        let free = free.min(sb.dblocks);
        let free_bytes = free * sb.block_size;
        let mut p = vec![
            FsProperty::byte_count("totalBytes", total_bytes),
            FsProperty::bytes("blockSize", sb.block_size),
            FsProperty::number("totalBlocks", sb.dblocks),
            FsProperty::ratio("freeBlocks", free, sb.dblocks),
            FsProperty::number("inodeCount", icount),
            FsProperty::ratio("freeInodes", ifree.min(icount), icount),
            FsProperty::bytes("inodeSize", sb.inode_size),
            FsProperty::number("xfsAgCount", u64::from(sb.ag_count)),
            FsProperty::number("xfsAgBlocks", sb.ag_blocks),
            FsProperty::number("xfsVersion", u64::from(sb.version())),
            FsProperty::bytes("xfsDirBlockSize", sb.dir_block_size()),
            FsProperty::number("xfsLogBlocks", u64::from(sb.log_blocks)),
            FsProperty::text("xfsFeatures", sb.features()),
        ];
        if sb.uuid != [0; 16] {
            p.push(FsProperty::text(
                "volumeUuid",
                crate::util::uuid_lower(&sb.uuid),
            ));
        }
        // The root inode's creation date (v5) is the volume's mkfs time.
        let created = self
            .read_inode(sb.root_ino)
            .ok()
            .and_then(|r| r.crtime)
            .map(|timestamp| FsCreated {
                timestamp,
                source: "root inode (di_crtime)".to_string(),
                basis: TimeBasis::Utc,
            });
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: sb.fs_type(),
            label: (!sb.label.is_empty()).then(|| sb.label.clone()),
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free_bytes),
            free_bytes,
            properties: p,
            created,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let dir_ino = self.resolve_dir(&path_segments(path))?;
        let dir = self.read_inode(dir_ino)?;
        let mut out: Vec<DirEntry> = Vec::new();
        for d in self.dir_entries(&dir)? {
            // A dangling inode number in a damaged directory: skip it, not
            // the whole listing.
            let Ok(child) = self.read_inode(d.ino) else {
                continue;
            };
            out.push(self.to_dir_entry(d.name, &child));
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
            None if segments.is_empty() => self.sb.root_ino,
            None => self.find_entry(&segments)?,
        };
        let inode = self.read_inode(ino)?;
        // A directory opened as a file: its data blocks, as they are.
        if inode.is_dir() && inode.format != FMT_LOCAL {
            return Ok(Box::new(BytesSource::named(
                self.dir_data(&inode)?,
                format!("inode {ino}"),
            )));
        }
        self.open_inode(&inode)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.sb.icount.saturating_sub(self.sb.ifree))
    }

    fn root_address(&self) -> String {
        format!("xfs:inode:{}", self.sb.root_ino)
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
            .filter_map(|d| {
                self.read_inode(d.ino)
                    .ok()
                    .map(|c| self.to_dir_entry(d.name, &c))
            })
            .collect())
    }
}
