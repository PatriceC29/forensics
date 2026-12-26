//! UFS1 and UFS2, the Berkeley "Fast File System" (FFS) of FreeBSD, NetBSD,
//! OpenBSD, DragonFly (UFS), SunOS and Solaris. Read-only, hand-written like
//! `ext`; the layout is the one FreeBSD's `sys/ufs` headers document (a format
//! reference only, nothing is copied from them).
//!
//! **Byte order** is the machine's that made the volume: the superblock's magic
//! (`0x011954` UFS1, `0x19540119` UFS2) is read both ways and tells which, so a
//! SPARC or PowerPC volume reads like an x86 one. **Superblock** at 64 KiB
//! (UFS2), 8 KiB (UFS1), 0 (floppies) or 256 KiB, the magic 1372 bytes in. It
//! gives the block size, the fragment size (a block is up to 8 fragments; a
//! file's last block may be a run of fragments, which costs nothing here: the
//! content is read byte-wise, the file's size ends it), the number of
//! *cylinder groups*, inodes and fragments per group, where each group's inode
//! table starts, and the volume's counters.
//!
//! **Inodes** are 128 bytes (UFS1, 32-bit block pointers and times) or 256
//! (UFS2, 64-bit, with a birth time); inode `n` is in group `n / ipg`, at the
//! group's inode table (`cgstart + iblkno`, in fragments; UFS1 staggers each
//! group by `cgoffset * (cg & ~cgmask)`, UFS2 does not) plus `(n % ipg) /
//! inopb` blocks and `n % inopb` slots. The root is inode 2. **Content** is 12
//! direct block pointers then a single, double and triple indirect one; a zero
//! pointer is a hole, `1` and `2` mark a snapshot's untouched blocks (read as
//! holes). A short symbolic link keeps its target in the pointer area itself.
//!
//! **Directories** are files of 512-byte chunks, each its own chain of records
//! (inode, record length, type, name length, name padded to 4); a record that
//! follows a deleted one grows to take its place, so **the deleted name stays
//! in the record's slack** with its inode number -- listed as deleted, with
//! its content when the inode is still intact (rare: UFS clears an inode it
//! frees) and without otherwise. The pre-4.4 layout (no type byte, 16-bit
//! uid/gid in the inode: SunOS, Solaris, 4.3BSD) is read as well.
//!
//! Bounded like the other readers: the geometry is checked against the
//! superblock's own arithmetic, every walk (indirect blocks, run list,
//! directory bytes, symlink target, slack records) has a cap, and a pointer
//! outside the volume is an error for that file only. Not read: soft-updates
//! journal, snapshots' content, extended attributes, ACLs.

#[cfg(test)]
pub(crate) mod tests;

use std::sync::Arc;

use super::{
    path_segments, DirEntry, FileSystem, FileSystemParser, FsInfo, FsProperty, MetadataField,
    NameCompare, RunFileSource, TimeBasis, RUN_HOLE,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Where a superblock is looked for, in FreeBSD's order (`SBLOCKSEARCH`).
const SB_LOCATIONS: [u64; 4] = [65536, 8192, 0, 262_144];
const SB_LEN: usize = 1376;
const MAGIC_OFF: usize = 1372;
const UFS1_MAGIC: u32 = 0x0001_1954;
const UFS2_MAGIC: u32 = 0x1954_0119;
const ROOT_INODE: u32 = 2;
const NDADDR: usize = 12;
const DIRBLKSIZ: usize = 512;
/// Smallest record: inode, record length, type, name length, a name padded to 4.
const MIN_RECORD: usize = 12;
const MAX_CYLINDER_GROUPS: u64 = 1 << 24;
const MAX_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SYMLINK: u64 = 4096;
/// Entries of a run list: a file this fragmented is a damaged one.
const MAX_RUNS: usize = 1 << 22;
/// Indirect blocks read for one file.
const MAX_INDIRECT_READS: u32 = 1 << 20;
/// Slack records followed in one directory chunk.
const MAX_SLACK_RECORDS: usize = 256;

const S_IFMT: u16 = 0o170_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;

const FS_UNCLEAN: u32 = 0x01;
const FS_DOSOFTDEP: u32 = 0x02;
const FS_NEEDSFSCK: u32 = 0x04;
const FS_SUJ: u32 = 0x08;
const FS_ACLS: u32 = 0x10;
const FS_MULTILABEL: u32 = 0x20;
const FS_GJOURNAL: u32 = 0x40;
const FS_FLAGS_UPDATED: u32 = 0x80;
const FS_NFS4ACLS: u32 = 0x100;
const FS_METACKHASH: u32 = 0x200;
const FS_TRIM: u32 = 0x400;

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

fn bytes<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut a = [0u8; N];
    if let Some(s) = at.checked_add(N).and_then(|end| b.get(at..end)) {
        a.copy_from_slice(s);
    }
    a
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, b: &[u8], at: usize) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes(b, at)),
            Self::Big => u16::from_be_bytes(bytes(b, at)),
        }
    }

    fn u32(self, b: &[u8], at: usize) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes(b, at)),
            Self::Big => u32::from_be_bytes(bytes(b, at)),
        }
    }

    fn u64(self, b: &[u8], at: usize) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(bytes(b, at)),
            Self::Big => u64::from_be_bytes(bytes(b, at)),
        }
    }

    fn i32(self, b: &[u8], at: usize) -> i32 {
        self.u32(b, at) as i32
    }

    fn i64(self, b: &[u8], at: usize) -> i64 {
        self.u64(b, at) as i64
    }
}

/// A text field of the superblock: what precedes the first NUL, when it is
/// plain printable text (an old volume's unused space is not).
fn text(b: &[u8]) -> Option<String> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s = &b[..end];
    (!s.is_empty() && s.iter().all(|&c| (0x20..0x7F).contains(&c)))
        .then(|| String::from_utf8_lossy(s).trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Clone)]
struct Superblock {
    endian: Endian,
    ufs2: bool,
    bsize: u64,
    fsize: u64,
    ncg: u64,
    ipg: u64,
    fpg: u64,
    iblkno: u64,
    cgoffset: u64,
    cgmask: u32,
    inopb: u64,
    inode_size: u64,
    nindir: u64,
    size_frags: u64,
    free_blocks: u64,
    free_frags: u64,
    free_inodes: u64,
    maxsymlinklen: u64,
    /// 4.4BSD inode format (32-bit uid/gid, a type byte in directory records).
    new_format: bool,
    clean: bool,
    flags: u32,
    time: i64,
    mount_time: i64,
    volume_name: Option<String>,
    mount_point: Option<String>,
}

impl Superblock {
    /// The superblock at `at` (an absolute byte offset), when it is one and its
    /// geometry holds together.
    fn parse_at(source: &dyn DataSource, at: u64, loc: u64) -> Option<Self> {
        let b = source.read_range(at..at.checked_add(SB_LEN as u64)?).ok()?;
        if b.len() < SB_LEN {
            return None;
        }
        let (endian, ufs2) =
            [Endian::Little, Endian::Big]
                .into_iter()
                .find_map(|e| match e.u32(&b, MAGIC_OFF) {
                    UFS1_MAGIC => Some((e, false)),
                    UFS2_MAGIC => Some((e, true)),
                    _ => None,
                })?;
        // Each version has its own standard place (UFS1 8 KiB, UFS2 64 KiB; both
        // may sit at 0 or 256 KiB): else a UFS1 volume would also be "found" 56
        // KiB before its start, by a search for UFS2's.
        if (loc == 65536 && !ufs2) || (loc == 8192 && ufs2) {
            return None;
        }
        let pos = |off: usize| u64::try_from(endian.i32(&b, off)).ok();
        let bsize = pos(48)?;
        let fsize = pos(52)?;
        let frag = pos(56)?;
        let ncg = u64::from(endian.u32(&b, 44));
        let ipg = u64::from(endian.u32(&b, 184));
        let fpg = pos(188)?;
        let iblkno = pos(16)?;
        let inode_size = if ufs2 { 256 } else { 128 };
        let ptr_size = if ufs2 { 8 } else { 4 };
        let inopb = bsize / inode_size;
        let nindir = bsize / ptr_size;
        // The arithmetic every later address rests on must hold, else it is not
        // a superblock (or a damaged one that cannot be walked).
        if !bsize.is_power_of_two()
            || !(512..=1 << 20).contains(&bsize)
            || !fsize.is_power_of_two()
            || fsize < 512
            || fsize > bsize
            || frag != bsize / fsize
            || frag > 8
            || !(1..=MAX_CYLINDER_GROUPS).contains(&ncg)
            || ipg < inopb
            || inopb == 0
            || fpg == 0
            || iblkno == 0
            || iblkno >= fpg
            || u64::from(endian.u32(&b, 120)) != inopb
            || pos(116) != Some(nindir)
        {
            return None;
        }
        let size_frags = if ufs2 || endian.i32(&b, 36) <= 0 {
            u64::try_from(endian.i64(&b, 1080)).ok()?
        } else {
            u64::from(endian.u32(&b, 36))
        };
        // Counters: UFS2 keeps them in 64 bits after the pointer area, UFS1 in
        // the old 32-bit summary near the start.
        let count = |old: usize, new: usize| {
            if ufs2 {
                u64::try_from(endian.i64(&b, new)).unwrap_or(0)
            } else {
                u64::try_from(endian.i32(&b, old)).unwrap_or(0)
            }
        };
        let flags = endian.u32(&b, 1312);
        let flags = if ufs2 || flags & FS_FLAGS_UPDATED != 0 {
            flags
        } else {
            u32::from(b[211])
        };
        let (time, mount_time) = if ufs2 {
            (endian.i64(&b, 1072), endian.i64(&b, 1208))
        } else {
            (i64::from(endian.i32(&b, 32)), 0)
        };
        Some(Self {
            endian,
            ufs2,
            bsize,
            fsize,
            ncg,
            ipg,
            fpg,
            iblkno,
            cgoffset: pos(24).unwrap_or(0),
            cgmask: endian.u32(&b, 28),
            inopb,
            inode_size,
            nindir,
            size_frags,
            free_blocks: count(196, 1016),
            free_frags: count(204, 1032),
            free_inodes: count(200, 1024),
            maxsymlinklen: pos(1320).unwrap_or(0),
            // `fs_old_inodefmt` is UFS1's: a PS4 leaves it 0 on UFS2, which
            // never had the pre-4.4BSD layout.
            new_format: ufs2 || endian.i32(&b, 1324) >= 2,
            // Solaris writes 2 ("stable") for a clean volume, the BSDs 1.
            clean: matches!(b[209], 1 | 2) && flags & (FS_UNCLEAN | FS_NEEDSFSCK) == 0,
            flags,
            time,
            mount_time,
            volume_name: text(&b[680..712]),
            mount_point: text(&b[212..680]),
        })
    }

    /// The first superblock found at a standard place of the volume starting at
    /// `start`.
    fn find(source: &dyn DataSource, start: u64) -> Option<Self> {
        SB_LOCATIONS
            .iter()
            .find_map(|&loc| Self::parse_at(source, start.checked_add(loc)?, loc))
    }

    fn inodes(&self) -> u64 {
        self.ncg.saturating_mul(self.ipg)
    }

    fn version(&self) -> &'static str {
        if self.ufs2 {
            "UFS2"
        } else {
            "UFS1"
        }
    }

    /// First fragment of cylinder group `cg`.
    fn cg_start(&self, cg: u64) -> Option<u64> {
        let base = self.fpg.checked_mul(cg)?;
        if self.ufs2 {
            return Some(base);
        }
        // UFS1 staggers the groups: `cgoffset * (cg & ~cgmask)`.
        let stagger = u64::from(cg as u32 & !self.cgmask);
        base.checked_add(self.cgoffset.checked_mul(stagger)?)
    }

    /// Byte offset of inode `n`, when it is inside the volume's inode tables.
    fn inode_offset(&self, n: u32) -> Option<u64> {
        let n = u64::from(n);
        if n == 0 || n >= self.inodes() {
            return None;
        }
        let cg = n / self.ipg;
        let frag = self
            .cg_start(cg)?
            .checked_add(self.iblkno)?
            .checked_add((n % self.ipg) / self.inopb * (self.bsize / self.fsize))?;
        frag.checked_mul(self.fsize)?
            .checked_add((n % self.ipg) % self.inopb * self.inode_size)
    }
}

pub struct UfsParser;

/// What a UFS superblock at a volume's standard place says, for the partition
/// table's "detected filesystem" column and the recovery of volumes.
pub(crate) struct Probe {
    pub version: &'static str,
    pub label: Option<String>,
    /// The volume's size in bytes.
    pub size: u64,
}

pub(crate) fn probe_signature(source: &dyn DataSource, start: u64) -> Option<Probe> {
    Superblock::find(source, start).map(|sb| Probe {
        version: sb.version(),
        label: sb.volume_name.clone(),
        size: sb.size_frags.saturating_mul(sb.fsize),
    })
}

/// Whether the superblock magic of a UFS volume of that version (either byte
/// order) is at `at + 1372` of `buf`: the deep scan's cheap test, a superblock
/// being 8 (UFS1) or 64 KiB (UFS2) into its volume.
pub(crate) fn magic_in(buf: &[u8], at: usize, ufs2: bool) -> bool {
    at.checked_add(MAGIC_OFF)
        .and_then(|s| buf.get(s..s + 4))
        .is_some_and(|m| {
            if ufs2 {
                matches!(m, [0x19, 0x54, 1, 0x19] | [0x19, 1, 0x54, 0x19])
            } else {
                matches!(m, [0, 1, 0x19, 0x54] | [0x54, 0x19, 1, 0])
            }
        })
}

impl FileSystemParser for UfsParser {
    fn name(&self) -> &'static str {
        "UFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Superblock::find(source, 0).is_some()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let sb =
            Superblock::find(source.as_ref(), 0).ok_or_else(|| fs_err("not a UFS superblock"))?;
        let len = source.len();
        Ok(Box::new(UfsFs { source, sb, len }))
    }
}

#[derive(Debug, Clone)]
struct Inode {
    ino: u32,
    mode: u16,
    nlink: u16,
    uid: u32,
    gid: u32,
    size: u64,
    /// Blocks held, in 512-byte units.
    blocks: u64,
    atime: i64,
    mtime: i64,
    ctime: i64,
    birth: Option<i64>,
    flags: u32,
    generation: u32,
    direct: [i64; NDADDR],
    indirect: [i64; 3],
    /// The pointer area as bytes: a short symbolic link's target.
    inline: Vec<u8>,
}

impl Inode {
    fn kind(&self) -> u16 {
        self.mode & S_IFMT
    }

    fn is_dir(&self) -> bool {
        self.kind() == S_IFDIR
    }
}

/// One record of a directory.
#[derive(Debug, Clone)]
struct RawEntry {
    ino: u32,
    name: String,
    /// Found in a record's slack (or with its inode freed): the name outlived
    /// the entry.
    deleted: bool,
    /// Byte offset of the record in the directory.
    offset: u64,
}

pub struct UfsFs {
    source: Arc<dyn DataSource>,
    sb: Superblock,
    len: u64,
}

fn date(secs: i64) -> Option<String> {
    crate::util::unix_seconds_text(secs)
}

/// What `DIRSIZ` gives: the record's own size, name and NUL padded to 4.
fn record_size(namlen: usize) -> usize {
    (8 + namlen + 1 + 3) & !3
}

/// A name a deleted record can plausibly have kept: printable, no slash.
fn plausible_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&c| c >= 0x20 && c != 0x7F && c != b'/')
}

impl UfsFs {
    fn read(&self, off: u64, len: u64) -> Result<Vec<u8>, ForensicsError> {
        self.source
            .read_range(off..off.saturating_add(len))
            .map_err(|e| fs_err(format!("read error: {e}")))
    }

    fn read_inode(&self, ino: u32) -> Result<Inode, ForensicsError> {
        let sb = &self.sb;
        let at = sb
            .inode_offset(ino)
            .ok_or_else(|| fs_err(format!("UFS: inode {ino} is outside the volume")))?;
        let d = self.read(at, sb.inode_size)?;
        if (d.len() as u64) < sb.inode_size {
            return Err(fs_err("UFS: truncated inode"));
        }
        let e = sb.endian;
        let mode = e.u16(&d, 0);
        let nlink = e.u16(&d, 2);
        if sb.ufs2 {
            let mut direct = [0i64; NDADDR];
            for (i, p) in direct.iter_mut().enumerate() {
                *p = e.i64(&d, 112 + i * 8);
            }
            let mut indirect = [0i64; 3];
            for (i, p) in indirect.iter_mut().enumerate() {
                *p = e.i64(&d, 208 + i * 8);
            }
            return Ok(Inode {
                ino,
                mode,
                nlink,
                uid: e.u32(&d, 4),
                gid: e.u32(&d, 8),
                size: e.u64(&d, 16),
                blocks: e.u64(&d, 24),
                atime: e.i64(&d, 32),
                mtime: e.i64(&d, 40),
                ctime: e.i64(&d, 48),
                birth: Some(e.i64(&d, 56)),
                flags: e.u32(&d, 88),
                generation: e.u32(&d, 80),
                direct,
                indirect,
                inline: d[112..232].to_vec(),
            });
        }
        let mut direct = [0i64; NDADDR];
        for (i, p) in direct.iter_mut().enumerate() {
            *p = i64::from(e.i32(&d, 40 + i * 4));
        }
        let mut indirect = [0i64; 3];
        for (i, p) in indirect.iter_mut().enumerate() {
            *p = i64::from(e.i32(&d, 88 + i * 4));
        }
        // 4.4BSD keeps 32-bit uid/gid at 112/116. The older format has 16-bit
        // ones at 4/6; Solaris writes 0xFFFF there when the real one needs 32
        // bits and puts it at 116/120.
        let (uid, gid) = if sb.new_format {
            (e.u32(&d, 112), e.u32(&d, 116))
        } else {
            let (u, g) = (e.u16(&d, 4), e.u16(&d, 6));
            (
                if u == 0xFFFF {
                    e.u32(&d, 116)
                } else {
                    u32::from(u)
                },
                if g == 0xFFFF {
                    e.u32(&d, 120)
                } else {
                    u32::from(g)
                },
            )
        };
        Ok(Inode {
            ino,
            mode,
            nlink,
            uid,
            gid,
            size: e.u64(&d, 8),
            blocks: u64::from(e.u32(&d, 104)),
            atime: i64::from(e.i32(&d, 16)),
            mtime: i64::from(e.i32(&d, 24)),
            ctime: i64::from(e.i32(&d, 32)),
            birth: None,
            flags: e.u32(&d, 100),
            generation: e.u32(&d, 108),
            direct,
            indirect,
            inline: d[40..100].to_vec(),
        })
    }

    /// The byte range of `len` bytes starting at fragment `addr`, when it lies
    /// inside the volume.
    fn place(&self, addr: i64, len: u64) -> Result<u64, ForensicsError> {
        let off = u64::try_from(addr)
            .ok()
            .and_then(|a| a.checked_mul(self.sb.fsize))
            .filter(|&o| o.checked_add(len).is_some_and(|end| end <= self.len))
            .ok_or_else(|| fs_err("UFS: block pointer outside the volume"))?;
        Ok(off)
    }

    /// The pointers of the indirect block at fragment `addr`.
    fn pointers(&self, addr: i64) -> Result<Vec<i64>, ForensicsError> {
        let sb = &self.sb;
        let data = self.read(self.place(addr, sb.bsize)?, sb.bsize)?;
        let width = if sb.ufs2 { 8 } else { 4 };
        Ok(data
            .chunks_exact(width)
            .map(|c| {
                if sb.ufs2 {
                    sb.endian.i64(c, 0)
                } else {
                    i64::from(sb.endian.i32(c, 0))
                }
            })
            .collect())
    }

    /// The run list of `inode`'s first `size` bytes: `(volume byte offset, length)`
    /// in file order, a hole being [`RUN_HOLE`].
    fn runs(&self, inode: &Inode, size: u64) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let mut w = Walk {
            fs: self,
            size,
            blocks: size.div_ceil(self.sb.bsize),
            next: 0,
            runs: Vec::new(),
            reads: 0,
        };
        for &p in &inode.direct {
            w.visit(p, 0)?;
        }
        for (i, &p) in inode.indirect.iter().enumerate() {
            w.visit(p, i as u32 + 1)?;
        }
        // Past the last pointer the rest of the size is a hole.
        let rest = w.blocks.saturating_sub(w.next);
        w.hole(rest)?;
        Ok(w.runs)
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

    /// One record of a directory chunk at `o`, when it is well formed:
    /// `(inode, record length, name length)`.
    fn record(&self, chunk: &[u8], o: usize) -> Option<(u32, usize, usize)> {
        let e = self.sb.endian;
        let head = chunk.get(o..o.checked_add(8)?)?;
        let ino = e.u32(head, 0);
        let reclen = usize::from(e.u16(head, 4));
        // Where the name length lives: after a type byte, except in the old
        // little-endian layout where it is the 16-bit field itself.
        let namlen = if e == Endian::Little && !self.sb.new_format {
            usize::from(head[6])
        } else {
            usize::from(head[7])
        };
        (reclen >= 8 && reclen % 4 == 0 && o + reclen <= chunk.len() && 8 + namlen <= reclen)
            .then_some((ino, reclen, namlen))
    }

    /// The records of a directory's bytes: the live ones, then the deleted names
    /// still in the slack of a record.
    fn parse_dir(&self, data: &[u8]) -> Vec<RawEntry> {
        let mut out = Vec::new();
        let total = self.sb.inodes();
        for (ci, chunk) in data.chunks(DIRBLKSIZ).enumerate() {
            let base = (ci * DIRBLKSIZ) as u64;
            let mut o = 0usize;
            while let Some((ino, reclen, namlen)) = self.record(chunk, o) {
                let name = &chunk[o + 8..o + 8 + namlen];
                if namlen > 0 && !name.contains(&b'/') && !name.contains(&0) {
                    let text = String::from_utf8_lossy(name).into_owned();
                    match ino {
                        0 if plausible_name(name) => out.push(RawEntry {
                            ino: 0,
                            name: text,
                            deleted: true,
                            offset: base + o as u64,
                        }),
                        // Inode 1 marks a whiteout (a name hiding another layer).
                        0 | 1 => {}
                        _ => out.push(RawEntry {
                            ino,
                            name: text,
                            deleted: false,
                            offset: base + o as u64,
                        }),
                    }
                }
                let own = record_size(namlen);
                if reclen > own && ino != 0 {
                    self.slack(chunk, o + own, o + reclen, base, total, &mut out);
                }
                o += reclen;
            }
        }
        out
    }

    /// The deleted records inside `chunk[start..end]`: a removed record keeps its
    /// inode, length and name, and the live one before it just grew over it.
    fn slack(
        &self,
        chunk: &[u8],
        start: usize,
        end: usize,
        base: u64,
        total: u64,
        out: &mut Vec<RawEntry>,
    ) {
        let mut pending = vec![(start, end)];
        let mut seen = 0;
        while let Some((mut p, stop)) = pending.pop() {
            while p + MIN_RECORD <= stop && seen < MAX_SLACK_RECORDS {
                seen += 1;
                let Some((ino, reclen, namlen)) = self.record(chunk, p) else {
                    break;
                };
                let name = &chunk[p + 8..p + 8 + namlen];
                if p + reclen > stop
                    || ino < 2
                    || u64::from(ino) >= total
                    || reclen < record_size(namlen)
                    || !plausible_name(name)
                    || name == b"."
                    || name == b".."
                {
                    break;
                }
                out.push(RawEntry {
                    ino,
                    name: String::from_utf8_lossy(name).into_owned(),
                    deleted: true,
                    offset: base + p as u64,
                });
                let own = record_size(namlen);
                if reclen > own {
                    pending.push((p + own, p + reclen));
                }
                p += reclen;
            }
        }
    }

    fn dir_entries(&self, dir: &Inode) -> Result<Vec<RawEntry>, ForensicsError> {
        if !dir.is_dir() {
            return Err(fs_err("UFS: not a directory"));
        }
        let size = dir.size.min(MAX_DIR_BYTES);
        let runs = self.runs(dir, size)?;
        Ok(self.parse_dir(&self.read_runs(&runs, size)?))
    }

    fn lookup(&self, dir: &Inode, name: &str) -> Result<u32, ForensicsError> {
        self.dir_entries(dir)?
            .into_iter()
            .find(|e| !e.deleted && e.name != "." && e.name != ".." && e.name == name)
            .map(|e| e.ino)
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

    fn to_dir_entry(
        &self,
        name: String,
        inode: &Inode,
        address: String,
        deleted: bool,
    ) -> DirEntry {
        let mut attributes = Vec::new();
        if inode.kind() == S_IFLNK {
            attributes.push("symlink");
        }
        if !inode.is_dir() && inode.nlink > 1 {
            attributes.push("hard link");
        }
        if inode.flags & 0x0002_0002 != 0 {
            attributes.push("immutable");
        }
        if inode.flags & 0x0004_0004 != 0 {
            attributes.push("append-only");
        }
        let physical = inode.blocks.saturating_mul(512);
        DirEntry {
            time_basis: None,
            children: None,
            name,
            is_dir: inode.is_dir(),
            logical_size: inode.size,
            physical_size: physical,
            created: inode.birth.and_then(date),
            modified: date(inode.mtime),
            accessed: date(inode.atime),
            attributes,
            node_id: u64::from(inode.ino),
            clusters_used: physical.div_ceil(self.sb.fsize),
            deleted,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: self.metadata_fields(inode),
            extended_attributes: Vec::new(),
            address,
        }
    }

    /// A deleted name whose inode is gone (or reused by another file): only the
    /// name and the number it had.
    fn bare_entry(&self, e: &RawEntry, dir: u32) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: e.name.clone(),
            is_dir: false,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: u64::from(e.ino),
            clusters_used: 0,
            deleted: true,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: format!("ufs:del:{dir}:{}:{}", e.offset, e.ino),
        }
    }

    fn entry_of(&self, e: &RawEntry, dir: u32) -> Option<DirEntry> {
        if !e.deleted {
            let child = self.read_inode(e.ino).ok()?;
            return Some(self.to_dir_entry(
                e.name.clone(),
                &child,
                format!("ufs:inode:{}", e.ino),
                false,
            ));
        }
        // A freed inode is cleared; one that still says what it held (mode kept,
        // no link left) gives the file back.
        match self.read_inode(e.ino) {
            Ok(i) if e.ino != 0 && i.mode != 0 && i.nlink == 0 && !i.is_dir() => {
                Some(self.to_dir_entry(
                    e.name.clone(),
                    &i,
                    format!("ufs:del:{dir}:{}:{}", e.offset, e.ino),
                    true,
                ))
            }
            _ => Some(self.bare_entry(e, dir)),
        }
    }

    fn open_inode(&self, inode: &Inode) -> Result<Box<dyn DataSource>, ForensicsError> {
        let name = format!("inode {}", inode.ino);
        match inode.kind() {
            S_IFLNK => {
                let sb = &self.sb;
                let fast =
                    inode.size < sb.maxsymlinklen || (sb.maxsymlinklen == 0 && inode.blocks == 0);
                let target = if fast {
                    let n = (inode.size as usize).min(inode.inline.len());
                    inode.inline[..n].to_vec()
                } else {
                    let size = inode.size.min(MAX_SYMLINK);
                    let runs = self.runs(inode, size)?;
                    self.read_runs(&runs, size)?
                };
                Ok(Box::new(BytesSource::dated(
                    target,
                    name,
                    date(inode.mtime),
                )))
            }
            S_IFREG | S_IFDIR => {
                let runs = self.runs(inode, inode.size)?;
                Ok(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    runs,
                    inode.size,
                    name,
                    inode.birth.and_then(date),
                    date(inode.mtime),
                    date(inode.atime),
                )))
            }
            // Devices, pipes and sockets hold no data of their own.
            _ => Ok(Box::new(BytesSource::named(Vec::new(), name))),
        }
    }

    fn metadata_fields(&self, inode: &Inode) -> Vec<MetadataField> {
        let mut f = vec![
            MetadataField::new("Owner UID", inode.uid.to_string()),
            MetadataField::new("Group GID", inode.gid.to_string()),
            MetadataField::new("Permissions", format!("{:04o}", inode.mode & 0o7777)),
            MetadataField::new("Link count", inode.nlink.to_string()),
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
        if inode.flags != 0 {
            f.push(MetadataField::new("Flags", flag_names(inode.flags)));
        }
        f
    }
}

/// `chflags` bits by name, the unknown ones in hexadecimal.
fn flag_names(flags: u32) -> String {
    const NAMES: [(u32, &str); 21] = [
        (0x1, "no dump"),
        (0x2, "user immutable"),
        (0x4, "user append-only"),
        (0x8, "opaque"),
        (0x10, "user no-unlink"),
        (0x20, "compressed"),
        (0x40, "tracked"),
        (0x80, "system"),
        (0x100, "sparse"),
        (0x200, "offline"),
        (0x400, "reparse"),
        (0x800, "archive"),
        (0x1000, "read-only"),
        (0x2000, "no cache"),
        (0x8000, "hidden"),
        (0x1_0000, "archived"),
        (0x2_0000, "immutable"),
        (0x4_0000, "append-only"),
        (0x10_0000, "no-unlink"),
        (0x20_0000, "snapshot"),
        (0, ""),
    ];
    let mut out: Vec<String> = NAMES
        .iter()
        .filter(|(bit, _)| *bit != 0 && flags & bit != 0)
        .map(|(_, n)| (*n).to_string())
        .collect();
    let known: u32 = NAMES.iter().fold(0, |a, (b, _)| a | b);
    if flags & !known != 0 {
        out.push(format!("0x{:X}", flags & !known));
    }
    out.join(", ")
}

/// The walk over one file's block pointers, building its run list.
struct Walk<'a> {
    fs: &'a UfsFs,
    size: u64,
    /// Logical blocks of the file: `ceil(size / bsize)`.
    blocks: u64,
    /// The next logical block to place.
    next: u64,
    runs: Vec<(u64, u64)>,
    reads: u32,
}

impl Walk<'_> {
    fn push(&mut self, off: u64, len: u64) -> Result<(), ForensicsError> {
        if len == 0 {
            return Ok(());
        }
        match self.runs.last_mut() {
            Some((o, l)) if off == RUN_HOLE && *o == RUN_HOLE => *l += len,
            Some((o, l)) if off != RUN_HOLE && *o != RUN_HOLE && *o + *l == off => *l += len,
            _ => {
                if self.runs.len() >= MAX_RUNS {
                    return Err(fs_err("UFS: file too fragmented to map"));
                }
                self.runs.push((off, len));
            }
        }
        Ok(())
    }

    /// Bytes of the `n` logical blocks from `next` on (the file's last block may
    /// be short).
    fn span(&self, n: u64) -> u64 {
        let bsize = self.fs.sb.bsize;
        let end = (self.next.saturating_add(n))
            .saturating_mul(bsize)
            .min(self.size);
        end.saturating_sub(self.next.saturating_mul(bsize))
    }

    fn hole(&mut self, n: u64) -> Result<(), ForensicsError> {
        let n = n.min(self.blocks.saturating_sub(self.next));
        let len = self.span(n);
        self.push(RUN_HOLE, len)?;
        self.next += n;
        Ok(())
    }

    /// A pointer of the given depth: 0 is a data block, 1..=3 an indirect block
    /// of that many levels.
    fn visit(&mut self, addr: i64, level: u32) -> Result<(), ForensicsError> {
        if self.next >= self.blocks {
            return Ok(());
        }
        // Zero is a hole; 1 and 2 are a snapshot's "not copied" markers.
        if addr <= 2 {
            let span = self.fs.sb.nindir.saturating_pow(level);
            return self.hole(span);
        }
        if level == 0 {
            let len = self.span(1);
            let off = self.fs.place(addr, len)?;
            self.push(off, len)?;
            self.next += 1;
            return Ok(());
        }
        self.reads += 1;
        if self.reads > MAX_INDIRECT_READS {
            return Err(fs_err("UFS: too many indirect blocks"));
        }
        for p in self.fs.pointers(addr)? {
            if self.next >= self.blocks {
                break;
            }
            self.visit(p, level - 1)?;
        }
        Ok(())
    }
}

fn parse_address(addr: &str) -> Option<u32> {
    addr.strip_prefix("ufs:inode:")?.parse().ok()
}

/// `ufs:del:<directory inode>:<record offset>:<inode>`.
fn parse_deleted(addr: &str) -> Option<(u32, u64, u32)> {
    let mut it = addr.strip_prefix("ufs:del:")?.split(':');
    Some((
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    ))
}

fn flag_list(flags: u32) -> String {
    [
        (FS_DOSOFTDEP, "soft updates"),
        (FS_SUJ, "soft updates journal"),
        (FS_GJOURNAL, "gjournal"),
        (FS_ACLS, "POSIX.1e ACLs"),
        (FS_NFS4ACLS, "NFSv4 ACLs"),
        (FS_MULTILABEL, "MAC multilabel"),
        (FS_METACKHASH, "metadata checksums"),
        (FS_TRIM, "TRIM"),
        (FS_NEEDSFSCK, "needs fsck"),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, n)| *n)
    .collect::<Vec<_>>()
    .join(", ")
}

impl FileSystem for UfsFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["immutable", "append-only", "symlink", "hard link"]
    }

    /// UFS is case-sensitive.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let sb = &self.sb;
        let total_bytes = sb.size_frags.saturating_mul(sb.fsize);
        let free = sb
            .free_blocks
            .saturating_mul(sb.bsize)
            .saturating_add(sb.free_frags.saturating_mul(sb.fsize))
            .min(total_bytes);
        let inodes = sb.inodes();
        let mut p = vec![
            FsProperty::byte_count("totalBytes", total_bytes),
            FsProperty::bytes("blockSize", sb.bsize),
            FsProperty::bytes("ufsFragmentSize", sb.fsize),
            FsProperty::number("inodeCount", inodes),
            FsProperty::ratio("freeInodes", sb.free_inodes.min(inodes), inodes),
            FsProperty::bytes("inodeSize", sb.inode_size),
            FsProperty::number("ufsCylinderGroups", sb.ncg),
            FsProperty::number("inodesPerGroup", sb.ipg),
            FsProperty::text("ufsVersion", sb.version()),
            FsProperty::text(
                "ufsByteOrder",
                if sb.endian == Endian::Little {
                    "little-endian"
                } else {
                    "big-endian"
                },
            ),
            FsProperty::flag("extCleanUnmount", sb.clean),
        ];
        let features = flag_list(sb.flags);
        if !features.is_empty() {
            p.push(FsProperty::text("ufsFeatures", features));
        }
        if let Some(t) = date(sb.time) {
            p.push(FsProperty::timestamp("extLastWrite", t));
        }
        if let Some(t) = date(sb.mount_time) {
            p.push(FsProperty::timestamp("extLastMount", t));
        }
        if let Some(m) = &sb.mount_point {
            p.push(FsProperty::text("extLastMountedAt", m.clone()));
        }
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: sb.version().to_string(),
            label: sb.volume_name.clone(),
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free),
            free_bytes: free,
            properties: p,
            created: None,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let dir_ino = self.resolve_dir(&path_segments(path))?;
        let dir = self.read_inode(dir_ino)?;
        let mut out: Vec<DirEntry> = self
            .dir_entries(&dir)?
            .iter()
            .filter_map(|e| self.entry_of(e, dir_ino))
            .collect();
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
        if let Some((_, _, ino)) = address.and_then(parse_deleted) {
            // A deleted entry gives its file only while its inode still holds it.
            return match self.read_inode(ino) {
                Ok(i) if i.mode != 0 && i.nlink == 0 && !i.is_dir() => self.open_inode(&i),
                _ => Ok(Box::new(BytesSource::named(
                    Vec::new(),
                    format!("deleted inode {ino}"),
                ))),
            };
        }
        let segments = path_segments(path);
        let ino = match address.and_then(parse_address) {
            Some(n) => n,
            None if segments.is_empty() => ROOT_INODE,
            None => self.find_entry(&segments)?,
        };
        self.open_inode(&self.read_inode(ino)?)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.sb.inodes().saturating_sub(self.sb.free_inodes))
    }

    fn root_address(&self) -> String {
        format!("ufs:inode:{ROOT_INODE}")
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
            .iter()
            .filter_map(|e| self.entry_of(e, ino))
            .collect())
    }
}
