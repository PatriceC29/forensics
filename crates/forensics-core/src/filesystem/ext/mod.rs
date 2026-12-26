//! ext2/ext3/ext4 (cahier des charges §8/§9, fourth and last Phase-5 slice).
//! Pure structure parsing through [`DataSource`], hand-written like FAT/exFAT
//! rather than crate-backed like `ntfs`: the one Rust crate mature enough to
//! consider (`ext4-view`, MIT/Apache-2.0) only exposes a path-based API, with
//! no way to load an inode by its raw number -- incompatible with this
//! module's address-based re-open contract ([`DirEntry::address`]) and with
//! deleted-file recovery (§24), which needs exactly that. The on-disk format
//! is well documented (kernel.org, `Documentation/filesystems/ext4/`) and
//! structurally simpler than NTFS for reading: no real B+-tree to implement.
//!
//! **One superblock format, three generations** -- ext2/3/4 share the same
//! on-disk superblock; the generation is read from its feature flags
//! (`has_journal` for ext3, `extents`/`64bit` for ext4), never guessed from
//! anything else. [`Superblock::fs_type`].
//!
//! **Two block-mapping schemes, one shared run-list result.** ext2/3 map a
//! file's blocks through classic direct/indirect/double-indirect/triple-
//! indirect pointers in the inode; ext4 (per-inode `EXTENTS_FL`) uses an
//! extent tree instead. Both converge on the same `(offset, len)` run list
//! [`RunFileSource`] already expects (shared with `fat`/`exfat`). A run
//! offset of [`super::RUN_HOLE`] represents a sparse gap (a `0` block number
//! in the classic scheme, or a logical gap between extents) -- without this,
//! skipping a hole would shift every later byte backward instead of reading
//! it as zero.
//!
//! **Directories are a linked list of variable-length records
//! (`ext4_dir_entry_2`), not a B+-tree** -- exactly the same shape as FAT's
//! own directory entries, just inode-number + name instead of a full 32-byte
//! record. The optional `htree` hash index some large directories use
//! doesn't change this: its interior index blocks are deliberately formatted
//! as one giant deleted entry (inode number `0`) spanning the whole block,
//! so a reader that just follows `rec_len` and skips `inode == 0` entries
//! (as this module does) reads an `htree` directory's real content correctly
//! without ever implementing the hash index itself.
//!
//! **Real on-disk `.`/`..` records** (unlike exFAT/NTFS, which have neither)
//! -- their address is simply their own inode's address (`.` names the
//! directory's own inode, `..` its parent's), so `DirEntry::address`'s "a
//! `.`/`..` row carries the address of the directory it designates" falls
//! out for free from ext's own on-disk shape, with no special-casing needed
//! the way FAT's `to_dir_entry` needs.
//!
//! **A directory entry itself carries no size or timestamps** (unlike FAT's
//! 32-byte record or NTFS's `$FILE_NAME`) -- only a name and an inode
//! number. Listing a directory therefore means reading every child's own
//! inode; this is a structural property of the format, not a missed
//! optimization the way NTFS's `$I30`-only listing avoids exactly this cost.
//!
//! **Deleted-file recovery is architecturally the NTFS case, not FAT's**:
//! unlinking removes the directory's own reference to an inode immediately
//! (its `rec_len` absorbed into a neighbor, name bytes possibly still
//! physically present but not reliably recoverable from the directory data
//! alone), so [`scan_unreachable`](FileSystem::scan_unreachable) sweeps the
//! whole inode table instead, exactly like NTFS's MFT sweep. A candidate is
//! an inode the bitmap says is free (`links_count == 0`) whose own record
//! still looks like a real file (classic ext2/3 leaves `i_dtime` set until
//! reused) -- [`RecoveryStatus`] comes from cross-referencing its blocks
//! against the block bitmap, the same principle as NTFS's `$Bitmap` check.
//! Its recorded parent directory isn't recoverable this way (unlike a live
//! directory's own stale entry, whose parent is simply "here"), so it always
//! lands under the generic `[orphans]` bucket (`inventory.rs`) rather
//! than a real reconstructed parent -- no live `[orphans]` folder of its
//! own is implemented yet (NTFS has one; `install_unreachable_cache` is left
//! at its default no-op), only the background-inventory second pass.
//!
//! **Real-world content recovery is usually not possible, and that is
//! `ext`'s own fact, not a gap in this scan** -- confirmed against a genuine
//! `mkfs.ext4` volume (`a_real_ext4_volume_with_a_hard_link_a_symlink_and_a_deleted_file`,
//! `FORENSICS_EXT_TEST_IMAGE`): when the kernel evicts a fully-unlinked inode
//! (the ordinary case -- no process still has the file open), it *truncates*
//! it first, zeroing `i_size` and clearing every block pointer / extent
//! entry, then frees its blocks, all before this scan ever sees it. NTFS's
//! MFT record and FAT/exFAT's directory entry both survive a delete with
//! their allocation intact; ext's inode structurally does not. What
//! [`scan_unreachable`](FileSystem::scan_unreachable) still recovers even
//! then -- that a given inode number *was* a file, its mode, its deletion
//! time (`i_dtime`) -- has real forensic value (timeline evidence) on its
//! own; the block-bitmap cross-check above only produces actual recovered
//! *content* on the rarer paths where the pointers do survive (a crash
//! before eviction finished, certain journal-replay states) -- covered by
//! this module's own synthetic tests, which construct exactly that state,
//! since a healthy `rm` on a live system won't produce it to test against.
//!
//! **Known scope limits, left as ceilings rather than half-finished
//! generality**: only the near-universal `ext4_dir_entry_2` directory-entry
//! shape (with `file_type`) is parsed, not the pre-1998 `filetype`-less
//! variant; a symlink's target is exposed as its "file content" rather than
//! resolved; hard links across several directory entries to one inode share
//! one address ([`DirEntry::address`] `ext:inode:<n>`), so several *deleted*
//! entries under the same inode number can't be told apart -- the same
//! trade-off NTFS accepts for its own hard links.

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

use super::{
    path_segments, DirEntry, FileSystem, FileSystemParser, FsCreated, FsInfo, FsProperty,
    MetadataField, NameCompare, RecoveryStatus, RunFileSource, TimeBasis, UnreachableEntry,
    RUN_HOLE,
};
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

// --- Superblock (fixed location and layout regardless of block size) -----
const SB_OFFSET: u64 = 1024;
const SB_SIZE: usize = 1024;
const SB_MAGIC_OFF: usize = 0x38;
const SB_MAGIC: u16 = 0xEF53;

const SO_INODES_COUNT: usize = 0x00;
const SO_FREE_INODES_COUNT: usize = 0x10;
const SO_BLOCKS_COUNT_LO: usize = 0x04;
const SO_FREE_BLOCKS_COUNT_LO: usize = 0x0C;
const SO_FIRST_DATA_BLOCK: usize = 0x14;
const SO_LOG_BLOCK_SIZE: usize = 0x18;
const SO_BLOCKS_PER_GROUP: usize = 0x20;
const SO_INODES_PER_GROUP: usize = 0x28;
const SO_REV_LEVEL: usize = 0x4C;
const SO_FIRST_INO: usize = 0x54;
const SO_INODE_SIZE: usize = 0x58;
const SO_FEATURE_COMPAT: usize = 0x5C;
const SO_FEATURE_INCOMPAT: usize = 0x60;
const SO_VOLUME_NAME: usize = 0x78;
const SO_VOLUME_NAME_LEN: usize = 16;
const SO_BLOCKS_COUNT_HI: usize = 0x150;
const SO_FREE_BLOCKS_COUNT_HI: usize = 0x158;

const FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
const FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const FEATURE_INCOMPAT_64BIT: u32 = 0x0080;

const ROOT_INODE: u32 = 2;
const DEFAULT_FIRST_INO: u32 = 11; // rev0 (original ext2) has no s_first_ino field

// --- Block group descriptor (32 bytes, or 64 with the 64bit feature) -----
const GD_BLOCK_BITMAP_LO: usize = 0x00;
const GD_INODE_BITMAP_LO: usize = 0x04;
const GD_INODE_TABLE_LO: usize = 0x08;
const GD_BLOCK_BITMAP_HI: usize = 0x20;
const GD_INODE_BITMAP_HI: usize = 0x24;
const GD_INODE_TABLE_HI: usize = 0x28;

// --- Inode (128-byte base, larger with ext4's extra fields) --------------
const IN_MODE: usize = 0x00;
const IN_UID_LOW: usize = 0x02;
const IN_SIZE_LO: usize = 0x04;
const IN_ATIME: usize = 0x08;
const IN_CTIME: usize = 0x0C;
const IN_MTIME: usize = 0x10;
const IN_DTIME: usize = 0x14;
const IN_GID_LOW: usize = 0x18;
const IN_LINKS_COUNT: usize = 0x1A;
const IN_BLOCKS_LO: usize = 0x1C;
const IN_FLAGS: usize = 0x20;
const IN_BLOCK: usize = 0x28; // 60 bytes: direct/indirect pointers, or an extent tree
const IN_BLOCK_LEN: usize = 60;
const IN_GENERATION: usize = 0x64;
const IN_FILE_ACL: usize = 0x68;
const IN_SIZE_HIGH: usize = 0x6C;
const IN_BLOCKS_HIGH: usize = 0x74;
// osd2 (Linux2 variant), still within the 128-byte base inode.
const IN_UID_HIGH: usize = 0x78;
const IN_GID_HIGH: usize = 0x7A;
const IN_CHECKSUM_LO: usize = 0x7C;
const IN_CRTIME: usize = 0x90;
/// ext4 only, in the "extra fields" area past the 128-byte base (needs
/// `i_extra_isize`, same as `IN_CRTIME`, to actually be present) --
/// ext4's own per-inode project quota id.
const IN_PROJID: usize = 0x9C;

const INODE_FLAG_SECRM: u32 = 0x0000_0001;
const INODE_FLAG_UNRM: u32 = 0x0000_0002;
const INODE_FLAG_COMPR: u32 = 0x0000_0004;
const INODE_FLAG_SYNC: u32 = 0x0000_0008;
const INODE_FLAG_IMMUTABLE: u32 = 0x0000_0010;
const INODE_FLAG_APPEND: u32 = 0x0000_0020;
const INODE_FLAG_NODUMP: u32 = 0x0000_0040;
const INODE_FLAG_NOATIME: u32 = 0x0000_0080;
const INODE_FLAG_DIRTY: u32 = 0x0000_0100;
const INODE_FLAG_COMPRBLK: u32 = 0x0000_0200;
const INODE_FLAG_NOCOMPR: u32 = 0x0000_0400;
const INODE_FLAG_ENCRYPT: u32 = 0x0000_0800;
const INODE_FLAG_INDEX: u32 = 0x0000_1000;
const INODE_FLAG_IMAGIC: u32 = 0x0000_2000;
const INODE_FLAG_JOURNAL_DATA: u32 = 0x0000_4000;
const INODE_FLAG_NOTAIL: u32 = 0x0000_8000;
const INODE_FLAG_DIRSYNC: u32 = 0x0001_0000;
const INODE_FLAG_TOPDIR: u32 = 0x0002_0000;
const INODE_FLAG_HUGE_FILE: u32 = 0x0004_0000;
const INODE_FLAG_EXTENTS: u32 = 0x0008_0000;
const INODE_FLAG_VERITY: u32 = 0x0010_0000;
const INODE_FLAG_EA_INODE: u32 = 0x0020_0000;
const INODE_FLAG_EOFBLOCKS: u32 = 0x0040_0000;
const INODE_FLAG_NOCOW: u32 = 0x0080_0000;
const INODE_FLAG_DAX: u32 = 0x0200_0000;
const INODE_FLAG_INLINE_DATA: u32 = 0x1000_0000;
const INODE_FLAG_PROJINHERIT: u32 = 0x2000_0000;
const INODE_FLAG_CASEFOLD: u32 = 0x4000_0000;

/// `(flag bit, display name)`, in the order TN1150-style docs (here,
/// kernel.org's `Documentation/filesystems/ext4/inodes.rst`) list them --
/// every bit this module recognizes, used both for the narrow `attributes`
/// list (§9) and the fuller "Métadonnées" tab row (all set flags, not just
/// the 2 that already had a dedicated `attributes` entry).
const INODE_FLAG_NAMES: &[(u32, &str)] = &[
    (INODE_FLAG_SECRM, "secure-deletion"),
    (INODE_FLAG_UNRM, "undelete"),
    (INODE_FLAG_COMPR, "compressed"),
    (INODE_FLAG_SYNC, "synchronous"),
    (INODE_FLAG_IMMUTABLE, "immutable"),
    (INODE_FLAG_APPEND, "append-only"),
    (INODE_FLAG_NODUMP, "no-dump"),
    (INODE_FLAG_NOATIME, "no-atime"),
    (INODE_FLAG_DIRTY, "compr-dirty"),
    (INODE_FLAG_COMPRBLK, "compr-blocks"),
    (INODE_FLAG_NOCOMPR, "no-compress"),
    (INODE_FLAG_ENCRYPT, "encrypted"),
    (INODE_FLAG_INDEX, "htree-index"),
    (INODE_FLAG_IMAGIC, "imagic"),
    (INODE_FLAG_JOURNAL_DATA, "journaled-data"),
    (INODE_FLAG_NOTAIL, "no-tail-merge"),
    (INODE_FLAG_DIRSYNC, "dirsync"),
    (INODE_FLAG_TOPDIR, "top-level-dir"),
    (INODE_FLAG_HUGE_FILE, "huge-file"),
    (INODE_FLAG_EXTENTS, "extents"),
    (INODE_FLAG_VERITY, "fs-verity"),
    (INODE_FLAG_EA_INODE, "large-xattr-inode"),
    (INODE_FLAG_EOFBLOCKS, "eofblocks"),
    (INODE_FLAG_NOCOW, "no-copy-on-write"),
    (INODE_FLAG_DAX, "direct-access (DAX)"),
    (INODE_FLAG_INLINE_DATA, "inline-data"),
    (INODE_FLAG_PROJINHERIT, "project-hierarchy"),
    (INODE_FLAG_CASEFOLD, "casefold"),
];

const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xA000;

// --- Extent tree (ext4, EXTENTS_FL) ---------------------------------------
/// ext4's extent trees are at most 5 levels deep; a little room above.
const MAX_EXTENT_DEPTH: u16 = 8;
const EXTENT_MAGIC: u16 = 0xF30A;

// --- Directory entries (ext4_dir_entry_2) ---------------------------------
const DE_INODE: usize = 0x00;
const DE_REC_LEN: usize = 0x04;
const DE_NAME_LEN: usize = 0x06;
const DE_NAME: usize = 0x08;

/// Same guard as `fat`/`exfat`: a corrupt/looping directory can't balloon a
/// read past this.
const MAX_DIR_BYTES: u64 = 16 * 1024 * 1024;

pub struct ExtParser;

impl FileSystemParser for ExtParser {
    fn name(&self) -> &'static str {
        "ext2/3/4"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        Superblock::parse(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let sb = Superblock::parse(source.as_ref())?;
        let groups = read_group_descs(source.as_ref(), &sb)?;
        Ok(Box::new(ExtFs { source, sb, groups }))
    }
}

/// The parsed superblock -- everything needed to locate the group descriptor
/// table, an inode's own record, and to tell the three generations apart.
#[derive(Debug, Clone)]
struct Superblock {
    block_size: u64,
    blocks_count: u64,
    inodes_count: u32,
    free_inodes_count: u32,
    free_blocks_count: u64,
    first_data_block: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u16,
    first_ino: u32,
    feature_compat: u32,
    feature_incompat: u32,
    label: Option<String>,
}

impl Superblock {
    fn parse(source: &dyn DataSource) -> Result<Superblock, ForensicsError> {
        let sb = source
            .read_range(SB_OFFSET..SB_OFFSET + SB_SIZE as u64)
            .map_err(io_err)?;
        if sb.len() < SB_SIZE {
            return Err(fs_err("superblock too short"));
        }
        if u16le(&sb, SB_MAGIC_OFF) != SB_MAGIC {
            return Err(fs_err("not an ext2/3/4 superblock"));
        }
        let log_block_size = u32le(&sb, SO_LOG_BLOCK_SIZE);
        if log_block_size > 6 {
            return Err(fs_err("implausible ext block size"));
        }
        let block_size = 1024u64 << log_block_size;
        let inodes_count = u32le(&sb, SO_INODES_COUNT);
        let first_data_block = u32le(&sb, SO_FIRST_DATA_BLOCK);
        let blocks_per_group = u32le(&sb, SO_BLOCKS_PER_GROUP);
        let inodes_per_group = u32le(&sb, SO_INODES_PER_GROUP);
        let rev_level = u32le(&sb, SO_REV_LEVEL);
        let feature_compat = u32le(&sb, SO_FEATURE_COMPAT);
        let feature_incompat = u32le(&sb, SO_FEATURE_INCOMPAT);
        let (inode_size, first_ino) = if rev_level == 0 {
            (128, DEFAULT_FIRST_INO)
        } else {
            (u16le(&sb, SO_INODE_SIZE), u32le(&sb, SO_FIRST_INO))
        };
        if blocks_per_group == 0 || inodes_per_group == 0 || inode_size < 128 {
            return Err(fs_err("implausible ext superblock"));
        }
        let blocks_count_lo = u32le(&sb, SO_BLOCKS_COUNT_LO) as u64;
        let free_blocks_count_lo = u32le(&sb, SO_FREE_BLOCKS_COUNT_LO) as u64;
        let (blocks_count, free_blocks_count) = if feature_incompat & FEATURE_INCOMPAT_64BIT != 0 {
            (
                blocks_count_lo | ((u32le(&sb, SO_BLOCKS_COUNT_HI) as u64) << 32),
                free_blocks_count_lo | ((u32le(&sb, SO_FREE_BLOCKS_COUNT_HI) as u64) << 32),
            )
        } else {
            (blocks_count_lo, free_blocks_count_lo)
        };
        if blocks_count == 0 {
            return Err(fs_err("implausible ext superblock"));
        }
        let raw_label = &sb[SO_VOLUME_NAME..SO_VOLUME_NAME + SO_VOLUME_NAME_LEN];
        let label_end = raw_label
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(SO_VOLUME_NAME_LEN);
        let label =
            (label_end > 0).then(|| String::from_utf8_lossy(&raw_label[..label_end]).into_owned());
        Ok(Superblock {
            block_size,
            blocks_count,
            inodes_count,
            free_inodes_count: u32le(&sb, SO_FREE_INODES_COUNT),
            free_blocks_count,
            first_data_block,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            first_ino,
            feature_compat,
            feature_incompat,
            label,
        })
    }

    fn group_count(&self) -> u32 {
        self.blocks_count.div_ceil(self.blocks_per_group as u64) as u32
    }

    /// e2fsprogs' own default: 64 bytes once the `64bit` feature is on
    /// (a volume can in principle override the size via `s_desc_size`, an
    /// exotic case not handled here), 32 otherwise.
    fn desc_size(&self) -> u64 {
        if self.feature_incompat & FEATURE_INCOMPAT_64BIT != 0 {
            64
        } else {
            32
        }
    }

    /// The group descriptor table immediately follows the block holding the
    /// superblock -- block 0 for a block size bigger than 1024 (the
    /// superblock then starts partway through it), block 1 otherwise
    /// (block 0 is a reserved boot block). `first_data_block` already
    /// encodes exactly this split.
    fn gdt_start(&self) -> u64 {
        (self.first_data_block as u64 + 1) * self.block_size
    }

    fn fs_type(&self) -> &'static str {
        if self.feature_incompat & (FEATURE_INCOMPAT_EXTENTS | FEATURE_INCOMPAT_64BIT) != 0 {
            "ext4"
        } else if self.feature_compat & FEATURE_COMPAT_HAS_JOURNAL != 0 {
            "ext3"
        } else {
            "ext2"
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct GroupDesc {
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
}

fn read_group_descs(
    source: &dyn DataSource,
    sb: &Superblock,
) -> Result<Vec<GroupDesc>, ForensicsError> {
    let n = sb.group_count() as usize;
    let desc_size = sb.desc_size();
    let bytes = source
        .read_range(sb.gdt_start()..sb.gdt_start() + n as u64 * desc_size)
        .map_err(io_err)?;
    // `n` comes from the superblock (blocks / blocks per group, both on
    // disk): a crafted one asks for billions of groups. The descriptors
    // actually present bound it -- a shorter table is an error just below.
    if bytes.len() < n * desc_size as usize {
        return Err(fs_err("truncated group descriptor table"));
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let base = i * desc_size as usize;
        let d = bytes
            .get(base..base + desc_size as usize)
            .ok_or_else(|| fs_err("truncated group descriptor table"))?;
        let block_bitmap_lo = u32le(d, GD_BLOCK_BITMAP_LO) as u64;
        let inode_bitmap_lo = u32le(d, GD_INODE_BITMAP_LO) as u64;
        let inode_table_lo = u32le(d, GD_INODE_TABLE_LO) as u64;
        let (block_bitmap, inode_bitmap, inode_table) = if desc_size >= 64 {
            (
                block_bitmap_lo | ((u32le(d, GD_BLOCK_BITMAP_HI) as u64) << 32),
                inode_bitmap_lo | ((u32le(d, GD_INODE_BITMAP_HI) as u64) << 32),
                inode_table_lo | ((u32le(d, GD_INODE_TABLE_HI) as u64) << 32),
            )
        } else {
            (block_bitmap_lo, inode_bitmap_lo, inode_table_lo)
        };
        out.push(GroupDesc {
            block_bitmap: block_bitmap * sb.block_size,
            inode_bitmap: inode_bitmap * sb.block_size,
            inode_table: inode_table * sb.block_size,
        });
    }
    Ok(out)
}

/// The fields of one inode record this module actually needs.
#[derive(Debug, Clone)]
struct RawInode {
    mode: u16,
    size: u64,
    links_count: u16,
    blocks_512: u64,
    flags: u32,
    block_area: [u8; IN_BLOCK_LEN],
    atime: u32,
    mtime: u32,
    ctime: u32,
    dtime: u32,
    /// ext4 only (needs the extra-fields area past the 128-byte base) --
    /// ext2/3's closest available approximation is `ctime`.
    crtime: Option<u32>,
    /// Full 32-bit owner/group (low 16 bits always present; high 16 bits
    /// from the Linux `osd2` union, within the 128-byte base inode).
    uid: u32,
    gid: u32,
    /// `i_generation` -- an NFS-style file version, bumped by some tools
    /// (rarely all zero in practice on a real volume, unlike most other
    /// filesystems' closest equivalents).
    generation: u32,
    /// `i_file_acl_lo` -- the block holding this inode's extended
    /// attributes (xattrs), `0` when it has none. Only presence/location is
    /// surfaced here; the xattr block's own contents aren't parsed.
    file_acl: u32,
    /// `l_i_checksum_lo` (osd2, always within the 128-byte base) --
    /// meaningless (stays `0`) unless the volume's `metadata_csum` feature
    /// is enabled.
    checksum_lo: u16,
    /// `i_projid` -- ext4 only, needs the same extra-fields area as
    /// `crtime`. `None` (not "0", a valid project id) when the record is
    /// too short to carry it at all.
    projid: Option<u32>,
}

pub struct ExtFs {
    source: Arc<dyn DataSource>,
    sb: Superblock,
    groups: Vec<GroupDesc>,
}

impl ExtFs {
    /// The facts the superblock records beyond geometry -- UUID, feature
    /// list, clean/error state, last mount/write/check, lifetime writes, the
    /// mkfs time (the filesystem's creation date). Decoded from the raw
    /// 1 KiB superblock (offsets: the ext4 on-disk layout); a field that
    /// reads zero was never set and is left out rather than shown as an
    /// epoch date.
    fn superblock_properties(
        &self,
        free_blocks: u64,
        total_bytes: u64,
    ) -> (Vec<FsProperty>, Option<FsCreated>) {
        let sb = &self.sb;
        let raw = self.read(SB_OFFSET, SB_SIZE as u64).unwrap_or_default();
        let get = |off: usize, len: usize| raw.get(off..off + len);
        let u16_at = |o: usize| get(o, 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()));
        let u32_at = |o: usize| get(o, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let u64_at = |o: usize| get(o, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let when = |o: usize| u32_at(o).and_then(ext_datetime);

        let mut p = vec![
            FsProperty::byte_count("totalBytes", total_bytes),
            FsProperty::bytes("blockSize", sb.block_size),
            FsProperty::number("totalBlocks", sb.blocks_count),
            FsProperty::ratio("freeBlocks", free_blocks, sb.blocks_count),
            FsProperty::number("inodeCount", sb.inodes_count as u64),
            FsProperty::ratio(
                "freeInodes",
                sb.free_inodes_count as u64,
                sb.inodes_count as u64,
            ),
            FsProperty::bytes("inodeSize", sb.inode_size as u64),
            FsProperty::number("blocksPerGroup", sb.blocks_per_group as u64),
            FsProperty::number("inodesPerGroup", sb.inodes_per_group as u64),
            FsProperty::number("groupCount", sb.group_count() as u64),
        ];
        if let Some(rev) = u32_at(SO_REV_LEVEL) {
            p.push(FsProperty::number("extRevision", rev as u64));
        }
        if let Some(uuid) = get(0x68, 16) {
            p.push(FsProperty::text(
                "volumeUuid",
                crate::util::uuid_lower(uuid),
            ));
        }
        let ro_compat = u32_at(0x64).unwrap_or(0);
        p.push(FsProperty::text(
            "extFeatures",
            feature_names(sb.feature_compat, sb.feature_incompat, ro_compat),
        ));
        if let Some(os) = u32_at(0x48) {
            p.push(FsProperty::text("extCreatorOs", creator_os(os)));
        }
        // State: was the volume unmounted cleanly, did the kernel record an
        // error, and does its journal still need replaying (an unclean stop).
        if let Some(state) = u16_at(0x3A) {
            p.push(FsProperty::flag("extCleanUnmount", state & 0x1 != 0));
            p.push(FsProperty::flag("extHasErrors", state & 0x2 != 0));
        }
        p.push(FsProperty::flag(
            "extNeedsRecovery",
            sb.feature_incompat & FEATURE_INCOMPAT_RECOVER != 0,
        ));
        for (key, off) in [
            ("extLastMount", 0x2C),
            ("extLastWrite", 0x30),
            ("extLastCheck", 0x40),
        ] {
            if let Some(d) = when(off) {
                p.push(FsProperty::timestamp(key, d));
            }
        }
        if let Some(n) = u16_at(0x34).filter(|&n| n > 0) {
            p.push(FsProperty::number("extMountCount", n as u64));
        }
        if let Some(dir) = get(0x88, 64)
            .map(|b| {
                b.iter()
                    .take_while(|&&c| c != 0)
                    .copied()
                    .collect::<Vec<u8>>()
            })
            .filter(|b| !b.is_empty())
        {
            p.push(FsProperty::text(
                "extLastMountedAt",
                String::from_utf8_lossy(&dir).into_owned(),
            ));
        }
        if let Some(kb) = u64_at(0x178).filter(|&k| k > 0) {
            p.push(FsProperty::bytes(
                "extLifetimeWrites",
                kb.saturating_mul(1024),
            ));
        }
        if let Some(n) = u32_at(0x194).filter(|&n| n > 0) {
            p.push(FsProperty::number("extErrorCount", n as u64));
            for (key, off) in [("extFirstError", 0x198), ("extLastError", 0x1CC)] {
                if let Some(d) = when(off) {
                    p.push(FsProperty::timestamp(key, d));
                }
            }
        }
        let created = when(0x108).map(|timestamp| FsCreated {
            timestamp,
            source: "superblock (s_mkfs_time)".to_string(),
            basis: TimeBasis::Utc,
        });
        (p, created)
    }

    fn read(&self, off: u64, len: u64) -> Result<Vec<u8>, ForensicsError> {
        self.source.read_range(off..off + len).map_err(io_err)
    }

    fn inode_offset(&self, n: u32) -> Result<u64, ForensicsError> {
        if n == 0 {
            return Err(fs_err("inode 0 does not exist"));
        }
        let idx = (n - 1) as u64;
        let group = (idx / self.sb.inodes_per_group as u64) as usize;
        let index_in_group = idx % self.sb.inodes_per_group as u64;
        let gd = self
            .groups
            .get(group)
            .ok_or_else(|| fs_err("inode belongs to a nonexistent block group"))?;
        Ok(gd.inode_table + index_in_group * self.sb.inode_size as u64)
    }

    fn read_inode(&self, n: u32) -> Result<RawInode, ForensicsError> {
        let off = self.inode_offset(n)?;
        let data = self.read(off, self.sb.inode_size as u64)?;
        if data.len() < 128 {
            return Err(fs_err("truncated inode"));
        }
        let mode = u16le(&data, IN_MODE);
        let size_lo = u32le(&data, IN_SIZE_LO) as u64;
        let size_high = if data.len() > IN_SIZE_HIGH + 3 {
            u32le(&data, IN_SIZE_HIGH) as u64
        } else {
            0
        };
        // `i_size_high` is only a size extension for a regular file; for a
        // directory (or anything else) the same field is `i_dir_acl`, an
        // unrelated ACL block pointer.
        let size = if mode & S_IFMT == 0x8000 {
            size_lo | (size_high << 32)
        } else {
            size_lo
        };
        let blocks_lo = u32le(&data, IN_BLOCKS_LO) as u64;
        let blocks_high = if data.len() > IN_BLOCKS_HIGH + 1 {
            u16le(&data, IN_BLOCKS_HIGH) as u64
        } else {
            0
        };
        let mut block_area = [0u8; IN_BLOCK_LEN];
        block_area.copy_from_slice(&data[IN_BLOCK..IN_BLOCK + IN_BLOCK_LEN]);
        let crtime = (data.len() > IN_CRTIME + 3)
            .then(|| u32le(&data, IN_CRTIME))
            .filter(|&v| v != 0);
        let uid = u16le(&data, IN_UID_LOW) as u32 | ((u16le(&data, IN_UID_HIGH) as u32) << 16);
        let gid = u16le(&data, IN_GID_LOW) as u32 | ((u16le(&data, IN_GID_HIGH) as u32) << 16);
        Ok(RawInode {
            mode,
            size,
            links_count: u16le(&data, IN_LINKS_COUNT),
            blocks_512: blocks_lo | (blocks_high << 32),
            flags: u32le(&data, IN_FLAGS),
            block_area,
            atime: u32le(&data, IN_ATIME),
            mtime: u32le(&data, IN_MTIME),
            ctime: u32le(&data, IN_CTIME),
            dtime: u32le(&data, IN_DTIME),
            crtime,
            uid,
            gid,
            generation: u32le(&data, IN_GENERATION),
            file_acl: u32le(&data, IN_FILE_ACL),
            checksum_lo: u16le(&data, IN_CHECKSUM_LO),
            projid: (data.len() > IN_PROJID + 3).then(|| u32le(&data, IN_PROJID)),
        })
    }

    /// The byte run-list backing `inode`'s own `want_blocks` blocks of
    /// content -- classic indirect pointers or an extent tree, whichever
    /// `EXTENTS_FL` says this inode uses.
    fn inode_runs(
        &self,
        inode: &RawInode,
        want_blocks: u64,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        if inode.flags & INODE_FLAG_EXTENTS != 0 {
            self.extent_runs(&inode.block_area, want_blocks)
        } else {
            self.classic_runs(&inode.block_area, want_blocks)
        }
    }

    fn classic_runs(
        &self,
        block_area: &[u8; IN_BLOCK_LEN],
        want_blocks: u64,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let mut blocks: Vec<u32> = Vec::new();
        for i in 0..12 {
            if blocks.len() as u64 >= want_blocks {
                break;
            }
            blocks.push(u32le(block_area, i * 4));
        }
        if (blocks.len() as u64) < want_blocks {
            let single = u32le(block_area, 48);
            self.collect_indirect(single, 1, want_blocks, &mut blocks)?;
        }
        if (blocks.len() as u64) < want_blocks {
            let double = u32le(block_area, 52);
            self.collect_indirect(double, 2, want_blocks, &mut blocks)?;
        }
        if (blocks.len() as u64) < want_blocks {
            let triple = u32le(block_area, 56);
            self.collect_indirect(triple, 3, want_blocks, &mut blocks)?;
        }
        Ok(self.blocks_to_runs(&blocks))
    }

    /// Appends up to `want` block numbers reachable through an indirect
    /// block of the given `depth` (1 = single, 2 = double, 3 = triple) --
    /// `0` for a not-yet-allocated pointer, meaning a hole at that logical
    /// position (kept as a `0` entry so `blocks_to_runs` can represent it).
    fn collect_indirect(
        &self,
        block_num: u32,
        depth: u32,
        want: u64,
        out: &mut Vec<u32>,
    ) -> Result<(), ForensicsError> {
        if out.len() as u64 >= want {
            return Ok(());
        }
        if block_num == 0 {
            let leaves = leaf_span(depth, self.sb.block_size);
            for _ in 0..leaves {
                if out.len() as u64 >= want {
                    break;
                }
                out.push(0);
            }
            return Ok(());
        }
        let data = self.read(block_num as u64 * self.sb.block_size, self.sb.block_size)?;
        if depth == 1 {
            for chunk in data.chunks_exact(4) {
                if out.len() as u64 >= want {
                    break;
                }
                out.push(u32::from_le_bytes(chunk.try_into().unwrap()));
            }
        } else {
            for chunk in data.chunks_exact(4) {
                if out.len() as u64 >= want {
                    break;
                }
                let child = u32::from_le_bytes(chunk.try_into().unwrap());
                self.collect_indirect(child, depth - 1, want, out)?;
            }
        }
        Ok(())
    }

    fn blocks_to_runs(&self, blocks: &[u32]) -> Vec<(u64, u64)> {
        let bs = self.sb.block_size;
        let mut runs = Vec::new();
        for &b in blocks {
            if b == 0 {
                push_hole(&mut runs, bs);
            } else {
                push_real(&mut runs, b as u64 * bs, bs);
            }
        }
        runs
    }

    fn extent_runs(
        &self,
        block_area: &[u8; IN_BLOCK_LEN],
        want_blocks: u64,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let mut leaves: Vec<(u32, u64, u32)> = Vec::new(); // (logical_block, physical_block, len)
        self.walk_extent_node(block_area, &mut leaves)?;
        leaves.sort_by_key(|&(lb, _, _)| lb);
        let bs = self.sb.block_size;
        let mut runs = Vec::new();
        let mut next_logical = 0u64;
        for (lb, pb, len) in leaves {
            let lb = lb as u64;
            let len = len as u64;
            if lb > next_logical {
                push_hole(&mut runs, (lb - next_logical) * bs);
            }
            push_real(&mut runs, pb * bs, len * bs);
            next_logical = lb + len;
        }
        if next_logical < want_blocks {
            push_hole(&mut runs, (want_blocks - next_logical) * bs);
        }
        Ok(runs)
    }

    /// Recursively walks an extent tree node (the inode's own 60-byte
    /// `i_block` area for the root, or a full block for any deeper node),
    /// collecting every leaf extent it finds.
    fn walk_extent_node(
        &self,
        node: &[u8],
        out: &mut Vec<(u32, u64, u32)>,
    ) -> Result<(), ForensicsError> {
        self.walk_extent_level(node, out, MAX_EXTENT_DEPTH + 1)
    }

    /// [`Self::walk_extent_node`] of a node below one of depth `above`: each
    /// level is strictly shallower than its parent's (a node that points at
    /// itself, or back up, is damage -- an error, never an endless descent).
    fn walk_extent_level(
        &self,
        node: &[u8],
        out: &mut Vec<(u32, u64, u32)>,
        above: u16,
    ) -> Result<(), ForensicsError> {
        if node.len() < 12 || u16le(node, 0) != EXTENT_MAGIC {
            return Err(fs_err("bad extent tree header"));
        }
        let entries = u16le(node, 2) as usize;
        let depth = u16le(node, 6);
        if depth >= above {
            return Err(fs_err("extent tree depth does not decrease"));
        }
        for i in 0..entries {
            let base = 12 + i * 12;
            let Some(rec) = node.get(base..base + 12) else {
                break;
            };
            if depth == 0 {
                let ee_block = u32le(rec, 0);
                let ee_len_raw = u16le(rec, 4);
                // > 32768 marks an uninitialized (preallocated) extent, the
                // real length being `ee_len - 32768` -- read through it
                // regardless (this is a read-only forensic reader, not a
                // filesystem driver that must hide unwritten space).
                let len = if ee_len_raw > 32768 {
                    ee_len_raw - 32768
                } else {
                    ee_len_raw
                } as u32;
                let start_hi = u16le(rec, 6) as u64;
                let start_lo = u32le(rec, 8) as u64;
                out.push((ee_block, (start_hi << 32) | start_lo, len));
            } else {
                let leaf_lo = u32le(rec, 4) as u64;
                let leaf_hi = u16le(rec, 8) as u64;
                let child = self.read(
                    (leaf_lo | (leaf_hi << 32)) * self.sb.block_size,
                    self.sb.block_size,
                )?;
                self.walk_extent_level(&child, out, depth)?;
            }
        }
        Ok(())
    }

    fn read_runs(&self, runs: &[(u64, u64)]) -> Result<Vec<u8>, ForensicsError> {
        let mut out = Vec::new();
        for &(off, len) in runs {
            // Never more than the budget left: a hole of 16 TiB in a
            // directory is not allocated to be cut afterwards.
            let len = len.min(MAX_DIR_BYTES.saturating_sub(out.len() as u64));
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

    /// A directory's own raw bytes, capped like every other module's
    /// directory read against a corrupt/looping allocation.
    fn read_dir_bytes(&self, inode: &RawInode) -> Result<Vec<u8>, ForensicsError> {
        let cap_blocks = MAX_DIR_BYTES / self.sb.block_size.max(1) + 1;
        let want_blocks = inode
            .size
            .div_ceil(self.sb.block_size.max(1))
            .min(cap_blocks);
        let runs = self.inode_runs(inode, want_blocks)?;
        self.read_runs(&runs)
    }

    /// Resolves a path (already split into segments) to its directory's own
    /// inode number. `[]` is the root.
    fn resolve_dir(&self, segments: &[&str]) -> Result<u32, ForensicsError> {
        let mut cur = ROOT_INODE;
        for seg in segments {
            let inode = self.read_inode(cur)?;
            if inode.mode & S_IFMT != S_IFDIR {
                return Err(fs_err(format!(
                    "{seg} is not reachable: parent is not a directory"
                )));
            }
            let data = self.read_dir_bytes(&inode)?;
            let hit = parse_dirents(&data)
                .into_iter()
                .find(|d| self.name_compare().eq(&d.name, seg))
                .ok_or_else(|| fs_err(format!("no such directory: {seg}")))?;
            cur = hit.inode;
        }
        Ok(cur)
    }

    fn find_entry(&self, segments: &[&str]) -> Result<u32, ForensicsError> {
        let (name, parent) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let parent_inode = self.read_inode(self.resolve_dir(parent)?)?;
        let data = self.read_dir_bytes(&parent_inode)?;
        parse_dirents(&data)
            .into_iter()
            .find(|d| self.name_compare().eq(&d.name, name))
            .map(|d| d.inode)
            .ok_or_else(|| fs_err(format!("no such entry: {name}")))
    }

    fn to_dir_entry(&self, inode_num: u32, name: String, inode: &RawInode) -> DirEntry {
        let is_dir = inode.mode & S_IFMT == S_IFDIR;
        let mut attributes = Vec::new();
        if inode.flags & INODE_FLAG_IMMUTABLE != 0 {
            attributes.push("immutable");
        }
        if inode.flags & INODE_FLAG_APPEND != 0 {
            attributes.push("append-only");
        }
        if inode.mode & S_IFMT == S_IFLNK {
            attributes.push("symlink");
        }
        // A directory's count also counts its subdirectories' "..".
        if !is_dir && inode.links_count > 1 {
            attributes.push("hard link");
        }
        DirEntry {
            time_basis: None,
            children: None,
            name,
            is_dir,
            logical_size: inode.size,
            physical_size: inode.blocks_512 * 512,
            created: inode.crtime.and_then(ext_datetime),
            modified: ext_datetime(inode.mtime),
            accessed: ext_datetime(inode.atime),
            attributes,
            node_id: inode_num as u64,
            clusters_used: inode.blocks_512 / (self.sb.block_size / 512).max(1),
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: ext_metadata_fields(inode),
            extended_attributes: Vec::new(),
            address: format!("ext:inode:{inode_num}"),
        }
    }

    fn open_inode_content(
        &self,
        inode_num: u32,
        inode: &RawInode,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        // A "fast" symlink's target lives directly in `i_block`, never
        // through block mapping at all.
        if inode.mode & S_IFMT == S_IFLNK
            && inode.blocks_512 == 0
            && inode.size <= IN_BLOCK_LEN as u64
        {
            let bytes = inode.block_area[..inode.size as usize].to_vec();
            let mut source = OwnedBytesSource::new(bytes, format!("inode {inode_num}"));
            if let Some(m) = ext_datetime(inode.mtime) {
                source
                    .metadata
                    .platform_attributes
                    .insert("modified".to_string(), m);
            }
            return Ok(Box::new(source));
        }
        let want_blocks = inode.size.div_ceil(self.sb.block_size.max(1));
        let runs = self.inode_runs(inode, want_blocks)?;
        Ok(Box::new(RunFileSource::new(
            Arc::clone(&self.source),
            runs,
            inode.size,
            format!("inode {inode_num}"),
            inode.crtime.and_then(ext_datetime),
            ext_datetime(inode.mtime),
            ext_datetime(inode.atime),
        )))
    }

    fn read_all_bitmaps(
        &self,
        pick: impl Fn(&GroupDesc) -> u64,
    ) -> Result<Vec<Vec<u8>>, ForensicsError> {
        self.groups
            .iter()
            .map(|g| self.read(pick(g), self.sb.block_size))
            .collect()
    }

    fn free_blocks_from_bitmaps(&self) -> Result<u64, ForensicsError> {
        let bitmaps = self.read_all_bitmaps(|g| g.block_bitmap)?;
        Ok(bitmaps
            .iter()
            .flat_map(|b| b.iter())
            .map(|byte| byte.count_zeros() as u64)
            .sum())
    }

    /// Cross-references `inode`'s own blocks against the (already loaded)
    /// block bitmaps -- the same "is the space still free" check NTFS's
    /// `$Bitmap` comparison does for a deleted MFT record.
    fn recovery_status_for(
        &self,
        inode: &RawInode,
        block_bitmaps: &[Vec<u8>],
    ) -> Result<RecoveryStatus, ForensicsError> {
        let want_blocks = inode.size.div_ceil(self.sb.block_size.max(1));
        if want_blocks == 0 {
            return Ok(RecoveryStatus::Intact);
        }
        for &(off, len) in &self.inode_runs(inode, want_blocks)? {
            if off == RUN_HOLE {
                continue;
            }
            let start = off / self.sb.block_size;
            let end = (off + len).div_ceil(self.sb.block_size);
            for block in start..end {
                let rel = block.saturating_sub(self.sb.first_data_block as u64);
                let group = (rel / self.sb.blocks_per_group as u64) as usize;
                let bit = rel % self.sb.blocks_per_group as u64;
                if bit_at(block_bitmaps, group, bit) {
                    return Ok(RecoveryStatus::Overwritten);
                }
            }
        }
        Ok(RecoveryStatus::Intact)
    }

    fn virtual_root_entries(&self) -> Result<Vec<DirEntry>, ForensicsError> {
        let mk = |name: &str, size: u64| DirEntry {
            time_basis: None,
            children: None,
            address: format!("ext:virtual:{name}"),
            name: name.to_string(),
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
        };
        let group_count = self.groups.len() as u64;
        Ok(vec![
            mk("Superblock", SB_SIZE as u64),
            mk("Group descriptor table", group_count * self.sb.desc_size()),
            mk("Block bitmaps", group_count * self.sb.block_size),
            mk("Inode bitmaps", group_count * self.sb.block_size),
            mk(
                "Inode tables",
                group_count * self.sb.inodes_per_group as u64 * self.sb.inode_size as u64,
            ),
            mk("Free space", self.info()?.free_bytes),
        ])
    }

    fn open_virtual_root_file(
        &self,
        name: &str,
    ) -> Result<Option<Box<dyn DataSource>>, ForensicsError> {
        let one = |off: u64, len: u64, name: &str| {
            RunFileSource::new(
                Arc::clone(&self.source),
                vec![(off, len)],
                len,
                name.to_string(),
                None,
                None,
                None,
            )
        };
        let many = |runs: Vec<(u64, u64)>, name: &str| {
            let size = runs.iter().map(|(_, l)| l).sum();
            RunFileSource::new(
                Arc::clone(&self.source),
                runs,
                size,
                name.to_string(),
                None,
                None,
                None,
            )
        };
        match name {
            "Superblock" => Ok(Some(Box::new(one(SB_OFFSET, SB_SIZE as u64, name)))),
            "Group descriptor table" => Ok(Some(Box::new(one(
                self.sb.gdt_start(),
                self.groups.len() as u64 * self.sb.desc_size(),
                name,
            )))),
            "Block bitmaps" => Ok(Some(Box::new(many(
                self.groups
                    .iter()
                    .map(|g| (g.block_bitmap, self.sb.block_size))
                    .collect(),
                name,
            )))),
            "Inode bitmaps" => Ok(Some(Box::new(many(
                self.groups
                    .iter()
                    .map(|g| (g.inode_bitmap, self.sb.block_size))
                    .collect(),
                name,
            )))),
            "Inode tables" => {
                let len = self.sb.inodes_per_group as u64 * self.sb.inode_size as u64;
                Ok(Some(Box::new(many(
                    self.groups.iter().map(|g| (g.inode_table, len)).collect(),
                    name,
                ))))
            }
            "Free space" => {
                let bitmaps = self.read_all_bitmaps(|g| g.block_bitmap)?;
                let mut runs = Vec::new();
                for (group, bitmap) in bitmaps.iter().enumerate() {
                    let group_start = self.sb.first_data_block as u64
                        + group as u64 * self.sb.blocks_per_group as u64;
                    let blocks_in_group = self
                        .sb
                        .blocks_count
                        .saturating_sub(group_start)
                        .min(self.sb.blocks_per_group as u64);
                    for b in 0..blocks_in_group {
                        if !bit_at(std::slice::from_ref(bitmap), 0, b) {
                            push_real(
                                &mut runs,
                                (group_start + b) * self.sb.block_size,
                                self.sb.block_size,
                            );
                        }
                    }
                }
                Ok(Some(Box::new(many(runs, name))))
            }
            _ => Ok(None),
        }
    }
}

impl FileSystem for ExtFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["immutable", "append-only", "symlink", "hard link"]
    }

    /// ext2/3/4 are case-sensitive: `Rapport.doc` and `rapport.doc` are
    /// two distinct files, and resolving either must never reach the
    /// other. (ext4's opt-in per-directory `casefold` feature can relax
    /// this; it is rare, needs the directory's own `+F` flag, and is not
    /// honored here -- so this stays the strict, never-wrong-file answer.)
    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let free_blocks = self
            .free_blocks_from_bitmaps()
            .unwrap_or(self.sb.free_blocks_count);
        let total_bytes = self.sb.blocks_count * self.sb.block_size;
        let free_bytes = free_blocks * self.sb.block_size;
        let (properties, created) = self.superblock_properties(free_blocks, total_bytes);
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: self.sb.fs_type().to_string(),
            label: self.sb.label.clone(),
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free_bytes),
            free_bytes,
            properties,
            created,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let segments = path_segments(path);
        let dir_inode_num = self.resolve_dir(&segments)?;
        let dir_inode = self.read_inode(dir_inode_num)?;
        if dir_inode.mode & S_IFMT != S_IFDIR {
            return Err(fs_err(format!("{path} is not a directory")));
        }
        let data = self.read_dir_bytes(&dir_inode)?;
        let mut out: Vec<DirEntry> = Vec::new();
        for d in parse_dirents(&data) {
            let Ok(child) = self.read_inode(d.inode) else {
                continue; // a dangling inode number in a damaged directory (§22) -- skip, don't fail the whole listing
            };
            out.push(self.to_dir_entry(d.inode, d.name, &child));
        }
        if segments.is_empty() {
            out.extend(self.virtual_root_entries()?);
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
        let segments = path_segments(path);
        // A real entry's address rules out a virtual file of the same name (a
        // genuine "Free space" file at the root, say).
        if let [name] = segments.as_slice() {
            if address.is_none_or(|a| a.starts_with("ext:virtual:")) {
                if let Some(v) = self.open_virtual_root_file(name)? {
                    return Ok(v);
                }
            }
        }
        let inode_num = match address.and_then(parse_address) {
            Some(n) => n,
            None if segments.is_empty() => ROOT_INODE,
            None => self.find_entry(&segments)?,
        };
        let inode = self.read_inode(inode_num)?;
        self.open_inode_content(inode_num, &inode)
    }

    /// Inodes in use, from the superblock's own counters (an estimate: the
    /// superblock's free count can lag on a volume that wasn't cleanly
    /// unmounted) -- includes the reserved inodes.
    fn estimated_entries(&self) -> Option<u64> {
        Some(
            self.sb
                .inodes_count
                .saturating_sub(self.sb.free_inodes_count) as u64,
        )
    }

    fn root_address(&self) -> String {
        format!("ext:inode:{ROOT_INODE}")
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        let dir_inode_num = match address.and_then(parse_address) {
            Some(n) => n,
            None => self.resolve_dir(&path_segments(path))?,
        };
        let dir_inode = self.read_inode(dir_inode_num)?;
        if dir_inode.mode & S_IFMT != S_IFDIR {
            return Err(fs_err(format!("{path} is not a directory")));
        }
        let data = self.read_dir_bytes(&dir_inode)?;
        Ok(parse_dirents(&data)
            .into_iter()
            .filter_map(|d| {
                self.read_inode(d.inode)
                    .ok()
                    .map(|child| self.to_dir_entry(d.inode, d.name, &child))
            })
            .collect())
    }

    fn has_unreachable_scan(&self) -> bool {
        true
    }

    fn scan_unreachable_with_progress(
        &self,
        sink: &mut dyn FnMut(UnreachableEntry) -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) {
        let Ok(inode_bitmaps) = self.read_all_bitmaps(|g| g.inode_bitmap) else {
            return;
        };
        let Ok(block_bitmaps) = self.read_all_bitmaps(|g| g.block_bitmap) else {
            return;
        };
        let start = self.sb.first_ino.max(ROOT_INODE + 1);
        let total = self.sb.inodes_count as u64;
        for n in start..=self.sb.inodes_count {
            if n % 1000 == 0 {
                progress(n as u64, total);
            }
            let idx = (n - 1) as u64;
            let group = (idx / self.sb.inodes_per_group as u64) as usize;
            let bit = idx % self.sb.inodes_per_group as u64;
            let in_use = bit_at(&inode_bitmaps, group, bit);
            let Ok(inode) = self.read_inode(n) else {
                continue;
            };
            // A live, reachable inode was already found by the normal tree
            // walk through its own directory entry -- only a bitmap-free
            // inode whose own record still looks like a real file (classic
            // ext2/3 leaves `i_dtime` set until the inode is reused) is a
            // recoverable candidate.
            if in_use || inode.links_count != 0 {
                continue;
            }
            if inode.mode & S_IFMT == 0 && inode.dtime == 0 {
                continue; // never held a file -- a genuinely empty slot
            }
            let mut entry = self.to_dir_entry(n, format!("_deleted_inode_{n}"), &inode);
            entry.deleted = true;
            entry.recovery_status = self.recovery_status_for(&inode, &block_bitmaps).ok();
            let unreachable = UnreachableEntry {
                entry,
                // Unlike a live directory's own stale dirent (whose parent
                // is simply "here"), a bitmap-only recovered inode's
                // original parent isn't knowable this way -- it always
                // lands under the generic `[orphans]` bucket instead
                // (`inventory.rs`).
                parent_address: None,
                path_hint: format!("inode {n}"),
            };
            if !sink(unreachable) {
                break;
            }
        }
    }

    fn scan_unreachable(&self, sink: &mut dyn FnMut(UnreachableEntry) -> bool) {
        self.scan_unreachable_with_progress(sink, &mut |_, _| {});
    }
}

/// How many leaf (data) blocks a not-yet-allocated indirect pointer of the
/// given `depth` would have covered, had it been allocated -- needed so a
/// hole through a whole missing indirect/double-indirect subtree still
/// advances the logical position by the right amount.
fn leaf_span(depth: u32, block_size: u64) -> u64 {
    let per_block = block_size / 4;
    match depth {
        1 => 1,
        2 => per_block,
        _ => per_block * per_block,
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

/// A bit read from one of `bitmaps` (as returned by
/// [`ExtFs::read_all_bitmaps`]) -- an out-of-range group or byte is treated
/// as "used" (`true`), never as free: a read failure must never make a real
/// block/inode look spuriously recoverable.
fn bit_at(bitmaps: &[Vec<u8>], group: usize, bit: u64) -> bool {
    bitmaps
        .get(group)
        .and_then(|b| b.get((bit / 8) as usize))
        .map(|&byte| byte & (1 << (bit % 8)) != 0)
        .unwrap_or(true)
}

struct RawDirent {
    inode: u32,
    name: String,
}

/// Parses a directory's raw data blocks into its live entries (`inode == 0`
/// slots -- deleted, or an `htree` index block's own disguise, see the
/// module doc comment -- are skipped, not reported).
fn parse_dirents(data: &[u8]) -> Vec<RawDirent> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + DE_NAME <= data.len() {
        let inode = u32le(data, pos + DE_INODE);
        let rec_len = u16le(data, pos + DE_REC_LEN) as usize;
        if rec_len < DE_NAME || pos + rec_len > data.len() {
            break;
        }
        let name_len = data[pos + DE_NAME_LEN] as usize;
        if inode != 0 && pos + DE_NAME + name_len <= data.len() {
            let name = String::from_utf8_lossy(&data[pos + DE_NAME..pos + DE_NAME + name_len])
                .into_owned();
            out.push(RawDirent { inode, name });
        }
        pos += rec_len;
    }
    out
}

fn parse_address(addr: &str) -> Option<u32> {
    addr.strip_prefix("ext:inode:")?.parse().ok()
}

const FEATURE_INCOMPAT_RECOVER: u32 = 0x0004;

/// e2fsprogs' names for the feature bits, compat / incompat / ro_compat.
const COMPAT_FEATURES: &[(u32, &str)] = &[
    (0x0001, "dir_prealloc"),
    (0x0002, "imagic_inodes"),
    (0x0004, "has_journal"),
    (0x0008, "ext_attr"),
    (0x0010, "resize_inode"),
    (0x0020, "dir_index"),
    (0x0200, "sparse_super2"),
    (0x0400, "fast_commit"),
    (0x0800, "stable_inodes"),
    (0x1000, "orphan_file"),
];
const INCOMPAT_FEATURES: &[(u32, &str)] = &[
    (0x0001, "compression"),
    (0x0002, "filetype"),
    (0x0004, "needs_recovery"),
    (0x0008, "journal_dev"),
    (0x0010, "meta_bg"),
    (0x0040, "extent"),
    (0x0080, "64bit"),
    (0x0100, "mmp"),
    (0x0200, "flex_bg"),
    (0x0400, "ea_inode"),
    (0x1000, "dirdata"),
    (0x2000, "metadata_csum_seed"),
    (0x4000, "large_dir"),
    (0x8000, "inline_data"),
    (0x10000, "encrypt"),
    (0x20000, "casefold"),
];
const RO_COMPAT_FEATURES: &[(u32, &str)] = &[
    (0x0001, "sparse_super"),
    (0x0002, "large_file"),
    (0x0004, "btree_dir"),
    (0x0008, "huge_file"),
    (0x0010, "uninit_bg"),
    (0x0020, "dir_nlink"),
    (0x0040, "extra_isize"),
    (0x0100, "quota"),
    (0x0200, "bigalloc"),
    (0x0400, "metadata_csum"),
    (0x1000, "read-only"),
    (0x2000, "project"),
    (0x4000, "shared_blocks"),
    (0x8000, "verity"),
];

/// Every set feature bit as its e2fsprogs name (an unknown bit as hex), the
/// way `dumpe2fs` lists them.
fn feature_names(compat: u32, incompat: u32, ro_compat: u32) -> String {
    let mut names = Vec::new();
    for (value, table) in [
        (compat, COMPAT_FEATURES),
        (incompat, INCOMPAT_FEATURES),
        (ro_compat, RO_COMPAT_FEATURES),
    ] {
        let mut known = 0;
        for &(bit, name) in table {
            if value & bit != 0 {
                names.push(name.to_string());
                known |= bit;
            }
        }
        let unknown = value & !known;
        if unknown != 0 {
            names.push(format!("0x{unknown:X}"));
        }
    }
    names.join(", ")
}

fn creator_os(id: u32) -> String {
    match id {
        0 => "Linux".to_string(),
        1 => "Hurd".to_string(),
        2 => "Masix".to_string(),
        3 => "FreeBSD".to_string(),
        4 => "Lites".to_string(),
        n => format!("({n})"),
    }
}

fn ext_datetime(secs: u32) -> Option<String> {
    crate::dates::text_after_1970(i64::from(secs))
}

/// The "Métadonnées" tab's rows for an inode -- owner/group, permission
/// bits (octal), hard-link count, inode change time (`ctime`: the last time
/// this inode's own metadata changed -- permissions, ownership, link count,
/// rename -- distinct from `mtime`'s "content changed", already `read_dir`'s
/// `modified`), allocated size in 512-byte blocks (`i_blocks`, which for a
/// sparse file can be far below `size`), file version (`i_generation`),
/// extended-attribute block presence, deletion time (only if set -- a live
/// inode's `dtime` is always 0), and the full `i_flags` set (§9: "autres
/// métadonnées spécifiques au système de fichiers"), not just the 2 bits
/// `attributes` already surfaces.
fn ext_metadata_fields(inode: &RawInode) -> Vec<MetadataField> {
    let mut fields = vec![
        MetadataField::new("Owner UID", inode.uid.to_string()),
        MetadataField::new("Group GID", inode.gid.to_string()),
        MetadataField::new("Permissions", format!("{:04o}", inode.mode & 0o7777)),
        MetadataField::new("Link count", inode.links_count.to_string()),
    ];
    if let Some(ctime) = ext_datetime(inode.ctime) {
        fields.push(MetadataField::timestamp("Inode change time (ctime)", ctime));
    }
    fields.push(MetadataField::new(
        "Allocated size (512-byte blocks)",
        inode.blocks_512.to_string(),
    ));
    if inode.generation != 0 {
        fields.push(MetadataField::new(
            "File version (i_generation)",
            inode.generation.to_string(),
        ));
    }
    if inode.file_acl != 0 {
        fields.push(MetadataField::new(
            "Extended attributes block",
            inode.file_acl.to_string(),
        ));
    }
    if let Some(projid) = inode.projid {
        if projid != 0 {
            fields.push(MetadataField::new("Project ID", projid.to_string()));
        }
    }
    if inode.checksum_lo != 0 {
        fields.push(MetadataField::new(
            "Inode checksum (metadata_csum)",
            format!("0x{:04X}", inode.checksum_lo),
        ));
    }
    if let Some(dtime) = ext_datetime(inode.dtime) {
        fields.push(MetadataField::timestamp("Deletion time", dtime));
    }
    let flag_names: Vec<&str> = INODE_FLAG_NAMES
        .iter()
        .filter(|&&(bit, _)| inode.flags & bit != 0)
        .map(|&(_, name)| name)
        .collect();
    if !flag_names.is_empty() {
        fields.push(MetadataField::new("Flags", flag_names.join(", ")));
    }
    fields
}

/// A symlink's inline ("fast") target -- owned bytes, never backed by a
/// run-list at all. Same tiny shape as every other module's own copy of
/// this (e.g. NTFS's `OwnedBytesSource`) rather than a shared one, matching
/// this codebase's convention of small per-module helpers over a forced
/// shared abstraction for something this small.
struct OwnedBytesSource {
    data: Vec<u8>,
    metadata: SourceMetadata,
}

impl OwnedBytesSource {
    fn new(data: Vec<u8>, name: String) -> Self {
        let metadata = SourceMetadata {
            display_name: name,
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size: data.len() as u64,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        };
        Self { data, metadata }
    }
}

impl DataSource for OwnedBytesSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let off = offset as usize;
        let n = buf.len().min(self.data.len() - off);
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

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
