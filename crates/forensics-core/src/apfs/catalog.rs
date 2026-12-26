//! APFS catalog B-tree (`apfs_root_tree_oid`) -- the real file/directory
//! tree, as opposed to the fixed-KV object maps `collect_omap` (in the
//! parent module) already handles. Node format is variable-KV (`kvloc_t`
//! table of contents), so this is genuinely separate walking code, not a
//! `collect_omap` reuse. Verified this session against Apple's own
//! reference, `libyal/libfsapfs`, `linux-apfs/linux-apfs-rw`,
//! `sgan81/apfs-fuse` -- see `HISTORY.md`/`TODO.md` for the full writeup,
//! not from memory.
//!
//! **Every node of this tree is a *virtual* object** (`apfs_root_tree_type`
//! on the volume superblock says so) -- unlike the container's own object
//! map, which is physical and self-contained, *every* node here (the root
//! **and every internal node**) is addressed by oid and must be resolved
//! through the volume's own object map, not just the root once. This
//! module leans on that: [`CatalogTree::open`] walks the *whole* volume
//! object map once via `collect_omap` (already generic on its starting
//! oid) and keeps the resulting oid→paddr table alive for the volume's
//! lifetime -- every later node read, at any depth, is then a plain lookup
//! in that same table, with no second kind of resolution code needed.
//!
//! **No sibling-link (HFS+'s `fLink`) field exists in this node format** --
//! confirmed, not assumed: Apple's own `btree_node_phys_t` carries no
//! "next leaf" pointer at all, so moving to the next leaf in key order
//! means walking back up the root-to-leaf path and down the next child
//! instead (the standard B-tree "successor" algorithm, implemented as an
//! explicit stack in [`Walker`]). This needs no key comparator beyond what
//! already routes a *first* descent (see below) -- moving to a *sibling*
//! leaf is pure node-structure navigation, never a key comparison, so
//! there's no risk of silently misordering anything by using an
//! approximate comparator, matching the same caution already applied to
//! HFS+'s catalog (module doc there: avoid needing Apple's exact
//! comparator).
//!
//! **A sealed volume's tree (Big Sur+ system volume, `APFS_INCOMPAT_SEALED_
//! VOLUME`) differs in three ways**, all verified against a real macOS 12
//! system volume (2026-09-27) rather than any published spec: its nodes are
//! `NOHEADER` (no object header, so no Fletcher-64 -- [`super::check_node`]),
//! its index values carry a SHA-256 of each child alongside a child oid that
//! is **relative to the root oid** ([`child_ref`]), and its file extents
//! live in a separate physical tree ([`collect_fext`]) rather than as
//! `J_FILE_EXTENT` records here. None of this stops the *live* sealed
//! volume from being browsed directly; an earlier reading of these same
//! symptoms as "the live root is unreadable, only the sealed snapshot
//! works" was wrong on every count.
//!
//! **Descent (routing to the *first* leaf for a target `obj_id`) compares
//! only `obj_id`, never type or the tertiary name-hash/logical-addr field**
//! -- exactly HFS+'s `parentID`-only precedent, safe here for the same
//! reason: `obj_id` is the primary sort key, so this always finds a
//! correct (if imprecise) starting point, and the exact record boundary is
//! then found by a plain equality check while collecting.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::{
    apfs_err, apsb_to_info, build_oid_map, check_fletcher, read_block, read_u16, read_u32,
    read_u64, read_versioned_node, ApfsVolumeInfo, OidVersions, APFS_MAGIC_OFF, APSB_MAGIC,
    BTN_DATA_OFF, BTN_FLAGS_OFF, BTN_LEVEL_OFF, BTN_NKEYS_OFF, BTN_TABLE_SPACE_OFF,
    BTREE_INFO_SIZE, BTREE_NODE_FIXED_KV_SIZE, BTREE_NODE_HASHED, BTREE_NODE_ROOT,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

// --- j_key_t (8-byte common header of every catalog key) -------------------
const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
const OBJ_TYPE_SHIFT: u32 = 60;

const J_TYPE_XATTR: u8 = 4;
const J_TYPE_INODE: u8 = 3;
const J_TYPE_FILE_EXTENT: u8 = 8;
const J_TYPE_DIR_REC: u8 = 9;
const J_TYPE_SNAP_METADATA: u8 = 1;

// kvloc_t (variable-KV TOC entry): key{off,len} + val{off,len}, all u16.
const KVLOC_SIZE: usize = 8;

// j_inode_val_t -- 92-byte fixed prefix, then variable xfields. `parent_id`
// (offset 0) alone stays unread: this reader never resolves a parent from a
// child's own inode (navigation is top-down via DIR_REC only). Every other
// field is read for the "Métadonnées" tab (§9), most notably `bsd_flags`
// (offset 68) -- the real `chflags`-family bits (immutable, append-only,
// ...), a distinct concept from `internal_flags` (offset 48, APFS-internal
// housekeeping bits, already surfaced separately).
const INO_PRIVATE_ID: usize = 8;
const INO_CREATE_TIME: usize = 16;
const INO_MOD_TIME: usize = 24;
/// `change_time` -- ctime equivalent: the last time this inode's own
/// metadata changed (permissions, ownership, rename, ...), distinct from
/// `INO_MOD_TIME`'s "content changed".
const INO_CHANGE_TIME: usize = 32;
const INO_ACCESS_TIME: usize = 40;
const INO_INTERNAL_FLAGS: usize = 48;
const INO_NCHILDREN_OR_NLINK: usize = 56;
const INO_DEFAULT_PROTECTION_CLASS: usize = 60;
const INO_WRITE_GENERATION_COUNTER: usize = 64;
const INO_BSD_FLAGS: usize = 68;
const INO_OWNER: usize = 72;
const INO_GROUP: usize = 76;
const INO_MODE: usize = 80;
/// The real uncompressed size of a compressed file's content -- meaningless
/// (and not surfaced) for anything without `BSD_FLAG_COMPRESSED` set.
const INO_UNCOMPRESSED_SIZE: usize = 84;
const INO_FIXED_SIZE: usize = 92;

// j_drec_hashed_key_t: j_key_t (8) + name_len_and_hash (u32) + name.
const DREC_NAME_LEN_AND_HASH: usize = 8;
const DREC_NAME: usize = 12;
/// 10 bits -- **includes the trailing NUL** (a real discrepancy found this
/// session: `libyal/libfsapfs`'s doc claims an 11/21 split, but two
/// independent working parsers, `apfs-fuse` and `linux-apfs-rw`, both use
/// 10/22 -- trusted over the doc, see module doc / `HISTORY.md`).
const DREC_NAME_LEN_MASK: u32 = 0x3FF;
const DREC_HASH_SHIFT: u32 = 10;

// j_drec_val_t (18-byte fixed prefix, then variable xfields, unused here).
const DREC_FILE_ID: usize = 0;
const DREC_VAL_FIXED_SIZE: usize = 18;
const DREC_FLAGS: usize = 16;

// j_xattr_key_t: j_key_t (8) + name_len (u16, includes the trailing NUL,
// same convention as j_drec_hashed_key_t above) + name. Verified this
// session against a real Apple-written volume (`hdiutil create -fs APFS`,
// a file with a genuine `xattr -w com.apple.quarantine ...`): name and
// byte-exact value length both matched, for both that xattr and the
// system-added `com.apple.provenance` (macOS's other automatic quarantine
// companion) on the same file.
const XATTR_NAME_LEN: usize = 8;
const XATTR_NAME: usize = 10;

// j_xattr_val_t: flags (u16) + xdata_len (u16), then xdata -- either the
// value itself (XATTR_DATA_EMBEDDED) or a j_xattr_dstream_val_t pointing at
// a separate extent stream (XATTR_DATA_STREAM, for a value too large to
// embed -- e.g. a real `com.apple.ResourceFork`, since APFS unlike HFS+ has
// no native resource fork and stores one as this xattr instead). An embedded
// value's real bytes are surfaced (for the "Métadonnées" tab's extended-
// attributes table); a `XATTR_DATA_STREAM` one only by its length there,
// but its stream id is kept (`CatalogXattr::dstream_id`) so a compressed
// file's resource fork can be read (`filesystem::decmpfs`).
const XATTR_VAL_FLAGS: usize = 0;
const XATTR_VAL_XDATA_LEN: usize = 2;
const XATTR_VAL_FIXED_SIZE: usize = 4;
/// `XATTR_DATA_STREAM` is bit `0x1` (`0x2` = `XATTR_DATA_EMBEDDED`, `0x4` =
/// `XATTR_FILE_SYSTEM_OWNED`). This used to test `0x4`, which only happened
/// to work for plain embedded values like `com.apple.quarantine` (`0x2`):
/// on a real macOS 12 system volume (2026-09-27) every
/// `com.apple.ResourceFork` is `0x1` (read as embedded -- its dstream
/// descriptor shown as the value) and every `com.apple.fs.symlink` is
/// `0x6` (read as a stream -- its target lost).
const XATTR_FLAG_DATA_STREAM: u16 = 0x0001;
// j_xattr_dstream_val_t, right after the 4-byte header above: xattr_obj_id
// (8 bytes), then j_dstream_t, whose own first field is `size` (8 bytes) --
// the stream's real logical length. `xdata_len` itself is meaningless in
// this case (it's the size of the dstream struct, not of the xattr value).
const XATTR_DSTREAM_SIZE_OFF: usize = XATTR_VAL_FIXED_SIZE + 8;

// j_file_extent_key_t: j_key_t (8) + logical_addr (u64).
const FEXT_LOGICAL_ADDR: usize = 8;

// j_file_extent_val_t (24 bytes).
const FEXT_LEN_AND_FLAGS: usize = 0;
const FEXT_PHYS_BLOCK_NUM: usize = 8;
const FEXT_CRYPTO_ID: usize = 16;
const FEXT_LEN_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF; // 56 bits, in bytes
const FEXT_VAL_FIXED_SIZE: usize = 24;

/// `(type, key bytes, value bytes)` -- one raw catalog record, as
/// [`CatalogTree::collect_by_obj_id`] hands it to its own callers.
type CatalogRecord = (u8, Vec<u8>, Vec<u8>);

/// `(key range, value range)` into a node's own bytes, as
/// [`variable_kv_records`] locates them.
type KvRanges = (std::ops::Range<usize>, std::ops::Range<usize>);

/// `(obj_id, type)` decoded from a raw `j_key_t` header.
fn parse_j_key(key: &[u8]) -> Result<(u64, u8), ForensicsError> {
    let raw = read_u64(key, 0)?;
    Ok((raw & OBJ_ID_MASK, ((raw >> OBJ_TYPE_SHIFT) & 0xF) as u8))
}

/// One directory entry (`DIR_REC`): a name and the id of its own `INODE`
/// record -- never dates/size, which live under the child's own id (module
/// doc on `filesystem/apfs/mod.rs`: the real structural difference from
/// HFS+'s catalog, where a folder/file record carries its own metadata
/// directly).
pub(crate) struct CatalogChild {
    pub name: String,
    pub file_id: u64,
    /// The `DT_*` type the directory record itself carries (`DT_DIR` = 4,
    /// `DT_REG` = 8, `DT_LNK` = 10, ...; `0` = unknown) -- known without
    /// reading the child's own inode, which is what lets a path be checked
    /// for "is this really a directory" for free.
    pub dtype: u8,
}

/// `DT_DIR`, in [`CatalogChild::dtype`].
pub(crate) const DT_DIR: u8 = 4;

/// A parsed `j_inode_val_t`: its fixed 92-byte prefix, plus the one xfield
/// this reader actually needs (`DSTREAM`, for the real logical size --
/// see [`find_dstream`]). Every other xfield (xattr-like extras) is
/// ignored.
pub(crate) struct CatalogInode {
    pub private_id: u64,
    pub create: u64,
    pub modify: u64,
    pub access: u64,
    pub change: u64,
    pub internal_flags: u64,
    /// `nchildren` for a directory, `nlink` for a file -- a real on-disk
    /// union, disambiguated by the caller from the inode's own mode.
    pub nchildren_or_nlink: u32,
    pub owner: u32,
    pub group: u32,
    pub mode: u16,
    pub default_protection_class: u32,
    pub write_generation_counter: u32,
    pub bsd_flags: u32,
    /// Only meaningful (and only surfaced) when `bsd_flags` has
    /// `BSD_FLAG_COMPRESSED` set.
    pub uncompressed_size: u64,
    /// `None` for a directory or a genuinely empty file (no `DSTREAM`
    /// xfield at all) -- the caller falls back to summed extent lengths,
    /// which for an empty file is correctly `0` anyway.
    pub dstream_size: Option<u64>,
    pub dstream_alloced_size: Option<u64>,
}

// xf_blob_t (start of the variable xfields right after the 92-byte fixed
// prefix): xf_num_exts(u16) + xf_used_data(u16), then that many x_field_t
// entries (x_type u8, x_flags u8, x_size u16 -- 4 bytes each), then their
// data back to back in the same order, each padded up to a multiple of 8
// bytes measured from the start of the data area. Verified empirically
// this session against a real Apple-written inode (`hdiutil create -fs
// APFS`, not a doc): a two-xfield inode (`INO_EXT_TYPE_NAME=4` then
// `INO_EXT_TYPE_DSTREAM=8`) decoded byte-for-byte, `xf_used_data` matching
// the sum of both fields' *padded* lengths exactly.
const XF_HEADER_SIZE: usize = 4;
const XF_ENTRY_SIZE: usize = 4;
const INO_EXT_TYPE_DSTREAM: u8 = 8;

/// The `DSTREAM` xfield's `(size, alloced_size)`, when present -- only a
/// regular file with actual content has one (a directory or a genuinely
/// empty file doesn't). **This is the file's real logical size** -- an
/// extent's own length is block-rounded allocation, not the exact byte
/// count (confirmed this session: a real 18-byte file allocated a full
/// 4096-byte block; summing extents alone silently over-reports size by
/// the padding, a real bug caught by testing against a genuine Apple-
/// written volume rather than only synthetic fixtures).
fn find_dstream(xfields: &[u8]) -> Option<(u64, u64)> {
    if xfields.len() < XF_HEADER_SIZE {
        return None;
    }
    let num_exts = u16::from_le_bytes([xfields[0], xfields[1]]) as usize;
    let mut data_off = XF_HEADER_SIZE + num_exts * XF_ENTRY_SIZE;
    for i in 0..num_exts {
        let e = XF_HEADER_SIZE + i * XF_ENTRY_SIZE;
        let entry = xfields.get(e..e + XF_ENTRY_SIZE)?;
        let x_type = entry[0];
        let x_size = u16::from_le_bytes([entry[2], entry[3]]) as usize;
        let data = xfields.get(data_off..data_off + x_size)?;
        if x_type == INO_EXT_TYPE_DSTREAM && data.len() >= 16 {
            let size = u64::from_le_bytes(data[0..8].try_into().unwrap());
            let alloced_size = u64::from_le_bytes(data[8..16].try_into().unwrap());
            return Some((size, alloced_size));
        }
        data_off += x_size.div_ceil(8) * 8;
    }
    None
}

fn parse_inode(val: &[u8]) -> Result<CatalogInode, ForensicsError> {
    if val.len() < INO_FIXED_SIZE {
        return Err(apfs_err("truncated APFS inode record"));
    }
    let dstream = find_dstream(&val[INO_FIXED_SIZE..]);
    Ok(CatalogInode {
        private_id: read_u64(val, INO_PRIVATE_ID)?,
        create: read_u64(val, INO_CREATE_TIME)?,
        modify: read_u64(val, INO_MOD_TIME)?,
        access: read_u64(val, INO_ACCESS_TIME)?,
        change: read_u64(val, INO_CHANGE_TIME)?,
        internal_flags: read_u64(val, INO_INTERNAL_FLAGS)?,
        nchildren_or_nlink: read_u32(val, INO_NCHILDREN_OR_NLINK)?,
        owner: read_u32(val, INO_OWNER)?,
        group: read_u32(val, INO_GROUP)?,
        mode: read_u16(val, INO_MODE)?,
        default_protection_class: read_u32(val, INO_DEFAULT_PROTECTION_CLASS)?,
        write_generation_counter: read_u32(val, INO_WRITE_GENERATION_COUNTER)?,
        bsd_flags: read_u32(val, INO_BSD_FLAGS)?,
        uncompressed_size: read_u64(val, INO_UNCOMPRESSED_SIZE)?,
        dstream_size: dstream.map(|(size, _)| size),
        dstream_alloced_size: dstream.map(|(_, alloced)| alloced),
    })
}

fn parse_drec_key(key: &[u8]) -> Result<String, ForensicsError> {
    if key.len() < DREC_NAME {
        return Err(apfs_err("truncated APFS DIR_REC key"));
    }
    let raw = read_u32(key, DREC_NAME_LEN_AND_HASH)?;
    let len = (raw & DREC_NAME_LEN_MASK) as usize; // includes the trailing NUL
    let _hash = raw >> DREC_HASH_SHIFT; // never recomputed -- descent never compares it
    let name_len = len.saturating_sub(1);
    let name_bytes = key
        .get(DREC_NAME..DREC_NAME + name_len)
        .ok_or_else(|| apfs_err("truncated APFS DIR_REC name"))?;
    Ok(String::from_utf8_lossy(name_bytes).into_owned())
}

/// `(file id, DT_* type)` -- `j_drec_val_t` is `file_id(8)`, `date_added(8)`,
/// `flags(2)`, the low nibble of which is the type (`DREC_TYPE_MASK`).
fn parse_drec_val(val: &[u8]) -> Result<(u64, u8), ForensicsError> {
    if val.len() < DREC_VAL_FIXED_SIZE {
        return Err(apfs_err("truncated APFS DIR_REC value"));
    }
    let flags = read_u16(val, DREC_FLAGS)?;
    Ok((read_u64(val, DREC_FILE_ID)?, (flags & 0x000f) as u8))
}

/// One extended attribute: its name, the value's own byte length, and --
/// only when embedded rather than stored in an external dstream (module doc
/// above on [`XATTR_VAL_FLAGS`]) -- its real raw bytes. The caller (`filesystem::
/// apfs`) decides how to display `embedded_data` (UTF-8 when valid, hex
/// otherwise); this layer only ever hands back bytes actually read from the
/// catalog, never a decoded/interpreted value.
pub(crate) struct CatalogXattr {
    pub name: String,
    pub size: u64,
    pub embedded_data: Option<Vec<u8>>,
    /// The external stream's own id (`xattr_obj_id`) for a value stored as
    /// `XATTR_DATA_STREAM` -- its extents are keyed by it exactly like a
    /// file's by its `private_id` (`CatalogTree::file_extents`). How a
    /// compressed file's resource fork is reached (`filesystem::decmpfs`).
    pub dstream_id: Option<u64>,
}

fn parse_xattr_key(key: &[u8]) -> Result<String, ForensicsError> {
    let len = read_u16(key, XATTR_NAME_LEN)? as usize;
    let name_len = len.saturating_sub(1); // drop the trailing NUL
    let name_bytes = key
        .get(XATTR_NAME..XATTR_NAME + name_len)
        .ok_or_else(|| apfs_err("truncated APFS XATTR name"))?;
    Ok(String::from_utf8_lossy(name_bytes).into_owned())
}

/// `(size, embedded bytes, external stream id)` -- bytes are `Some` only
/// for an embedded value, the stream id only for `XATTR_DATA_STREAM`.
type XattrVal = (u64, Option<Vec<u8>>, Option<u64>);

fn parse_xattr_val(val: &[u8]) -> Result<XattrVal, ForensicsError> {
    let flags = read_u16(val, XATTR_VAL_FLAGS)?;
    if flags & XATTR_FLAG_DATA_STREAM != 0 {
        Ok((
            read_u64(val, XATTR_DSTREAM_SIZE_OFF)?,
            None,
            Some(read_u64(val, XATTR_VAL_FIXED_SIZE)?),
        ))
    } else {
        let len = read_u16(val, XATTR_VAL_XDATA_LEN)? as usize;
        let data = val
            .get(XATTR_VAL_FIXED_SIZE..XATTR_VAL_FIXED_SIZE + len)
            .map(|d| d.to_vec());
        Ok((len as u64, data, None))
    }
}

fn parse_file_extent_key(key: &[u8]) -> Result<u64, ForensicsError> {
    read_u64(key, FEXT_LOGICAL_ADDR)
}

/// `(phys_block_num, length_in_bytes, crypto_id)`.
fn parse_file_extent_val(val: &[u8]) -> Result<(u64, u64, u64), ForensicsError> {
    if val.len() < FEXT_VAL_FIXED_SIZE {
        return Err(apfs_err("truncated APFS FILE_EXTENT value"));
    }
    let len = read_u64(val, FEXT_LEN_AND_FLAGS)? & FEXT_LEN_MASK;
    let phys_block_num = read_u64(val, FEXT_PHYS_BLOCK_NUM)?;
    Ok((
        phys_block_num,
        len,
        read_u64(val, FEXT_CRYPTO_ID).unwrap_or(0),
    ))
}

/// A volume's catalog tree, opened once per mount: its own object map
/// resolved fully into an oid→paddr table (see module doc for why the
/// *whole* table is needed, not just the root's own entry), kept alive for
/// every later node read.
pub(crate) struct CatalogTree {
    container_offset: u64,
    block_size: u32,
    oid_to_paddr: HashMap<u64, OidVersions>,
    root_oid: u64,
    /// A sealed volume's file-extent tree root (`ApfsVolumeInfo::
    /// fext_tree_oid`), `0` on an ordinary volume -- see [`Self::
    /// file_extents`].
    fext_root: u64,
    /// Decoded nodes, keyed by oid. Listing a directory costs one B-tree
    /// descent *per entry* (this module's own doc: a `DIR_REC` carries only
    /// a child id, so every child's metadata is a second lookup under its
    /// own id) -- and every one of those descents re-reads and re-verifies
    /// the very same upper-level nodes. Caching them turns a directory
    /// listing from O(entries x depth) block reads + Fletcher-64
    /// verifications into roughly O(entries) leaf reads, which matters most
    /// for the background inventory, since it walks the whole tree.
    /// Cleared wholesale past [`NODE_CACHE_MAX`] rather than evicted
    /// one-by-one: a walk's working set is the path it is on, so the cheap
    /// bound is enough and needs no recency bookkeeping.
    node_cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
    /// Where an encrypted volume's relocated extents were encrypted
    /// ([`super::keybag::ExtentTweaks`]), filled as extents are resolved.
    tweaks: Option<Arc<super::keybag::ExtentTweaks>>,
}

/// Bound for [`CatalogTree::node_cache`] -- at APFS's usual 4 KiB block
/// size this caps it near 16 MiB per mounted volume. It was 512 (2 MiB):
/// a 14 348-entry folder's catalog records span more leaves than that, so
/// the cache emptied itself on every listing and every leaf was re-read
/// and re-verified (Fletcher-64) each time (APFS-TEST, 2026-09-30).
const NODE_CACHE_MAX: usize = 4096;

/// Descent cap for both walk loops below. Every node here is reached by
/// oid through the volume object map, so an index node whose child oid
/// resolves back to an ancestor (corrupt, or crafted -- a forensic tool
/// reads untrusted images by definition) would otherwise loop forever
/// re-reading the same valid-checksum block. `collect_omap` in the parent
/// module already caps its own recursion the same way.
const MAX_CATALOG_DEPTH: u32 = 64;
/// Records of one object at most (a folder of millions of files fits).
const MAX_RECORDS_PER_OBJECT: usize = 16 << 20;

impl CatalogTree {
    /// Wraps the volume's own already-resolved object map -- built by
    /// [`super::build_oid_map`] (a standalone open) or by [`mount_volume_
    /// with_working_root`](super::mount_volume_with_working_root) (which
    /// builds it anyway while confirming the root is reachable, so this
    /// just reuses it rather than walking the omap a second time).
    /// Infallible: every fallible step already happened in the caller.
    pub(crate) fn from_oid_map(
        info: &ApfsVolumeInfo,
        oid_to_paddr: HashMap<u64, OidVersions>,
    ) -> Self {
        Self {
            container_offset: info.container_offset,
            block_size: info.block_size,
            oid_to_paddr,
            root_oid: info.root_tree_oid,
            fext_root: info.fext_tree_oid,
            node_cache: Mutex::new(HashMap::new()),
            tweaks: None,
        }
    }

    /// This tree of an unlocked volume, noting for the decryption which of
    /// its extents are not where they were encrypted.
    pub(crate) fn with_tweaks(mut self, tweaks: Arc<super::keybag::ExtentTweaks>) -> Self {
        self.tweaks = Some(tweaks);
        self
    }

    /// `expected_hash`: a hashed parent's SHA-256 of this node (see
    /// [`child_ref`]) -- `None` for the root, or any node of an ordinary
    /// (unsealed) tree. The cache is keyed by oid alone: within one tree
    /// view an oid names exactly one node.
    fn read_node(
        &self,
        source: &dyn DataSource,
        oid: u64,
        expected_hash: Option<&[u8]>,
    ) -> Result<Arc<Vec<u8>>, ForensicsError> {
        {
            let cache = self.node_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(node) = cache.get(&oid) {
                return Ok(Arc::clone(node));
            }
        }
        let versions = self
            .oid_to_paddr
            .get(&oid)
            .ok_or_else(|| apfs_err(format!("APFS catalog: oid {oid} not in volume object map")))?;
        let node = read_versioned_node(
            source,
            self.container_offset,
            self.block_size,
            oid,
            versions,
            expected_hash,
        )?;
        let node = Arc::new(node);
        let mut cache = self.node_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= NODE_CACHE_MAX {
            cache.clear();
        }
        cache.insert(oid, Arc::clone(&node));
        Ok(node)
    }

    /// Every record (any type) whose `obj_id` is exactly `target`, as
    /// `(type, key bytes, value bytes)` -- the shared primitive every
    /// public method below filters/parses further.
    fn collect_by_obj_id(
        &self,
        source: &dyn DataSource,
        target: u64,
    ) -> Result<Vec<CatalogRecord>, ForensicsError> {
        let walker = Walker { tree: self, source };
        let mut stack = walker.seek(target)?;
        // `seek` may land on a leaf holding only smaller keys (the object's
        // records then start on the next leaf).
        if stack.last().is_some_and(|f| f.idx >= f.records.len()) && !walker.advance(&mut stack)? {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        while let Some(frame) = stack.last() {
            let Some((key_range, val_range)) = frame.records.get(frame.idx) else {
                break;
            };
            let (obj_id, ty) = parse_j_key(&frame.node[key_range.clone()])?;
            if obj_id != target {
                break;
            }
            // A tree that keeps giving the same object (a cycle back to a
            // leaf already read) ends here, not with the memory.
            if out.len() >= MAX_RECORDS_PER_OBJECT {
                return Err(apfs_err("APFS catalog: too many records for one object"));
            }
            out.push((
                ty,
                frame.node[key_range.clone()].to_vec(),
                frame.node[val_range.clone()].to_vec(),
            ));
            if !walker.advance(&mut stack)? {
                break;
            }
        }
        Ok(out)
    }

    /// A directory's own `DIR_REC` children -- name + child id only (module
    /// doc: real metadata lives under the child's own id, a second lookup
    /// via [`Self::inode`]).
    pub(crate) fn children(
        &self,
        source: &dyn DataSource,
        dir_id: u64,
    ) -> Result<Vec<CatalogChild>, ForensicsError> {
        self.collect_by_obj_id(source, dir_id)?
            .into_iter()
            .filter(|(ty, _, _)| *ty == J_TYPE_DIR_REC)
            .map(|(_, key, val)| {
                let (file_id, dtype) = parse_drec_val(&val)?;
                Ok(CatalogChild {
                    name: parse_drec_key(&key)?,
                    file_id,
                    dtype,
                })
            })
            .collect()
    }

    /// `obj_id`'s own `INODE` record.
    pub(crate) fn inode(
        &self,
        source: &dyn DataSource,
        obj_id: u64,
    ) -> Result<CatalogInode, ForensicsError> {
        self.collect_by_obj_id(source, obj_id)?
            .into_iter()
            .find(|(ty, _, _)| *ty == J_TYPE_INODE)
            .map(|(_, _, val)| parse_inode(&val))
            .ok_or_else(|| apfs_err(format!("no APFS inode record for id {obj_id}")))?
    }

    /// `obj_id`'s own `XATTR` records -- module doc on [`CatalogXattr`] for
    /// what `embedded_data` does and doesn't cover. A malformed individual
    /// record is skipped rather than failing the whole list, matching this
    /// module's existing caution around untrusted on-disk records (e.g.
    /// `children_raw_bytes`).
    pub(crate) fn xattrs(
        &self,
        source: &dyn DataSource,
        obj_id: u64,
    ) -> Result<Vec<CatalogXattr>, ForensicsError> {
        Ok(self
            .collect_by_obj_id(source, obj_id)?
            .into_iter()
            .filter(|(ty, _, _)| *ty == J_TYPE_XATTR)
            .filter_map(|(_, key, val)| {
                let name = parse_xattr_key(&key).ok()?;
                let (size, embedded_data, dstream_id) =
                    parse_xattr_val(&val).unwrap_or((0, None, None));
                Some(CatalogXattr {
                    name,
                    size,
                    embedded_data,
                    dstream_id,
                })
            })
            .collect())
    }

    /// A file's own extents (**not** its inode's id -- its `private_id`,
    /// module doc: never assumed equal), as `(phys_block_num,
    /// length_in_bytes)` in ascending logical-offset order -- explicitly
    /// sorted rather than trusted to already be in tree order, a cheap
    /// safeguard against relying on an on-disk ordering invariant this
    /// session didn't independently verify byte-for-byte.
    ///
    /// A sealed volume keeps no `J_FILE_EXTENT` records in its fs tree at
    /// all -- its extents live in a separate physical tree
    /// ([`Self::fext_root`], [`collect_fext`]).
    pub(crate) fn file_extents(
        &self,
        source: &dyn DataSource,
        private_id: u64,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let mut records = self.file_extent_records(source, private_id)?;
        records.sort_by_key(|&(logical_addr, _, _)| logical_addr);
        Ok(records
            .into_iter()
            .map(|(_, phys_block_num, len)| (phys_block_num, len))
            .collect())
    }

    /// Every `(logical_addr, phys_block_num, len)` extent of a file, in no
    /// particular order.
    fn file_extent_records(
        &self,
        source: &dyn DataSource,
        private_id: u64,
    ) -> Result<Vec<(u64, u64, u64)>, ForensicsError> {
        let records: Vec<(u64, u64, u64)> = if self.fext_root != 0 {
            let mut out = Vec::new();
            collect_fext(
                source,
                self.container_offset,
                self.block_size,
                self.fext_root,
                private_id,
                &mut out,
                0,
            )?;
            out
        } else {
            self.collect_by_obj_id(source, private_id)?
                .into_iter()
                .filter(|(ty, _, _)| *ty == J_TYPE_FILE_EXTENT)
                .map(|(_, key, val)| {
                    let logical_addr = parse_file_extent_key(&key)?;
                    let (phys_block_num, len, crypto_id) = parse_file_extent_val(&val)?;
                    if let Some(tweaks) = &self.tweaks {
                        if crypto_id != 0 && crypto_id != phys_block_num {
                            // Read with the wrong tweak it would be random bytes,
                            // with no error: refused instead, saying why.
                            tweaks
                                .register(
                                    phys_block_num,
                                    len.div_ceil(self.block_size as u64),
                                    crypto_id,
                                )
                                .map_err(apfs_err)?;
                        }
                    }
                    Ok::<_, ForensicsError>((logical_addr, phys_block_num, len))
                })
                .collect::<Result<_, _>>()?
        };
        Ok(records)
    }

    /// A file's content as byte runs of the container source (what
    /// `RunFileSource` reads), each extent at its own logical offset: a gap
    /// between extents, and an extent whose block is 0 (a sparse range), is
    /// a hole read as zeros -- never the container's first block, never the
    /// following extent moved up into it.
    pub(crate) fn file_runs(
        &self,
        source: &dyn DataSource,
        private_id: u64,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let records = self.file_extent_records(source, private_id)?;
        runs_at_offsets(records, self.block_size as u64, self.container_offset)
    }

    /// The exact on-disk bytes (key+value, back to back) of every `DIR_REC`
    /// under `dir_id` -- a directory's synthesized "raw content" (§9), the
    /// same role `hfsplus::catalog_children_raw_bytes` plays there: real
    /// structural bytes, not a fabricated stand-in.
    pub(crate) fn children_raw_bytes(
        &self,
        source: &dyn DataSource,
        dir_id: u64,
    ) -> Result<Vec<u8>, ForensicsError> {
        let mut out = Vec::new();
        for (ty, key, val) in self.collect_by_obj_id(source, dir_id)? {
            if ty == J_TYPE_DIR_REC {
                out.extend_from_slice(&key);
                out.extend_from_slice(&val);
            }
        }
        Ok(out)
    }
}

/// `(logical_addr, phys_block_num, len)` extents as byte runs of the
/// container source (see [`CatalogTree::file_runs`]).
pub(crate) fn runs_at_offsets(
    mut records: Vec<(u64, u64, u64)>,
    bs: u64,
    container_offset: u64,
) -> Result<Vec<(u64, u64)>, ForensicsError> {
    records.sort_by_key(|&(logical, _, _)| logical);
    let mut runs = Vec::with_capacity(records.len());
    let mut at = 0u64;
    for (logical, phys, len) in records {
        let end = logical
            .checked_add(len)
            .ok_or_else(|| apfs_err("APFS catalog: extent past 2^64"))?;
        if end <= at {
            continue; // Covered already (a duplicate record).
        }
        let skip = at.saturating_sub(logical);
        if logical > at {
            runs.push((crate::filesystem::RUN_HOLE, logical - at));
        }
        let off = if phys == 0 {
            crate::filesystem::RUN_HOLE
        } else {
            phys.checked_mul(bs)
                .and_then(|o| o.checked_add(container_offset))
                .and_then(|o| o.checked_add(skip))
                .ok_or_else(|| apfs_err("APFS catalog: extent block out of range"))?
        };
        runs.push((off, len - skip));
        at = end;
    }
    Ok(runs)
}

/// The child an index record points to: `(oid, SHA-256 of the child)`.
///
/// A sealed volume's fs tree is **hashed** ([`BTREE_NODE_HASHED`]): each
/// index value is `{child oid, hash}` (40 bytes with SHA-256, not a bare
/// 8-byte oid), and -- verified against a real Big Sur+ system volume
/// (2026-09-27), not documented anywhere this module could find -- that
/// child oid is stored **relative to the tree's root oid**: the root
/// (oid 1040) recorded child `3162`, and the node whose SHA-256 matched the
/// recorded hash was oid `4202` = 3162 + 1040, at every one of its 21
/// entries and at every level down to the leaves. Read as an absolute oid,
/// `3162` resolves to an unrelated leaf -- the tree then looks corrupt.
fn child_ref<'a>(
    node: &'a [u8],
    val: &std::ops::Range<usize>,
    root_oid: u64,
) -> Result<(u64, Option<&'a [u8]>), ForensicsError> {
    let raw = read_u64(node, val.start)?;
    if read_u16(node, BTN_FLAGS_OFF)? & BTREE_NODE_HASHED == 0 {
        return Ok((raw, None));
    }
    let oid = raw
        .checked_add(root_oid)
        .ok_or_else(|| apfs_err("APFS catalog: hashed child oid overflow"))?;
    Ok((oid, node.get(val.start + 8..val.end)))
}

/// Fixed-KV sizes of a sealed volume's file-extent tree
/// (`fext_tree_key_t` / `fext_tree_val_t`).
const FEXT_TREE_KEY_SIZE: usize = 16;
const FEXT_TREE_VAL_SIZE: usize = 16;

/// Every `(logical_addr, phys_block_num, len)` extent of `private_id` in a
/// sealed volume's file-extent tree rooted at physical block `node_paddr`.
/// Keys sort by `(private_id, logical_addr)`, so an index child `i` (keys
/// from its own separator up to the next one) can only hold `private_id`
/// records if its separator's id is `<= private_id` and the next one's is
/// `>= private_id` -- every other child is skipped, keeping this one
/// root-to-leaf path per file in the common case. Physical tree, ordinary
/// Fletcher-checked nodes (neither hashed nor `NOHEADER`), bounded like
/// every other walk here.
fn collect_fext(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    node_paddr: u64,
    private_id: u64,
    out: &mut Vec<(u64, u64, u64)>,
    depth: u32,
) -> Result<(), ForensicsError> {
    if depth > MAX_CATALOG_DEPTH {
        return Err(apfs_err("APFS file-extent tree too deep"));
    }
    let node = read_block(source, container_offset, node_paddr, block_size)?;
    check_fletcher(&node)?;
    let flags = read_u16(&node, BTN_FLAGS_OFF)?;
    if flags & BTREE_NODE_FIXED_KV_SIZE == 0 {
        return Err(apfs_err("APFS file-extent tree node is not fixed-KV"));
    }
    let is_leaf = is_leaf_node(&node)?;
    let nkeys = read_u32(&node, BTN_NKEYS_OFF)? as usize;
    let ts_off = read_u16(&node, BTN_TABLE_SPACE_OFF)? as usize;
    let ts_len = read_u16(&node, BTN_TABLE_SPACE_OFF + 2)? as usize;
    let toc = BTN_DATA_OFF + ts_off;
    let keys_area = toc + ts_len;
    let val_end = node
        .len()
        .checked_sub(if flags & BTREE_NODE_ROOT != 0 {
            BTREE_INFO_SIZE
        } else {
            0
        })
        .ok_or_else(|| apfs_err("APFS file-extent node too small"))?;
    let entry = |i: usize| -> Result<(u64, u64, usize), ForensicsError> {
        // kvoff_t { k: u16, v: u16 } -- offsets from the key area / value end.
        let k = read_u16(&node, toc + i * 4)? as usize;
        let v = read_u16(&node, toc + i * 4 + 2)? as usize;
        let key = node
            .get(keys_area + k..keys_area + k + FEXT_TREE_KEY_SIZE)
            .ok_or_else(|| apfs_err("APFS file-extent key out of bounds"))?;
        let vstart = val_end
            .checked_sub(v)
            .ok_or_else(|| apfs_err("APFS file-extent value offset underflow"))?;
        Ok((read_u64(key, 0)?, read_u64(key, 8)?, vstart))
    };
    let nkeys = nkeys.min(node.len() / 4);
    for i in 0..nkeys {
        let (id, logical_addr, vstart) = entry(i)?;
        if is_leaf {
            if id == private_id {
                let val = node
                    .get(vstart..vstart + FEXT_TREE_VAL_SIZE)
                    .ok_or_else(|| apfs_err("APFS file-extent value out of bounds"))?;
                let len = read_u64(val, FEXT_LEN_AND_FLAGS)? & FEXT_LEN_MASK;
                out.push((logical_addr, read_u64(val, FEXT_PHYS_BLOCK_NUM)?, len));
            }
            continue;
        }
        let next_id = if i + 1 < nkeys {
            Some(entry(i + 1)?.0)
        } else {
            None
        };
        if id <= private_id && next_id.is_none_or(|n| n >= private_id) {
            let child = read_u64(&node, vstart)?;
            collect_fext(
                source,
                container_offset,
                block_size,
                child,
                private_id,
                out,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

/// `(is_leaf, [(key_range, value_range)])` for a variable-KV node -- same
/// root-node 40-byte footer correction `collect_omap` already applies for
/// the (fixed-KV) object map, needed identically here (module doc / plan:
/// verified load-bearing for a catalog whose root is also its only leaf, a
/// common case).
pub(super) fn variable_kv_records(node: &[u8]) -> Result<Vec<KvRanges>, ForensicsError> {
    let flags = read_u16(node, BTN_FLAGS_OFF)?;
    let nkeys = read_u32(node, BTN_NKEYS_OFF)? as usize;
    let is_root = flags & BTREE_NODE_ROOT != 0;
    // An fs tree is never fixed-KV (its keys are variable-length), so a
    // fixed-KV node here is some *other* tree's node reached by a wrong
    // address -- refused outright rather than misread with the wrong
    // stride. Caught live (2026-09-27): reading a snapshot's virtual root
    // oid as a physical block number landed on a space-manager free-queue
    // node, which looked like an undecodable "sealed" record format.
    if flags & BTREE_NODE_FIXED_KV_SIZE != 0 {
        return Err(apfs_err(
            "APFS catalog: fixed-size-record node where a file-system tree node was \
             expected (wrong block reached)",
        ));
    }

    let ts_off = read_u16(node, BTN_TABLE_SPACE_OFF)? as usize;
    let ts_len = read_u16(node, BTN_TABLE_SPACE_OFF + 2)? as usize;
    let toc = BTN_DATA_OFF + ts_off;
    let keys_area = BTN_DATA_OFF + ts_off + ts_len;
    let val_end = node
        .len()
        .checked_sub(if is_root { BTREE_INFO_SIZE } else { 0 })
        .ok_or_else(|| apfs_err("APFS catalog node too small"))?;

    // Each record needs its own TOC entry inside this node: a bigger count
    // is corruption, not a reason to reserve gigabytes up front.
    if nkeys > node.len() / KVLOC_SIZE {
        return Err(apfs_err("APFS catalog node key count exceeds the node"));
    }
    let mut out = Vec::with_capacity(nkeys);
    for i in 0..nkeys {
        let e = toc + i * KVLOC_SIZE;
        let k_off = read_u16(node, e)? as usize;
        let k_len = read_u16(node, e + 2)? as usize;
        let v_off = read_u16(node, e + 4)? as usize;
        let v_len = read_u16(node, e + 6)? as usize;
        let key_start = keys_area + k_off;
        let key_end = key_start
            .checked_add(k_len)
            .ok_or_else(|| apfs_err("APFS catalog key overflow"))?;
        let val_start = val_end
            .checked_sub(v_off)
            .ok_or_else(|| apfs_err("APFS catalog value offset underflow"))?;
        let val_end_i = val_start
            .checked_add(v_len)
            .ok_or_else(|| apfs_err("APFS catalog value overflow"))?;
        if key_end > node.len() || val_end_i > node.len() {
            return Err(apfs_err("APFS catalog record out of bounds"));
        }
        out.push((key_start..key_end, val_start..val_end_i));
    }
    Ok(out)
}

fn is_leaf_node(node: &[u8]) -> Result<bool, ForensicsError> {
    Ok(read_u16(node, BTN_LEVEL_OFF)? == 0)
}

/// One frame of a root-to-leaf path: the node's own bytes, its decoded
/// record table, and the index of the record currently of interest there
/// (the child descended into for an index node, the record itself for a
/// leaf). The decoded table is carried rather than re-derived: it used to
/// be recomputed from the raw TOC on *every* record visited -- once per
/// record in `collect_by_obj_id` and again inside `advance` -- which made
/// collecting a directory's own records quadratic in the size of the node
/// holding them.
struct Frame {
    node: Arc<Vec<u8>>,
    records: Vec<KvRanges>,
    idx: usize,
}

impl Frame {
    fn new(node: Arc<Vec<u8>>) -> Result<Self, ForensicsError> {
        let records = variable_kv_records(&node)?;
        Ok(Self {
            node,
            records,
            idx: 0,
        })
    }
}

/// Bundles a [`CatalogTree`] with the `source` its reads go through, so
/// [`CatalogTree::collect_by_obj_id`]'s helper methods don't have to thread
/// both through every recursive call.
struct Walker<'a> {
    tree: &'a CatalogTree,
    source: &'a dyn DataSource,
}

impl Walker<'_> {
    /// The root-to-leaf path to the first record with `obj_id >= target`
    /// (module doc: routing compares only `obj_id`) -- the leaf frame's
    /// index is `records.len()` if every record on that leaf sorts before
    /// `target`.
    fn seek(&self, target: u64) -> Result<Vec<Frame>, ForensicsError> {
        let mut stack = Vec::new();
        let mut node_oid = self.tree.root_oid;
        let mut expected_hash: Option<Vec<u8>> = None;
        for _ in 0..MAX_CATALOG_DEPTH {
            let mut frame = Frame::new(self.tree.read_node(
                self.source,
                node_oid,
                expected_hash.as_deref(),
            )?)?;
            if frame.records.is_empty() {
                return Err(apfs_err("empty APFS catalog node"));
            }
            if is_leaf_node(&frame.node)? {
                frame.idx = frame
                    .records
                    .iter()
                    .position(|(k, _)| {
                        parse_j_key(&frame.node[k.clone()])
                            .map(|(id, _)| id >= target)
                            .unwrap_or(true)
                    })
                    .unwrap_or(frame.records.len());
                stack.push(frame);
                return Ok(stack);
            }
            let mut chosen = 0usize;
            for (i, (k, _)) in frame.records.iter().enumerate() {
                let (id, _) = parse_j_key(&frame.node[k.clone()])?;
                // `>=`: routing compares only `obj_id`, so an object's
                // records can start in the child *before* the first index
                // record equal to `target` (see `collect_by_obj_id` for the
                // matching "that leaf may hold none of them" case).
                if id >= target {
                    break;
                }
                chosen = i;
            }
            let (child_oid, hash) =
                child_ref(&frame.node, &frame.records[chosen].1, self.tree.root_oid)?;
            expected_hash = hash.map(<[u8]>::to_vec);
            frame.idx = chosen;
            stack.push(frame);
            node_oid = child_oid;
        }
        Err(apfs_err(
            "APFS catalog descent too deep (cyclic index nodes?)",
        ))
    }

    /// Moves `stack` to the next leaf record in tree order. `false` once
    /// the whole tree is exhausted. No sibling pointer exists (module doc)
    /// -- this walks back up the path and down the next child instead, the
    /// standard successor algorithm, using node structure only, no key
    /// comparison.
    fn advance(&self, stack: &mut Vec<Frame>) -> Result<bool, ForensicsError> {
        loop {
            let Some(frame) = stack.last_mut() else {
                return Ok(false);
            };
            frame.idx += 1;
            if frame.idx >= frame.records.len() {
                stack.pop();
                continue;
            }
            if is_leaf_node(&frame.node)? {
                return Ok(true);
            }
            // An index node: descend the newly-chosen child all the way to
            // its own leftmost leaf.
            let (mut node_oid, hash) =
                child_ref(&frame.node, &frame.records[frame.idx].1, self.tree.root_oid)?;
            let mut expected_hash = hash.map(<[u8]>::to_vec);
            for _ in 0..MAX_CATALOG_DEPTH {
                let child = Frame::new(self.tree.read_node(
                    self.source,
                    node_oid,
                    expected_hash.as_deref(),
                )?)?;
                if child.records.is_empty() {
                    return Err(apfs_err("empty APFS catalog node"));
                }
                // The path from the root, whole, is bounded too: a child
                // that leads back up (a cycle) would otherwise make the
                // stack grow at every step.
                if stack.len() >= MAX_CATALOG_DEPTH as usize {
                    return Err(apfs_err("APFS catalog path too deep (cyclic index nodes?)"));
                }
                if is_leaf_node(&child.node)? {
                    stack.push(child);
                    return Ok(true);
                }
                let (next, hash) = child_ref(&child.node, &child.records[0].1, self.tree.root_oid)?;
                node_oid = next;
                expected_hash = hash.map(<[u8]>::to_vec);
                stack.push(child);
            }
            return Err(apfs_err(
                "APFS catalog descent too deep (cyclic index nodes?)",
            ));
        }
    }
}

// --- Local snapshots ----------------------------------------------------------
//
// A snapshot is a tree-level, copy-on-write view of the *same* volume (not a
// byte-level copy like a VSS shadow copy): its frozen superblock copy
// (`sblock_oid`) names the fs-tree root as it stood at the snapshot's own
// transaction, and every node of that tree is resolved through the **live**
// volume's object map, restricted to generations no newer than the snapshot
// (`xid <= snapshot xid`) -- the object map keeps exactly those versions
// alive for as long as the snapshot exists. Verified against a real Big Sur+
// system volume (2026-09-27): the frozen superblock's own `apfs_omap_oid` is
// `0` (it has no object map of its own) while its `apfs_root_tree_type` is
// `OBJ_VIRTUAL` -- the root oid is virtual, not a physical address. Reading
// it as one (this module's first attempt) landed on an unrelated
// space-manager free-queue node, which looked like an undecodable "sealed"
// record format. Opening a snapshot therefore just means resolving a
// different `ApfsVolumeInfo` plus a pruned object map, then feeding both
// through the exact same `CatalogTree`/`ApfsFs` machinery as the live case.

/// One local snapshot recorded in a volume's own snapshot metadata tree
/// (`ApfsVolumeInfo::snap_meta_tree_oid`).
#[derive(Debug, Clone)]
pub struct ApfsSnapshotSummary {
    /// The snapshot's own transaction id -- its stable, permanent identity
    /// (never reused, never changes across the volume's whole life), and
    /// the on-disk key every `j_snap_metadata` record is keyed by.
    pub xid: u64,
    pub name: String,
    /// `None` if the snapshot's own creation-time field was unreadable.
    pub created: Option<String>,
    /// Physical address of the snapshot's own frozen `apfs_superblock_t`
    /// copy, see [`open_snapshot`].
    sblock_oid: u64,
}

/// `j_snap_metadata_val_t` (`libfsapfs`'s community-documented layout,
/// verified against `fsck_apfs -n`'s own "Checking snapshot 1 of 1
/// (name, transaction ID N)" output on a real image): a run of fields --
/// extentref_tree_oid(8), sblock_oid(8), create_time(8), change_time(8),
/// inum(8), extentref_tree_type(4), flags(4), name_len(2, includes the
/// trailing NUL) -- followed by the name itself.
fn parse_snap_metadata(xid: u64, val: &[u8]) -> Option<ApfsSnapshotSummary> {
    let sblock_oid = u64::from_le_bytes(val.get(8..16)?.try_into().ok()?);
    let create_time = u64::from_le_bytes(val.get(16..24)?.try_into().ok()?);
    let name_len = u16::from_le_bytes(val.get(48..50)?.try_into().ok()?) as usize;
    let name_bytes = val.get(50..50 + name_len)?;
    let name =
        String::from_utf8_lossy(name_bytes.strip_suffix(&[0]).unwrap_or(name_bytes)).into_owned();
    Some(ApfsSnapshotSummary {
        xid,
        name,
        created: apfs_timestamp_to_string(create_time),
        sblock_oid,
    })
}

/// `apfs_timestamp_t`: nanoseconds since the Unix epoch, **signed** (a date
/// before 1970 is a negative count, not a date in the 25th century) -- `None` on a
/// genuinely unset (zero) field or one that doesn't convert to a valid instant.
/// `i64::MAX` is kept as it is stored (2262-04-11 23:47:16: Apple's own "maximum"
/// on the system's downloaded assets): the examiner sees what the volume says, and
/// the usage period leaves that date out (`filesystem::is_far_future`).
pub(crate) fn apfs_timestamp_to_string(ns: u64) -> Option<String> {
    let ns = ns as i64;
    if ns == 0 {
        return None;
    }
    crate::dates::text(ns.div_euclid(1_000_000_000))
}

/// Walks every leaf of the snapshot metadata tree rooted at physical block
/// `node_paddr`, calling `visit` for each `APFS_TYPE_SNAP_METADATA` record
/// (key's own object id -- the snapshot's xid -- plus its raw value bytes).
/// `false` from `visit` stops the walk early; so does the returned `false`.
///
/// **A physical tree, index children included** -- `apfs_snap_meta_tree_
/// type` is `OBJ_PHYSICAL | BTREE` on a real volume (2026-09-27), so every
/// node address here is a plain block number, never an object-map lookup.
fn walk_snap_meta(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    node_paddr: u64,
    visit: &mut impl FnMut(u64, &[u8]) -> bool,
    depth: u32,
) -> Result<bool, ForensicsError> {
    if depth > MAX_CATALOG_DEPTH {
        return Err(apfs_err("APFS snapshot metadata tree too deep"));
    }
    let node = read_block(source, container_offset, node_paddr, block_size)?;
    check_fletcher(&node)?;
    let records = variable_kv_records(&node)?;
    let leaf = is_leaf_node(&node)?;
    for (key_range, val_range) in &records {
        if leaf {
            if let Ok((xid, ty)) = parse_j_key(&node[key_range.clone()]) {
                if ty == J_TYPE_SNAP_METADATA && !visit(xid, &node[val_range.clone()]) {
                    return Ok(false);
                }
            }
        } else {
            let child = read_u64(&node, val_range.start)?;
            if !walk_snap_meta(
                source,
                container_offset,
                block_size,
                child,
                visit,
                depth + 1,
            )? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Every local snapshot of `volume_uuid`, oldest first. `Err` only if the
/// volume itself can't be resolved at all; a volume that has simply never
/// had a snapshot returns an empty list, not an error.
pub(crate) fn list_snapshots(
    source: &dyn DataSource,
    container_offset: u64,
    volume_uuid: &str,
) -> Result<Vec<ApfsSnapshotSummary>, ForensicsError> {
    let live = super::read_volume(source, container_offset, volume_uuid)?;
    if live.snap_meta_tree_oid == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    walk_snap_meta(
        source,
        container_offset,
        live.block_size,
        live.snap_meta_tree_oid,
        &mut |xid, val| {
            if let Some(s) = parse_snap_metadata(xid, val) {
                out.push(s);
            }
            true
        },
        0,
    )?;
    out.sort_by_key(|s| s.xid);
    Ok(out)
}

/// Resolves `xid`'s own state of `volume_uuid` (module section doc above):
/// the snapshot's frozen superblock plus the live volume's object map
/// restricted to generations `<= xid`. From here on, mounting a snapshot is
/// identical to mounting the live volume.
///
/// `nodes` is the container as the snapshot's blocks are to be read: the
/// source itself, or -- for an encrypted volume -- its decrypting view (the
/// metadata tree, the frozen superblock and the object map are plain, the
/// catalog nodes are not).
pub(crate) fn open_snapshot(
    source: &dyn DataSource,
    container_offset: u64,
    volume_uuid: &str,
    xid: u64,
    nodes: &dyn DataSource,
) -> Result<(ApfsVolumeInfo, HashMap<u64, OidVersions>), ForensicsError> {
    let live = super::read_volume(source, container_offset, volume_uuid)?;
    if live.snap_meta_tree_oid == 0 {
        return Err(apfs_err("this volume has no local snapshots"));
    }
    let mut found = None;
    walk_snap_meta(
        source,
        container_offset,
        live.block_size,
        live.snap_meta_tree_oid,
        &mut |k, val| {
            if k == xid {
                found = parse_snap_metadata(k, val);
                false
            } else {
                true
            }
        },
        0,
    )?;
    let snap = found.ok_or_else(|| apfs_err(format!("no snapshot with transaction id {xid}")))?;

    let frozen = read_block(source, container_offset, snap.sblock_oid, live.block_size)?;
    check_fletcher(&frozen)?;
    if frozen.get(APFS_MAGIC_OFF..APFS_MAGIC_OFF + 4) != Some(APSB_MAGIC.as_slice()) {
        return Err(apfs_err(format!(
            "snapshot {xid}: frozen block {} is not an APFS volume superblock",
            snap.sblock_oid
        )));
    }
    let mut info = apsb_to_info(
        container_offset,
        live.block_size,
        live.container_bytes,
        &frozen,
        live.summary.uuid,
        None,
    )?;
    info.container_uuid = live.container_uuid;
    info.keylocker = live.keylocker;

    // The frozen superblock has no object map of its own (`omap_oid == 0`
    // on a real one); the live one's still holds every generation this
    // snapshot needs. A frozen superblock that *does* name its own is used
    // as-is -- either way, only generations up to the snapshot count.
    let omap = if info.omap_oid != 0 {
        info.omap_oid
    } else {
        live.omap_oid
    };
    let mut vol_map = build_oid_map(source, container_offset, info.block_size, omap)?;
    vol_map.retain(|_, versions| {
        versions.retain(|&(v, _)| v <= xid);
        !versions.is_empty()
    });
    let root_versions = vol_map.get(&info.root_tree_oid).ok_or_else(|| {
        apfs_err(format!(
            "snapshot {xid}: catalog root (oid {}) has no generation at or before it",
            info.root_tree_oid
        ))
    })?;
    read_versioned_node(
        nodes,
        container_offset,
        info.block_size,
        info.root_tree_oid,
        root_versions,
        None,
    )
    .map_err(|e| apfs_err(format!("snapshot {xid}: catalog root unreadable ({e})")))?;
    Ok((info, vol_map))
}
