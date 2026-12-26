//! APFS **container** reader (cahier des charges §8; a bounded anticipation
//! of Phase 6). Enumerates the volumes inside an APFS container so an
//! opened disk image (E01, RAW/DD) shows them as child sources — matching
//! what a live macOS device already shows via DiskArbitration.
//!
//! OS-independent: parses the container's own structures through the plain
//! [`DataSource`] trait, exactly like [`crate::partition`] — no
//! `diskutil`, no host mount.
//!
//! **Scope: enumeration only.** Volume *contents* (the file/directory tree)
//! are the bulk of Phase 6 and need a full APFS filesystem parser; this
//! module reads just enough to list volumes — name, role, UUID, allocated
//! size. `ponytail:` a volume surfaced here is informational, never itself
//! a `DataSource`.
//!
//! Path through the structures: NX superblock (`NXSB`) → newest checkpoint
//! → container object map (`omap_phys` → a physical, fixed-KV-size B-tree
//! mapping object id → address) → for each `nx_fs_oid`, the volume
//! superblock (`APSB`). Every object is validated by its Fletcher-64
//! checksum and its magic. Field offsets were confirmed byte-for-byte
//! against a real MacBook Air image.

use std::io;
use std::sync::Arc;

use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

pub(crate) mod catalog;
pub(crate) mod keybag;

pub use keybag::forget_unlocked_keys;

pub use catalog::ApfsSnapshotSummary;

/// Every local snapshot of `volume_uuid` (e.g. a Big Sur+ system volume's
/// sealed `com.apple.os.update-...`), oldest first. See
/// `catalog::list_snapshots`'s own doc comment; opening one for browsing is
/// `ApfsVolumeSource::new_snapshot`, not this.
pub fn list_snapshots(
    source: &dyn DataSource,
    container_offset: u64,
    volume_uuid: &str,
) -> Result<Vec<ApfsSnapshotSummary>, ForensicsError> {
    catalog::list_snapshots(source, container_offset, volume_uuid)
}

/// Largest APFS block size we'll accommodate. Real containers are almost
/// always 4096; the spec permits larger, so the first NXSB read grabs this
/// much and re-reads only if the container declares something bigger (it
/// never has in practice).
const MAX_BLOCK_SIZE: usize = 65536;
const DEFAULT_BLOCK_SIZE: u64 = 4096;

const NX_MAGIC: &[u8; 4] = b"NXSB";
const APSB_MAGIC: &[u8; 4] = b"APSB";
const NX_MAX_FILE_SYSTEMS: usize = 100;

// obj_phys_t
const O_CKSUM_OFF: usize = 0;
const O_XID_OFF: usize = 16;
const O_TYPE_OFF: usize = 24;
const OBJECT_TYPE_MASK: u32 = 0x0000_ffff;
const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x0000_0001;

// nx_superblock_t
const NX_MAGIC_OFF: usize = 32;
const NX_BLOCK_SIZE_OFF: usize = 36;
const NX_BLOCK_COUNT_OFF: usize = 40;
const NX_UUID_OFF: usize = 72;
const NX_KEYLOCKER_OFF: usize = 1296;
const NX_XP_DESC_BLOCKS_OFF: usize = 104;
const NX_XP_DESC_BASE_OFF: usize = 112;
const NX_OMAP_OID_OFF: usize = 160;
const NX_FS_OID_OFF: usize = 184;

// omap_phys_t
const OM_TREE_OID_OFF: usize = 48;

// btree_node_phys_t
const BTN_FLAGS_OFF: usize = 32;
const BTN_LEVEL_OFF: usize = 34;
const BTN_NKEYS_OFF: usize = 36;
const BTN_TABLE_SPACE_OFF: usize = 40; // nloc { off: u16, len: u16 }
const BTN_DATA_OFF: usize = 56;
const BTREE_NODE_FIXED_KV_SIZE: u16 = 0x0004;
const BTREE_NODE_ROOT: u16 = 0x0001;
const BTREE_INFO_SIZE: usize = 40; // trailer, present only in the root node
const OMAP_KEY_SIZE: usize = 16; // { oid: u64, xid: u64 }
const OMAP_VAL_SIZE: usize = 16; // { flags: u32, size: u32, paddr: u64 }

// apfs_superblock_t
const APFS_MAGIC_OFF: usize = 32;
const APFS_FS_INDEX_OFF: usize = 36;
const APFS_FS_ALLOC_COUNT_OFF: usize = 88;
// apfs_num_files, apfs_num_directories, apfs_num_symlinks, apfs_num_other_fsobjects
const APFS_NUM_FILES_OFF: usize = 184;
const APFS_VOL_UUID_OFF: usize = 240;
const APFS_VOLNAME_OFF: usize = 704;
const APFS_VOLNAME_LEN: usize = 256;
const APFS_ROLE_OFF: usize = 964;
// Phase 6 (§24) additions, verified this session (see module doc) --
// `apfs_omap_oid` is a **physical** address (read directly); the catalog's
// own root (`apfs_root_tree_oid`) is **virtual** and must be resolved
// through that same object map, never the container's.
const APFS_OMAP_OID_OFF: usize = 128;
const APFS_ROOT_TREE_OID_OFF: usize = 136;
const APFS_FS_FLAGS_OFF: usize = 264;
/// `apfs_fs_flags` bit 0 -- its *absence* means the volume is encrypted
/// (there is no separate positive "encrypted" bit).
const APFS_FS_UNENCRYPTED: u64 = 0x1;
/// `APFS_FS_ONEKEY`: one key (the VEK) encrypts the whole volume, as macOS does;
/// without it each file has a key of its own (iOS), which is not read.
const APFS_FS_ONEKEY: u64 = 0x8;

/// `apfs_incompatible_features`, right after `apfs_features` (+40) and
/// `apfs_readonly_compatible_features` (+48) in `apfs_superblock_t`.
/// Offset corroborated by five field offsets already verified against a
/// real image in this same struct (`apfs_magic` +32, `apfs_fs_index` +36,
/// `apfs_fs_alloc_count` +88, `apfs_omap_oid` +128,
/// `apfs_root_tree_oid` +136), which only line up with Apple's documented
/// field order if this one sits at +56.
const APFS_INCOMPAT_FEATURES_OFF: usize = 56;
// `apfs_snap_meta_tree_oid` -- virtual oid of this volume's own snapshot
// metadata tree (`catalog::list_snapshots`/`catalog::open_snapshot`), right
// after `apfs_extentref_tree_oid` (144) in `apfs_superblock_t`. `0` when the
// volume has never had a local snapshot.
const APFS_SNAP_META_TREE_OID_OFF: usize = 152;
/// `apfs_fext_tree_oid` -- physical address of a **sealed** volume's
/// file-extent tree (`0` on an ordinary volume). A sealed volume keeps its
/// file extents here (fixed 16-byte keys `{private_id, logical_addr}` and
/// values `{len_and_flags, phys_block_num}`) instead of as `J_FILE_EXTENT`
/// records in its fs tree. Verified against a real Big Sur+ system volume
/// (2026-09-27): `fext_tree_type` there is `OBJ_PHYSICAL | BTREE`, its root
/// node `OBJECT_TYPE_FEXT_TREE` (0x1f), fixed-KV, Fletcher-valid.
const APFS_FEXT_TREE_OID_OFF: usize = 1032;

/// `btn_flags` bits of a **sealed** volume's fs-tree nodes, verified against
/// a real Big Sur+ system volume (2026-09-27, see `catalog`'s module doc):
/// `HASHED` -- an index node's value is `{child oid, SHA-256 of the child
/// node}` rather than a bare oid; `NOHEADER` -- the node's 32-byte object
/// header is all zeros, so it carries no Fletcher-64 checksum at all (its
/// integrity comes from the parent's hash instead).
const BTREE_NODE_HASHED: u16 = 0x0008;
const BTREE_NODE_NOHEADER: u16 = 0x0010;
/// Size of `obj_phys_t`, the header a `NOHEADER` node leaves zeroed.
const OBJ_PHYS_SIZE: usize = 32;

/// `APFS_INCOMPAT_CASE_INSENSITIVE` -- set on a case-insensitive volume,
/// which is what macOS creates by default. Its *absence* means the volume
/// is case-sensitive (`APFSX`), where two names differing only by case are
/// genuinely two different files.
const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;

/// What [`read_container`] found: the container's own identity plus its
/// volumes, ordered by `apfs_fs_index`.
#[derive(Debug, Clone)]
pub struct ApfsContainer {
    pub uuid: String,
    pub block_size: u32,
    pub total_blocks: u64,
    pub volumes: Vec<ApfsVolume>,
}

/// One APFS volume. `role` is the raw `apfs_role` bitfield (0 = no specific
/// role); the caller maps it to a label. `used_bytes` is
/// `apfs_fs_alloc_count * block_size` — the volume's real footprint, since
/// an APFS volume has no fixed size of its own (space is shared across the
/// container).
#[derive(Debug, Clone)]
pub struct ApfsVolume {
    pub index: u32,
    pub name: String,
    pub role: u16,
    pub uuid: String,
    pub used_bytes: u64,
}

/// Reads the APFS container that starts at `container_offset` in `source`
/// and enumerates its volumes. `Err` (never a panic) on anything that
/// doesn't look like a valid container — the caller then treats it as "no
/// volumes to show" and the partition stays a plain leaf.
pub fn read_container(
    source: &dyn DataSource,
    container_offset: u64,
) -> Result<ApfsContainer, ForensicsError> {
    let nx = read_superblock(source, container_offset)?;
    let oid_to_paddr = build_oid_map(source, container_offset, nx.block_size, nx.omap_oid)?;

    let mut volumes = Vec::new();
    for fs_oid in nx.fs_oids {
        // A declared volume the object map doesn't resolve, or whose every
        // known generation fails its checksum (see `OidVersions`), is
        // skipped rather than failing the whole enumeration.
        let Some(versions) = oid_to_paddr.get(&fs_oid) else {
            continue;
        };
        let Ok(apsb) =
            read_versioned_object(source, container_offset, nx.block_size, fs_oid, versions)
        else {
            continue;
        };
        if apsb.get(APFS_MAGIC_OFF..APFS_MAGIC_OFF + 4) != Some(APSB_MAGIC.as_slice()) {
            continue;
        }
        let index = read_u32(&apsb, APFS_FS_INDEX_OFF)?;
        let alloc_count = read_u64(&apsb, APFS_FS_ALLOC_COUNT_OFF)?;
        let name = read_cstr(&apsb, APFS_VOLNAME_OFF, APFS_VOLNAME_LEN);
        let role = read_u16(&apsb, APFS_ROLE_OFF)?;
        let uuid = read_uuid(&apsb, APFS_VOL_UUID_OFF)?;
        volumes.push(ApfsVolume {
            index,
            name,
            role,
            uuid,
            used_bytes: alloc_count.saturating_mul(nx.block_size as u64),
        });
    }
    volumes.sort_by_key(|v| v.index);

    Ok(ApfsContainer {
        uuid: nx.uuid,
        block_size: nx.block_size,
        total_blocks: nx.block_count,
        volumes,
    })
}

/// Everything Phase 6's filesystem reader (`crate::filesystem::apfs`) needs
/// beyond the plain enumeration summary above: the raw object ids to walk
/// this volume's own catalog B-tree. A separate function from
/// [`read_container`] (rather than a richer `ApfsVolume`) because every
/// existing caller of `read_container` (the "APFS volumes" enumeration UI)
/// has no use for these -- keeping them apart avoids changing that DTO.
#[derive(Debug, Clone)]
pub struct ApfsVolumeInfo {
    pub summary: ApfsVolume,
    pub container_offset: u64,
    pub block_size: u32,
    /// Physical address of this volume's own object map (`omap_phys_t`) --
    /// read directly, no resolution needed.
    pub omap_oid: u64,
    /// Virtual oid of the catalog root tree -- resolved through
    /// `omap_oid` above (this volume's own object map), never the
    /// container's.
    pub root_tree_oid: u64,
    pub fs_flags: u64,
    /// What unlocking an encrypted volume starts from ([`keybag::unlock`]):
    /// the container's UUID and keybag range, the volume's UUID as stored.
    pub(crate) container_uuid: [u8; 16],
    pub(crate) keylocker: (u64, u64),
    pub(crate) volume_uuid_raw: [u8; 16],
    /// Files + directories + symlinks + other objects the volume
    /// superblock claims -- an *estimate* for progress bars, never trusted
    /// for anything else.
    pub object_count: u64,
    /// `apfs_incompatible_features` -- carries the volume's own
    /// case-sensitivity ([`Self::is_case_insensitive`]).
    pub incompatible_features: u64,
    /// Virtual oid of this volume's own snapshot metadata tree -- `0` if it
    /// has never had a local snapshot. See `catalog::list_snapshots`.
    pub snap_meta_tree_oid: u64,
    /// Physical root of a sealed volume's file-extent tree
    /// ([`APFS_FEXT_TREE_OID_OFF`]) -- `0` on an ordinary volume, whose
    /// extents live in its fs tree instead.
    pub fext_tree_oid: u64,
    /// The container's own size (`nx_block_count` × block size): the pool
    /// every volume shares, the only "total" an APFS volume has.
    pub container_bytes: u64,
    /// The raw volume superblock (one block), kept so [`Self::details`] can
    /// decode the fields nothing else needs (counts, dates, group UUID).
    superblock: Vec<u8>,
    /// An encrypted volume whose image already holds its blocks in the clear:
    /// acquired through the Mac's own decryption (Cellebrite Digital Collector's
    /// "crypto I/O" on a Mac with Apple silicon or a T2 chip, which reads the
    /// encrypted extents decrypted). The superblock still says encrypted -- the
    /// image is a copy of the disk's metadata -- but the catalog root passes
    /// its checksum as read, which ciphertext never does. Read as it is, with
    /// no key. Set by [`mount_volume_with_working_root`].
    pub decrypted_on_image: bool,
}

/// What a volume superblock records beyond what mounting needs -- shown in
/// the volume's properties.
#[derive(Debug, Clone, Default)]
pub struct ApfsVolumeDetails {
    pub sealed: bool,
    pub case_insensitive: bool,
    pub normalization_insensitive: bool,
    pub encrypted: bool,
    /// Encrypted, but decrypted in the image (see
    /// [`ApfsVolumeInfo::decrypted_on_image`]).
    pub decrypted_on_image: bool,
    pub role: u16,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub num_other: u64,
    pub num_snapshots: u64,
    /// Unix seconds; `None` when never recorded.
    pub unmount_time: Option<i64>,
    pub last_modified: Option<i64>,
    /// `apfs_formatted_by`: the software that made the volume (e.g. `diskmanagementd`)
    /// and when -- the volume's creation.
    pub formatted_by: String,
    pub formatted_at: Option<i64>,
    pub volume_group_uuid: Option<String>,
    /// `apfs_next_obj_id`, `apfs_total_blocks_alloced`/`freed`: lifetime activity.
    pub blocks_allocated_ever: u64,
    pub blocks_freed_ever: u64,
}

// More `apfs_superblock_t` offsets (Apple File System Reference).
const APFS_UNMOUNT_TIME_OFF: usize = 64;
const APFS_NUM_SNAPSHOTS_OFF: usize = 216;
const APFS_TOTAL_BLOCKS_ALLOCED_OFF: usize = 224;
const APFS_LAST_MOD_TIME_OFF: usize = 256;
const APFS_FORMATTED_BY_OFF: usize = 272;
const APFS_VOLUME_GROUP_ID_OFF: usize = 1008;
/// `APFS_INCOMPAT_*` bits.
const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x20;

fn nanos_to_unix(ns: u64) -> Option<i64> {
    (ns != 0).then_some((ns as i64).div_euclid(1_000_000_000))
}

impl ApfsVolumeInfo {
    /// Decodes the extra superblock fields; an unreadable one keeps its default.
    pub fn details(&self) -> ApfsVolumeDetails {
        let sb = &self.superblock;
        let u64_at = |o: usize| read_u64(sb, o).unwrap_or(0);
        let volume_group_uuid = read_uuid(sb, APFS_VOLUME_GROUP_ID_OFF)
            .ok()
            .filter(|u| u.chars().any(|c| c != '0' && c != '-'));
        ApfsVolumeDetails {
            sealed: self.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME != 0,
            case_insensitive: self.is_case_insensitive(),
            normalization_insensitive: self.incompatible_features
                & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
                != 0,
            encrypted: self.is_encrypted(),
            decrypted_on_image: self.decrypted_on_image,
            role: self.summary.role,
            num_files: u64_at(APFS_NUM_FILES_OFF),
            num_directories: u64_at(APFS_NUM_FILES_OFF + 8),
            num_symlinks: u64_at(APFS_NUM_FILES_OFF + 16),
            num_other: u64_at(APFS_NUM_FILES_OFF + 24),
            num_snapshots: u64_at(APFS_NUM_SNAPSHOTS_OFF),
            unmount_time: nanos_to_unix(u64_at(APFS_UNMOUNT_TIME_OFF)),
            last_modified: nanos_to_unix(u64_at(APFS_LAST_MOD_TIME_OFF)),
            formatted_by: read_cstr(sb, APFS_FORMATTED_BY_OFF, 32),
            formatted_at: nanos_to_unix(u64_at(APFS_FORMATTED_BY_OFF + 32)),
            volume_group_uuid,
            blocks_allocated_ever: u64_at(APFS_TOTAL_BLOCKS_ALLOCED_OFF),
            blocks_freed_ever: u64_at(APFS_TOTAL_BLOCKS_ALLOCED_OFF + 8),
        }
    }
}

impl ApfsVolumeInfo {
    pub fn is_encrypted(&self) -> bool {
        self.fs_flags & APFS_FS_UNENCRYPTED == 0
    }

    /// Whether reading the volume needs its keys: encrypted, and not already
    /// decrypted in the image.
    pub fn needs_keys(&self) -> bool {
        self.is_encrypted() && !self.decrypted_on_image
    }

    /// Whether the volume is encrypted with one key for all of it (macOS): the
    /// only encrypted volume this reads.
    pub fn is_one_key(&self) -> bool {
        self.fs_flags & APFS_FS_ONEKEY != 0
    }

    /// Whether this volume matches names case-insensitively -- the default
    /// for a macOS-created volume, but never assumed: a case-sensitive
    /// (`APFSX`) volume can hold `Rapport.doc` and `rapport.doc` as two
    /// distinct files, and resolving a path case-insensitively there would
    /// silently return whichever one the catalog happens to list first.
    pub fn is_case_insensitive(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_CASE_INSENSITIVE != 0
    }
}

/// Re-reads the container at `container_offset` in `source` (same path as
/// [`read_container`]: NXSB → container object map → `fs_oids` → APSB) and
/// returns the one volume matching `volume_uuid`, with the extra fields
/// [`ApfsVolumeInfo`] needs. `Err` if the container can't be parsed at all,
/// or no volume there has this UUID (the caller treats either as "can't
/// mount this volume", never a panic).
pub(crate) fn read_volume(
    source: &dyn DataSource,
    container_offset: u64,
    volume_uuid: &str,
) -> Result<ApfsVolumeInfo, ForensicsError> {
    let nx = read_superblock(source, container_offset)?;
    let oid_to_paddr = build_oid_map(source, container_offset, nx.block_size, nx.omap_oid)?;
    resolve_apsb_info(source, container_offset, &nx, &oid_to_paddr, volume_uuid)
        .ok_or_else(|| apfs_err(format!("no APFS volume with uuid {volume_uuid}")))
}

/// Finds `volume_uuid` among `nx`'s declared volumes (via `oid_to_paddr`,
/// already resolved against *some* checkpoint) and parses its `APSB` into
/// an [`ApfsVolumeInfo`]. `None` covers every reason it might not be
/// found here -- wrong checkpoint, wrong container, or a torn APSB every
/// generation of which fails its checksum -- since every caller treats
/// them the same way: try the next checkpoint, or give up.
fn resolve_apsb_info(
    source: &dyn DataSource,
    container_offset: u64,
    nx: &NxSuperblock,
    oid_to_paddr: &std::collections::HashMap<u64, OidVersions>,
    volume_uuid: &str,
) -> Option<ApfsVolumeInfo> {
    for fs_oid in &nx.fs_oids {
        let Some(versions) = oid_to_paddr.get(fs_oid) else {
            continue;
        };
        let Ok(apsb) =
            read_versioned_object(source, container_offset, nx.block_size, *fs_oid, versions)
        else {
            continue;
        };
        if apsb.get(APFS_MAGIC_OFF..APFS_MAGIC_OFF + 4) != Some(APSB_MAGIC.as_slice()) {
            continue;
        }
        let Ok(uuid) = read_uuid(&apsb, APFS_VOL_UUID_OFF) else {
            continue;
        };
        if uuid != volume_uuid {
            continue;
        }
        let container_bytes = nx.block_count.saturating_mul(nx.block_size as u64);
        return apsb_to_info(
            container_offset,
            nx.block_size,
            container_bytes,
            &apsb,
            uuid,
            Some(nx),
        )
        .ok();
    }
    None
}

fn apsb_to_info(
    container_offset: u64,
    block_size: u32,
    container_bytes: u64,
    apsb: &[u8],
    uuid: String,
    nx: Option<&NxSuperblock>,
) -> Result<ApfsVolumeInfo, ForensicsError> {
    let index = read_u32(apsb, APFS_FS_INDEX_OFF)?;
    let alloc_count = read_u64(apsb, APFS_FS_ALLOC_COUNT_OFF)?;
    let name = read_cstr(apsb, APFS_VOLNAME_OFF, APFS_VOLNAME_LEN);
    let role = read_u16(apsb, APFS_ROLE_OFF)?;
    Ok(ApfsVolumeInfo {
        summary: ApfsVolume {
            index,
            name,
            role,
            uuid,
            used_bytes: alloc_count.saturating_mul(block_size as u64),
        },
        container_offset,
        block_size,
        omap_oid: read_u64(apsb, APFS_OMAP_OID_OFF)?,
        root_tree_oid: read_u64(apsb, APFS_ROOT_TREE_OID_OFF)?,
        fs_flags: read_u64(apsb, APFS_FS_FLAGS_OFF)?,
        container_uuid: nx.map_or([0; 16], |n| n.uuid_raw),
        keylocker: nx.map_or((0, 0), |n| n.keylocker),
        volume_uuid_raw: apsb
            .get(APFS_VOL_UUID_OFF..APFS_VOL_UUID_OFF + 16)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 16]),
        object_count: (0..4).fold(0u64, |n, i| {
            n.saturating_add(read_u64(apsb, APFS_NUM_FILES_OFF + 8 * i).unwrap_or(0))
        }),
        incompatible_features: read_u64(apsb, APFS_INCOMPAT_FEATURES_OFF)?,
        snap_meta_tree_oid: read_u64(apsb, APFS_SNAP_META_TREE_OID_OFF)?,
        fext_tree_oid: read_u64(apsb, APFS_FEXT_TREE_OID_OFF).unwrap_or(0),
        container_bytes,
        superblock: apsb.to_vec(),
        decrypted_on_image: false,
    })
}

/// The volume-mount path's own resolution: tries every known container
/// checkpoint ([`superblock_candidates`], newest first), and for each,
/// every known generation of the volume's own catalog root
/// ([`OidVersions`]/[`read_versioned_object`]), stopping at the first
/// combination that actually produces a readable root node. Returns the
/// working [`ApfsVolumeInfo`] plus the volume's own object map (already
/// built -- [`crate::filesystem::apfs`]'s `CatalogTree` reuses it rather
/// than walking it a second time).
///
/// An encrypted volume, `decrypted` not given, is first read as it is: an image
/// made through the Mac's own decryption holds its blocks in the clear, and its
/// catalog root then passes its checksum -- the volume is returned with
/// [`ApfsVolumeInfo::decrypted_on_image`], read with no key. Otherwise (the root
/// is ciphertext at every checkpoint) it is returned from the first checkpoint
/// where it was found, root unverified, for the caller to unlock and call again
/// with `decrypted`: the same container read through
/// [`keybag::DecryptingSource`], which the root's checksum is then verified
/// against. The volume's object map is plain either way.
pub(crate) fn mount_volume_with_working_root(
    source: &dyn DataSource,
    container_offset: u64,
    volume_uuid: &str,
    decrypted: Option<&dyn DataSource>,
) -> Result<(ApfsVolumeInfo, std::collections::HashMap<u64, OidVersions>), ForensicsError> {
    let candidates = superblock_candidates(source, container_offset)?;
    let tried = candidates.len();
    let mut last_err = None;
    // An encrypted volume whose root is ciphertext: kept from the first
    // checkpoint, returned once no checkpoint showed it in the clear.
    let mut encrypted = None;
    for nx in &candidates {
        let Ok(container_map) = build_oid_map(source, container_offset, nx.block_size, nx.omap_oid)
        else {
            continue;
        };
        let Some(mut info) =
            resolve_apsb_info(source, container_offset, nx, &container_map, volume_uuid)
        else {
            continue;
        };
        let plain_check = info.is_encrypted() && decrypted.is_none();
        if plain_check {
            info.decrypted_on_image = true;
        }
        let vol_map = match build_oid_map(source, container_offset, info.block_size, info.omap_oid)
        {
            Ok(m) => m,
            Err(e) => {
                last_err = Some(e);
                if plain_check {
                    info.decrypted_on_image = false;
                    encrypted.get_or_insert(info);
                }
                continue;
            }
        };
        // `read_versioned_node`, not `read_versioned_object`: a sealed
        // volume's root is a `NOHEADER` node with no Fletcher-64 checksum
        // at all -- checking one made every sealed system volume look
        // unreadable at every checkpoint (the real cause behind the whole
        // "live root unreadable" diagnosis of 2026-09-27).
        let root_readable = vol_map.get(&info.root_tree_oid).is_some_and(|versions| {
            read_versioned_node(
                decrypted.unwrap_or(source),
                container_offset,
                info.block_size,
                info.root_tree_oid,
                versions,
                None,
            )
            .is_ok()
        });
        if root_readable {
            return Ok((info, vol_map));
        }
        if plain_check {
            info.decrypted_on_image = false;
            encrypted.get_or_insert(info);
            continue;
        }
        last_err = Some(apfs_err(format!(
            "checkpoint xid {}: catalog root (oid {}) unreadable",
            nx.xid, info.root_tree_oid
        )));
    }
    if let Some(info) = encrypted {
        return Ok((info, std::collections::HashMap::new()));
    }
    Err(last_err.unwrap_or_else(|| {
        apfs_err(format!(
            "no APFS volume with uuid {volume_uuid} has a readable catalog root in \
             any of {tried} known checkpoint(s)"
        ))
    }))
}

/// True if the 4096-byte block at `offset` in `source` is an APFS container
/// superblock (`NXSB` magic). Cheap probe used by
/// `partition::detect_filesystem` to label an `Apple APFS` partition's
/// detected filesystem.
pub fn looks_like_container(source: &dyn DataSource, offset: u64) -> bool {
    let mut buf = [0u8; 4096];
    match source.read_at(offset, &mut buf) {
        Ok(n) if n >= NX_MAGIC_OFF + 4 => {
            &buf[NX_MAGIC_OFF..NX_MAGIC_OFF + 4] == NX_MAGIC.as_slice()
        }
        _ => false,
    }
}

struct NxSuperblock {
    uuid: String,
    /// The container's UUID as stored, and where its keybag is
    /// (`nx_keylocker`: first block, block count) -- what an encrypted
    /// volume is unlocked from ([`keybag`]).
    uuid_raw: [u8; 16],
    keylocker: (u64, u64),
    /// This checkpoint's own transaction id -- what [`ranked_checkpoints`]
    /// sorts by, and what [`mount_volume_with_working_root`] names in its
    /// error when every checkpoint's catalog root turns out unreadable.
    xid: u64,
    block_size: u32,
    block_count: u64,
    omap_oid: u64,
    fs_oids: Vec<u64>,
}

/// Reads container block 0, validated (`NXSB` magic, plausible block size,
/// its own Fletcher-64) -- the one read that must succeed before anything
/// else here means anything, since it's what gives every later block read
/// its `block_size`. Callers then either use it directly (it's a valid,
/// if possibly stale, checkpoint on its own) or rank it against the
/// checkpoint descriptor ring for a newer one.
fn read_container_head(
    source: &dyn DataSource,
    container_offset: u64,
) -> Result<(u32, Vec<u8>), ForensicsError> {
    let head = source
        .read_range(container_offset..container_offset + DEFAULT_BLOCK_SIZE)
        .map_err(io_err)?;
    if head.len() < NX_MAGIC_OFF + 4 || &head[NX_MAGIC_OFF..NX_MAGIC_OFF + 4] != NX_MAGIC.as_slice()
    {
        return Err(apfs_err("no NXSB magic at container start"));
    }
    let block_size = read_u32(&head, NX_BLOCK_SIZE_OFF)?;
    if block_size < 512 || block_size as usize > MAX_BLOCK_SIZE || !block_size.is_power_of_two() {
        return Err(apfs_err(format!("implausible block size {block_size}")));
    }
    let block0 = read_block(source, container_offset, 0, block_size)?;
    check_fletcher(&block0)?;
    Ok((block_size, block0))
}

fn parse_nx_superblock(block: &[u8], block_size: u32) -> Result<NxSuperblock, ForensicsError> {
    let fs_oids = (0..NX_MAX_FILE_SYSTEMS)
        .filter_map(|i| read_u64(block, NX_FS_OID_OFF + i * 8).ok())
        .filter(|&oid| oid != 0)
        .collect();
    Ok(NxSuperblock {
        uuid: read_uuid(block, NX_UUID_OFF)?,
        uuid_raw: block
            .get(NX_UUID_OFF..NX_UUID_OFF + 16)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 16]),
        keylocker: (
            read_u64(block, NX_KEYLOCKER_OFF).unwrap_or(0),
            read_u64(block, NX_KEYLOCKER_OFF + 8).unwrap_or(0),
        ),
        xid: read_u64(block, O_XID_OFF)?,
        block_size,
        block_count: read_u64(block, NX_BLOCK_COUNT_OFF)?,
        omap_oid: read_u64(block, NX_OMAP_OID_OFF)?,
        fs_oids,
    })
}

/// Reads the container superblock: block 0 first (for `block_size` and the
/// checkpoint-ring location), then the newest valid `NXSB` in the
/// checkpoint descriptor ring — block 0 can be stale. The cheap, single-
/// checkpoint path used by enumeration/info ([`read_container`],
/// [`read_volume`]); [`mount_volume_with_working_root`] uses
/// [`superblock_candidates`] instead, since browsing a volume needs more
/// than just the newest checkpoint to be *valid* -- it needs its catalog
/// root to be *reachable*, see that function's own doc comment.
fn read_superblock(
    source: &dyn DataSource,
    container_offset: u64,
) -> Result<NxSuperblock, ForensicsError> {
    let (block_size, block0) = read_container_head(source, container_offset)?;
    let ranked = ranked_checkpoints(source, container_offset, block_size, &block0)?;
    match ranked.first() {
        Some(newest) => parse_nx_superblock(newest, block_size),
        None => parse_nx_superblock(&block0, block_size),
    }
}

/// Every valid `NXSB` in the checkpoint descriptor ring, newest (`o_xid`)
/// first. Empty if the ring can't be walked — a negative `nx_xp_desc_base`
/// (tree-described ring) or nothing valid found — in which case the caller
/// falls back to block 0.
fn ranked_checkpoints(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    block0: &[u8],
) -> Result<Vec<Vec<u8>>, ForensicsError> {
    let desc_base = read_i64(block0, NX_XP_DESC_BASE_OFF)?;
    let desc_blocks = read_u32(block0, NX_XP_DESC_BLOCKS_OFF)? & 0x7fff_ffff;
    if desc_base <= 0 || desc_blocks == 0 || desc_blocks > 0x10000 {
        return Ok(Vec::new());
    }
    let base = desc_base as u64;
    let mut found: Vec<(u64, Vec<u8>)> = Vec::new();
    for i in 0..desc_blocks as u64 {
        let Ok(block) = read_block(source, container_offset, base + i, block_size) else {
            continue;
        };
        let is_nxsb = block.get(NX_MAGIC_OFF..NX_MAGIC_OFF + 4) == Some(NX_MAGIC.as_slice())
            && read_u32(&block, O_TYPE_OFF)
                .is_ok_and(|t| t & OBJECT_TYPE_MASK == OBJECT_TYPE_NX_SUPERBLOCK);
        if !is_nxsb || check_fletcher(&block).is_err() {
            continue;
        }
        let xid = read_u64(&block, O_XID_OFF)?;
        found.push((xid, block));
    }
    found.sort_by_key(|(xid, _)| std::cmp::Reverse(*xid));
    Ok(found.into_iter().map(|(_, b)| b).collect())
}

/// Every checkpoint this container's descriptor ring still holds, newest
/// first, parsed and ready to try -- block 0 always included last as the
/// ultimate fallback (skipped if it's the same generation as the newest
/// ranked one, the common case). Used only by
/// [`mount_volume_with_working_root`]: unlike [`read_superblock`]'s single
/// "newest checkpoint" guarantee, actually *browsing* a volume means
/// dereferencing its catalog root through two more object-map hops
/// (container omap → volume APSB → volume omap → root), and a live
/// acquisition of a mounted system can leave the container's very latest
/// transaction incomplete as a whole -- not just one object within it (see
/// [`OidVersions`]'s doc comment for the narrower, single-object version of
/// this same problem; both fallbacks are tried, this one first since it's
/// the outer layer). Real macOS itself falls back through checkpoint
/// history the same way after an unclean shutdown; this mirrors that.
/// Upper bound on how many checkpoints [`mount_volume_with_working_root`]
/// will actually try. Each candidate costs a full container- and volume-
/// object-map walk (~1s on a real, heavily-used system volume, per this
/// module's own testing) -- trying the *whole* descriptor ring (real
/// containers commonly keep several hundred entries) turned a fast failure
/// into a multi-minute hang the very first time this ran against a real
/// volume whose root it couldn't read (caught live, 2026-09-27: ~47s to
/// fail on a 269-checkpoint ring -- a sealed volume, whose headerless root
/// this module didn't know how to validate yet, see [`check_node`]). A torn write is a recent event, so the most recent
/// checkpoints are also the most likely to help; anything older is far
/// more likely to be redundant than to be the one that saves the mount.
const MAX_CHECKPOINT_CANDIDATES: usize = 8;

fn superblock_candidates(
    source: &dyn DataSource,
    container_offset: u64,
) -> Result<Vec<NxSuperblock>, ForensicsError> {
    let (block_size, block0) = read_container_head(source, container_offset)?;
    let ranked = ranked_checkpoints(source, container_offset, block_size, &block0)?;
    let mut candidates: Vec<NxSuperblock> = ranked
        .iter()
        .take(MAX_CHECKPOINT_CANDIDATES)
        .filter_map(|b| parse_nx_superblock(b, block_size).ok())
        .collect();
    if let Ok(nx0) = parse_nx_superblock(&block0, block_size) {
        if candidates
            .first()
            .is_none_or(|newest| newest.xid != nx0.xid)
        {
            candidates.push(nx0);
        }
    }
    if candidates.is_empty() {
        return Err(apfs_err("no valid NXSB checkpoint found"));
    }
    Ok(candidates)
}

/// Every on-disk generation of one object-map entry, **newest (highest
/// `xid`) first** -- deliberately not collapsed to just the newest. A live
/// acquisition of a mounted volume can capture an object map update (a
/// bumped `xid` for some oid) whose *referenced block* was not itself
/// durably on disk yet — a torn write, not corruption: the previous
/// generation's block is still exactly where it was, untouched (APFS never
/// overwrites in place). [`read_versioned_object`] is what falls back to
/// it. Almost always one entry long; more for an oid a local snapshot still
/// needs an older generation of -- `catalog::open_snapshot` keeps only the
/// generations at or before the snapshot's own `xid`.
pub(crate) type OidVersions = Vec<(u64, u64)>;

/// Inserts `(xid, paddr)` into `oid`'s version list, newest-first —
/// `partition_point` rather than trusting leaf traversal order to already
/// be ascending, so this is correct regardless of how `collect_omap` is
/// ever called.
fn record_omap_entry(
    out: &mut std::collections::HashMap<u64, OidVersions>,
    oid: u64,
    xid: u64,
    paddr: u64,
) {
    let versions = out.entry(oid).or_default();
    let pos = versions.partition_point(|&(x, _)| x > xid);
    versions.insert(pos, (xid, paddr));
}

/// Reads and validates whichever of `oid`'s known generations
/// ([`OidVersions`], newest first) is actually intact, falling back to an
/// older one when a newer generation's block fails its Fletcher-64 check
/// (see [`OidVersions`]'s own doc comment on why that's an expected,
/// recoverable case rather than fatal corruption). `Err` only once every
/// known generation has been tried and failed, or `versions` is empty.
pub(crate) fn read_versioned_object(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    oid: u64,
    versions: &[(u64, u64)],
) -> Result<Vec<u8>, ForensicsError> {
    let mut last_err = apfs_err(format!("oid {oid} not in object map"));
    let mut tried = 0usize;
    for &(_, paddr) in versions {
        tried += 1;
        let block = match read_block(source, container_offset, paddr, block_size) {
            Ok(b) => b,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        match check_fletcher(&block) {
            Ok(()) => return Ok(block),
            Err(_) => {
                last_err = apfs_err(format!(
                    "oid {oid}: {tried} known generation(s) all fail their Fletcher-64 \
                     checksum -- this object's data was not captured intact by this \
                     acquisition (a live/inconsistent image, or free space the imaging \
                     tool mistakenly skipped while this object was still in use)"
                ));
            }
        }
    }
    Err(last_err)
}

/// A B-tree node's own integrity check: its Fletcher-64 checksum, or --
/// for a sealed volume's `NOHEADER` node, which has none -- an all-zero
/// object header plus the `NOHEADER` flag itself. Such a node's real
/// integrity check is the SHA-256 its parent records for it
/// ([`read_versioned_node`]'s `expected_hash`).
pub(crate) fn check_node(block: &[u8]) -> Result<(), ForensicsError> {
    check_fletcher(block).or_else(|e| {
        let noheader = read_u16(block, BTN_FLAGS_OFF).is_ok_and(|f| f & BTREE_NODE_NOHEADER != 0);
        if noheader
            && block
                .get(..OBJ_PHYS_SIZE)
                .is_some_and(|h| h.iter().all(|&b| b == 0))
        {
            Ok(())
        } else {
            Err(e)
        }
    })
}

/// [`read_versioned_object`] for a B-tree node ([`check_node`] instead of a
/// bare Fletcher-64 check). With `expected_hash` (a hashed parent's record
/// of this child, see [`BTREE_NODE_HASHED`]), the generation whose SHA-256
/// matches wins: that's the exact node the parent was built from. Caught
/// live (2026-09-27) on a real system volume modified after it was sealed:
/// a leaf's *newest* generation no longer matched the hash its (unchanged)
/// parent recorded, while an older one did. No generation matching falls
/// back to the newest structurally valid one rather than failing -- a
/// hash is a strong preference, not the only way to read the volume.
pub(crate) fn read_versioned_node(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    oid: u64,
    versions: &[(u64, u64)],
    expected_hash: Option<&[u8]>,
) -> Result<Vec<u8>, ForensicsError> {
    use sha2::Digest;
    let mut fallback = None;
    let mut last_err = apfs_err(format!("oid {oid} not in object map"));
    for &(_, paddr) in versions {
        let block = match read_block(source, container_offset, paddr, block_size) {
            Ok(b) => b,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if let Some(hash) = expected_hash {
            if sha2::Sha256::digest(&block).as_slice() == hash {
                return Ok(block);
            }
        }
        match check_node(&block) {
            Ok(()) if expected_hash.is_none() => return Ok(block),
            Ok(()) => {
                fallback.get_or_insert(block);
            }
            Err(e) => last_err = e,
        }
    }
    fallback.ok_or_else(|| {
        apfs_err(format!(
            "oid {oid}: no known generation of this B-tree node is intact ({last_err})"
        ))
    })
}

/// Reads the physical `omap_phys_t` header at `omap_addr` and walks its
/// whole tree, returning every oid's known generations
/// ([`OidVersions`]) -- the shared first step of resolving *anything*
/// through an object map, container- or volume-level alike.
pub(crate) fn build_oid_map(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    omap_addr: u64,
) -> Result<std::collections::HashMap<u64, OidVersions>, ForensicsError> {
    let omap = read_block(source, container_offset, omap_addr, block_size)?;
    check_fletcher(&omap)?;
    let tree_oid = read_u64(&omap, OM_TREE_OID_OFF)?;
    let mut out = std::collections::HashMap::new();
    collect_omap(source, container_offset, block_size, tree_oid, &mut out, 0)?;
    Ok(out)
}

/// Recursively walks a container object-map B-tree (physical, fixed
/// KV size), collecting every leaf `oid -> `[`OidVersions`].
fn collect_omap(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    node_addr: u64,
    out: &mut std::collections::HashMap<u64, OidVersions>,
    depth: u32,
) -> Result<(), ForensicsError> {
    if depth > 16 {
        return Err(apfs_err("object map B-tree too deep"));
    }
    let node = read_block(source, container_offset, node_addr, block_size)?;
    check_fletcher(&node)?;

    let flags = read_u16(&node, BTN_FLAGS_OFF)?;
    let level = read_u16(&node, BTN_LEVEL_OFF)?;
    let nkeys = read_u32(&node, BTN_NKEYS_OFF)? as usize;
    if flags & BTREE_NODE_FIXED_KV_SIZE == 0 {
        return Err(apfs_err("object map B-tree node is not fixed-KV"));
    }
    let is_root = flags & BTREE_NODE_ROOT != 0;
    let is_leaf = level == 0;

    let ts_off = read_u16(&node, BTN_TABLE_SPACE_OFF)? as usize;
    let ts_len = read_u16(&node, BTN_TABLE_SPACE_OFF + 2)? as usize;
    let toc = BTN_DATA_OFF + ts_off;
    let keys_area = BTN_DATA_OFF + ts_off + ts_len;
    let val_end = node
        .len()
        .checked_sub(if is_root { BTREE_INFO_SIZE } else { 0 })
        .ok_or_else(|| apfs_err("B-tree node too small"))?;
    let val_size = if is_leaf { OMAP_VAL_SIZE } else { 8 };

    for i in 0..nkeys {
        // kvoff_t { k: u16, v: u16 } — offsets from the key area / value end.
        let k = read_u16(&node, toc + i * 4)? as usize;
        let v = read_u16(&node, toc + i * 4 + 2)? as usize;
        let key = node
            .get(keys_area + k..keys_area + k + OMAP_KEY_SIZE)
            .ok_or_else(|| apfs_err("B-tree key out of bounds"))?;
        let oid = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let xid = u64::from_le_bytes(key[8..16].try_into().unwrap());
        let vstart = val_end
            .checked_sub(v)
            .ok_or_else(|| apfs_err("B-tree value offset underflow"))?;
        let val = node
            .get(vstart..vstart + val_size)
            .ok_or_else(|| apfs_err("B-tree value out of bounds"))?;

        if is_leaf {
            // Leaves within one object map are ordered by (oid, xid), so a
            // plain overwrite keeps the newest mapping for a repeated oid.
            let _ = xid;
            let paddr = u64::from_le_bytes(val[8..16].try_into().unwrap());
            record_omap_entry(out, oid, xid, paddr);
        } else {
            let child = u64::from_le_bytes(val[0..8].try_into().unwrap());
            collect_omap(source, container_offset, block_size, child, out, depth + 1)?;
        }
    }
    Ok(())
}

fn read_block(
    source: &dyn DataSource,
    container_offset: u64,
    block_addr: u64,
    block_size: u32,
) -> Result<Vec<u8>, ForensicsError> {
    let start = container_offset
        .checked_add(
            block_addr
                .checked_mul(block_size as u64)
                .ok_or_else(|| apfs_err("block address overflow"))?,
        )
        .ok_or_else(|| apfs_err("block offset overflow"))?;
    let block = source
        .read_range(start..start + block_size as u64)
        .map_err(io_err)?;
    if block.len() != block_size as usize {
        return Err(apfs_err("short read for APFS block"));
    }
    Ok(block)
}

/// APFS Fletcher-64 over an object: checksum stored in the first 8 bytes,
/// computed over everything after it. Modulus is 2^32 - 1.
fn fletcher64(after_cksum: &[u8]) -> u64 {
    const MOD: u64 = 0xffff_ffff;
    let mut lo: u64 = 0;
    let mut hi: u64 = 0;
    for chunk in after_cksum.chunks_exact(4) {
        lo = (lo + u32::from_le_bytes(chunk.try_into().unwrap()) as u64) % MOD;
        hi = (hi + lo) % MOD;
    }
    let c1 = MOD - ((lo + hi) % MOD);
    let c2 = MOD - ((lo + c1) % MOD);
    (c2 << 32) | c1
}

pub(crate) fn check_fletcher(block: &[u8]) -> Result<(), ForensicsError> {
    if block.len() < 8 || !block.len().is_multiple_of(4) {
        return Err(apfs_err("object not 4-byte aligned"));
    }
    let stored = u64::from_le_bytes(block[O_CKSUM_OFF..O_CKSUM_OFF + 8].try_into().unwrap());
    if fletcher64(&block[8..]) != stored {
        return Err(apfs_err("Fletcher-64 checksum mismatch"));
    }
    Ok(())
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, ForensicsError> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| apfs_err("truncated u16 field"))
}
fn read_u32(b: &[u8], off: usize) -> Result<u32, ForensicsError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| apfs_err("truncated u32 field"))
}
fn read_u64(b: &[u8], off: usize) -> Result<u64, ForensicsError> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| apfs_err("truncated u64 field"))
}
fn read_i64(b: &[u8], off: usize) -> Result<i64, ForensicsError> {
    read_u64(b, off).map(|v| v as i64)
}

fn read_cstr(b: &[u8], off: usize, max: usize) -> String {
    let slice = b.get(off..off + max).unwrap_or(&[]);
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

/// APFS stores UUIDs big-endian in mixed groups, same as a printed UUID.
fn read_uuid(b: &[u8], off: usize) -> Result<String, ForensicsError> {
    let u = b
        .get(off..off + 16)
        .ok_or_else(|| apfs_err("truncated UUID field"))?;
    Ok(format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    ))
}

fn apfs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::Apfs(msg.into())
}
fn io_err(e: std::io::Error) -> ForensicsError {
    ForensicsError::Apfs(format!("read error: {e}"))
}

/// An APFS volume as a mountable `DataSource` (Phase 6 §24 -- what makes it
/// browsable at all, unlike the purely informational enumeration above).
/// **`read_at` is deliberately non-functional**: a volume has no
/// contiguous byte range of its own (space is shared across the container,
/// and every object/extent needs object-map/catalog resolution) -- this
/// exists only so [`crate::filesystem::apfs::ApfsParser`] has something to
/// `detect`/`mount` (via [`crate::datasource::downcast_source`]), never to
/// be read directly. Content is reached exclusively through the mounted
/// `FileSystem`, same convention `ApfsVolume`'s own doc comment describes.
pub struct ApfsVolumeSource {
    parent: Arc<dyn DataSource>,
    container_offset: u64,
    volume_uuid: String,
    /// `Some(xid)` for one local snapshot of the volume (its own
    /// transaction id) rather than the volume's live state --
    /// `filesystem::apfs::ApfsParser::mount` branches on this, calling
    /// `catalog::open_snapshot` instead of `mount_volume_with_working_root`.
    /// See [`Self::new_snapshot`]'s own doc comment for why this matters.
    snapshot_xid: Option<u64>,
    metadata: SourceMetadata,
}

impl ApfsVolumeSource {
    /// Re-reads and resolves `volume_uuid`'s own info fresh from `parent` --
    /// same rationale as `vss::VssSnapshotSource::new`: cheap enough (a
    /// handful of block reads) that there's no reason to cache this across
    /// calls, matching `mount_volume` being remounted on every command too.
    pub fn new(
        parent: Arc<dyn DataSource>,
        container_offset: u64,
        volume_uuid: &str,
        display_name: String,
    ) -> Result<Self, ForensicsError> {
        let info = read_volume(parent.as_ref(), container_offset, volume_uuid)?;
        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::ApfsVolume,
            origin_path: None,
            size: info.summary.used_bytes,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Ok(Self {
            parent,
            container_offset,
            volume_uuid: volume_uuid.to_string(),
            snapshot_xid: None,
            metadata,
        })
    }

    /// Same as [`Self::new`], but for one local snapshot of the volume
    /// (`xid`, its own transaction id) rather than its live state -- e.g.
    /// the sealed `com.apple.os.update-...` snapshot every Big Sur+ system
    /// volume carries (the exact state macOS boots from). `size`/other metadata here
    /// still comes from the *live* superblock (cheap, and close enough for
    /// display before mounting); the real content is resolved lazily by
    /// `catalog::open_snapshot` at mount time.
    pub fn new_snapshot(
        parent: Arc<dyn DataSource>,
        container_offset: u64,
        volume_uuid: &str,
        xid: u64,
        display_name: String,
    ) -> Result<Self, ForensicsError> {
        let info = read_volume(parent.as_ref(), container_offset, volume_uuid)?;
        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::ApfsSnapshot,
            origin_path: None,
            size: info.summary.used_bytes,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Ok(Self {
            parent,
            container_offset,
            volume_uuid: volume_uuid.to_string(),
            snapshot_xid: Some(xid),
            metadata,
        })
    }

    pub fn snapshot_xid(&self) -> Option<u64> {
        self.snapshot_xid
    }

    pub fn parent(&self) -> &Arc<dyn DataSource> {
        &self.parent
    }
    pub fn container_offset(&self) -> u64 {
        self.container_offset
    }
    pub fn volume_uuid(&self) -> &str {
        &self.volume_uuid
    }
}

impl DataSource for ApfsVolumeSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "an APFS volume has no linear byte range of its own -- browse it through the mounted filesystem instead",
        ))
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

#[cfg(test)]
mod tests;
