//! Classic HFS ("Mac OS Standard", 1985-1998) -- read-only, hand-rolled like
//! every other native filesystem module here, following the `hfsplus/`
//! model closely (this format is its direct ancestor: same B*-tree engine,
//! same reserved CNIDs, same Finder-flag/OSType ABI, same Mac epoch). Byte
//! layout verified against `libyal/libfshfs`'s own format documentation --
//! the reference `TODO.md` already named when this was deferred -- not
//! paraphrased from memory alone.
//!
//! **Deliberately a separate module, not a generalization of `hfsplus/`**,
//! even though the two share real structure: classic HFS's B-tree key
//! length is a **1-byte** field (`hfsplus`'s is 2 bytes), its extent
//! descriptors are **4 bytes** (`{startBlock: u16, blockCount: u16}`, 3
//! inline per fork) against HFS+'s 8-byte/8-inline ones, its catalog
//! records are entirely different structs (no Unix BSD permissions block,
//! no Unicode names, no attributes B-tree at all), and its record *type*
//! constants are shifted (`0x0100`/`0x0200`/`0x0300`/`0x0400`, not
//! `hfsplus`'s plain `1`/`2`/`3`/`4`). Parameterizing `hfsplus`'s own
//! B-tree walk over that key-width difference was considered and rejected:
//! it would touch an already real-volume-verified module's internals for
//! the sake of a format with a real practical footprint several orders of
//! magnitude smaller (`TODO.md`'s own "reporté" note) -- not worth the
//! regression risk. What *is* reused directly (identical Apple ABI, not
//! just similar): `hfsplus::{hfs_datetime, finder_flag_names,
//! format_ostype}` and `resource_fork::mac_roman` (classic HFS names are
//! single-byte Mac OS Roman text, never UTF-16).
//!
//! **Dates are local time, not UTC** (`FsInfo::time_basis` /
//! `FsCreated::basis` are both [`TimeBasis::Local`]) -- confirmed by
//! libfshfs's own spec text ("In HFS date and time values are stored using
//! the local time"), unlike HFS+'s documented switch to UTC. The epoch
//! shift itself (`hfs_datetime`) is identical either way -- it does no
//! timezone math of its own, so reusing it verbatim is correct; only the
//! *label* the UI puts on the result differs, exactly the mechanism
//! `filesystem::TimeBasis` exists for.
//!
//! **A wrapped HFS+ volume is detected and delegated, not misread as
//! classic HFS.** System 7.5.x-Mac OS 9 shipped a small HFS "wrapper"
//! volume around an HFS+ one for backward compatibility (common on real
//! Mac OS install/hybrid CDs) -- the MDB's own `drEmbedSigWord`
//! (`"H+"`/`"HX"`) names it, and its byte range is computed from the
//! wrapper's own `drAlBlSt`/`drAlBlkSiz` plus the embedded extent
//! descriptor. [`HfsParser::mount`] checks this before doing any catalog
//! work of its own and, when present, hands the computed sub-range
//! straight to [`super::hfsplus::HfsPlusParser`] via `PartitionViewSource`
//! -- the common real-world case needs no classic-HFS catalog parsing at
//! all.
//!
//! **No deleted-file recovery in this pass** (`scan_unreachable` stays the
//! trait's no-op default): classic HFS deletion removes the catalog key
//! and thread record outright, the same architectural shape as HFS+/NTFS
//! (unlike FAT's in-place `0xE5` marker), so recovering it would need a
//! whole-catalog-leaf sweep for orphaned records -- deferred for the same
//! reason the format itself was (`TODO.md`: real occurrence is already
//! rare; a deleted file inside one, rarer still). Documented here rather
//! than silently absent.

use std::io;
use std::sync::Arc;

use super::container::{StaticContainer, StaticEntry};
use super::resource_fork::mac_roman;

/// A catalog/volume name, decoded via [`mac_roman`] with any raw `/` swapped
/// for `:` -- exactly the swap the real classic Finder itself performs (`/`
/// is legal in an on-disk HFS name -- the Finder simply never let a user
/// type one, since it displays `:` there instead -- while this project's own
/// path system, like every later Apple filesystem, reserves `/` as its own
/// separator). Verified live, 2026-09-29, against a real file whose catalog
/// name is literally "DCA-RFT/MacWrite" (written by some non-Finder tool):
/// without this swap its path silently split into two segments. Never
/// applied to free text (a Finder comment, module doc on `scan_comment_tree`)
/// -- only to names that become path segments.
fn hfs_name(bytes: &[u8]) -> String {
    mac_roman(bytes).replace('/', ":")
}
use super::{
    hfsplus, path_segments, ChildInfo, ChildKind, DirEntry, FileSystem, FileSystemParser,
    FsCreated, FsInfo, FsProperty, MetadataField, NameCompare, RunFileSource, TimeBasis,
};
use crate::datasource::partition_view::PartitionViewSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

#[cfg(test)]
mod tests;

// --- Master Directory Block (162 bytes at byte offset 1024) ---------------
const MDB_OFFSET: u64 = 1024;
const MDB_SIZE: usize = 162;
const MDB_SIGNATURE: usize = 0;
const MDB_CREATE_DATE: usize = 2;
const MDB_MODIFY_DATE: usize = 6;
const MDB_ATTRIBUTES: usize = 10;
const MDB_ALLOC_BLOCK_COUNT: usize = 18;
const MDB_ALLOC_BLOCK_SIZE: usize = 20;
const MDB_ALLOC_BLOCK_START: usize = 28; // in 512-byte units
const MDB_NEXT_CNID: usize = 30;
const MDB_FREE_BLOCKS: usize = 34;
const MDB_VOLUME_NAME: usize = 36; // Pascal string: 1 length byte + up to 27
const MDB_VOLUME_NAME_MAX: usize = 27;
const MDB_BACKUP_DATE: usize = 64;
const MDB_WRITE_COUNT: usize = 70;
const MDB_FILE_COUNT: usize = 84;
const MDB_DIR_COUNT: usize = 88;
const MDB_EMBED_SIG: usize = 124;
const MDB_EMBED_EXTENT: usize = 126; // {startBlock: u16, blockCount: u16}
const MDB_EXTENTS_FILE_SIZE: usize = 130;
const MDB_EXTENTS_EXTENTS: usize = 134; // 3x4 bytes
const MDB_CATALOG_FILE_SIZE: usize = 146;
const MDB_CATALOG_EXTENTS: usize = 150; // 3x4 bytes

const SIGNATURE: u16 = 0x4244; // "BD"
const SIG_HFSPLUS: u16 = 0x482B; // "H+"
const SIG_HFSX: u16 = 0x4858; // "HX"

/// `drAtrb` bits (libfshfs).
const ATTR_UNMOUNTED: u16 = 0x0100;
const ATTR_BOOT_INCONSISTENT: u16 = 0x0800;
const ATTR_SOFTWARE_LOCK: u16 = 0x8000;

// --- Extent descriptor (4 bytes: startBlock u16, blockCount u16) ----------
const ED_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, Default)]
struct ForkData {
    logical_size: u64,
    /// Total allocation blocks the fork occupies -- classic HFS's own
    /// catalog record doesn't carry this directly (module doc on
    /// `CatalogFile`), so it's derived from `logical_size` and the
    /// volume's block size wherever it's needed (physical/allocated size).
    extents: [(u16, u16); 3],
}

fn parse_extent(b: &[u8]) -> (u16, u16) {
    (u16be(b, 0), u16be(b, 2))
}

fn parse_extents3(b: &[u8]) -> [(u16, u16); 3] {
    std::array::from_fn(|i| parse_extent(&b[i * ED_SIZE..i * ED_SIZE + ED_SIZE]))
}

/// Runs (byte offset, byte length) for a fork's own 3 inline extents --
/// always relative to `drAlBlSt` (the volume's own first allocation block,
/// in 512-byte units), converted to allocation-block units via
/// `alloc_block_size`, same convention module-wide.
fn inline_runs(
    extents: &[(u16, u16); 3],
    alloc_start: u64,
    alloc_block_size: u64,
) -> Vec<(u64, u64)> {
    extents
        .iter()
        .filter(|&&(_, count)| count > 0)
        .map(|&(start, count)| {
            let byte_start = alloc_start * 512 + start as u64 * alloc_block_size;
            (byte_start, count as u64 * alloc_block_size)
        })
        .collect()
}

struct VolumeHeader {
    create_date: u32,
    modify_date: u32,
    backup_date: u32,
    attributes: u16,
    alloc_block_size: u32,
    alloc_block_start: u64, // in 512-byte units
    total_alloc_blocks: u32,
    free_blocks: u16,
    next_cnid: u32,
    write_count: u32,
    file_count: u32,
    dir_count: u32,
    volume_name: String,
    extents_file: ForkData,
    catalog_file: ForkData,
    /// `(embedded signature, extent within this volume's own allocation
    /// blocks)` when this MDB is really a wrapper around an HFS+ volume --
    /// module doc.
    embedded: Option<(u16, (u16, u16))>,
}

fn parse_volume_header(
    source: &dyn DataSource,
    start: u64,
) -> Result<VolumeHeader, ForensicsError> {
    let raw = source
        .read_range(start + MDB_OFFSET..start + MDB_OFFSET + MDB_SIZE as u64)
        .map_err(io_err)?;
    if raw.len() < MDB_SIZE {
        return Err(fs_err("HFS volume header too short"));
    }
    if u16be(&raw, MDB_SIGNATURE) != SIGNATURE {
        return Err(fs_err("not an HFS (Mac OS Standard) volume"));
    }
    let alloc_block_size = u32be(&raw, MDB_ALLOC_BLOCK_SIZE);
    if alloc_block_size == 0 || !alloc_block_size.is_multiple_of(512) {
        return Err(fs_err("implausible HFS allocation block size"));
    }
    let name_len = (raw[MDB_VOLUME_NAME] as usize).min(MDB_VOLUME_NAME_MAX);
    let volume_name = hfs_name(&raw[MDB_VOLUME_NAME + 1..MDB_VOLUME_NAME + 1 + name_len]);
    let embed_sig = u16be(&raw, MDB_EMBED_SIG);
    let embedded = (embed_sig == SIG_HFSPLUS || embed_sig == SIG_HFSX).then(|| {
        (
            embed_sig,
            parse_extent(&raw[MDB_EMBED_EXTENT..MDB_EMBED_EXTENT + ED_SIZE]),
        )
    });
    Ok(VolumeHeader {
        create_date: u32be(&raw, MDB_CREATE_DATE),
        modify_date: u32be(&raw, MDB_MODIFY_DATE),
        backup_date: u32be(&raw, MDB_BACKUP_DATE),
        attributes: u16be(&raw, MDB_ATTRIBUTES),
        alloc_block_size,
        alloc_block_start: u16be(&raw, MDB_ALLOC_BLOCK_START) as u64,
        total_alloc_blocks: u16be(&raw, MDB_ALLOC_BLOCK_COUNT) as u32,
        free_blocks: u16be(&raw, MDB_FREE_BLOCKS),
        next_cnid: u32be(&raw, MDB_NEXT_CNID),
        write_count: u32be(&raw, MDB_WRITE_COUNT),
        file_count: u32be(&raw, MDB_FILE_COUNT),
        dir_count: u32be(&raw, MDB_DIR_COUNT),
        volume_name,
        extents_file: ForkData {
            logical_size: u32be(&raw, MDB_EXTENTS_FILE_SIZE) as u64,
            extents: parse_extents3(&raw[MDB_EXTENTS_EXTENTS..MDB_EXTENTS_EXTENTS + 3 * ED_SIZE]),
        },
        catalog_file: ForkData {
            logical_size: u32be(&raw, MDB_CATALOG_FILE_SIZE) as u64,
            extents: parse_extents3(&raw[MDB_CATALOG_EXTENTS..MDB_CATALOG_EXTENTS + 3 * ED_SIZE]),
        },
        embedded,
    })
}

/// `Some("HFS")` if the signature at `start + 1024` matches, cheap enough
/// for `partition::detect_filesystem`'s own boot-sector-less probe (same
/// role as `hfsplus::probe_signature`).
pub fn probe_signature(source: &dyn DataSource, start: u64) -> Option<&'static str> {
    let mut buf = [0u8; 2];
    let n = source.read_at(start + MDB_OFFSET, &mut buf).ok()?;
    if n < 2 || u16::from_be_bytes(buf) != SIGNATURE {
        return None;
    }
    Some("HFS")
}

// --- B-tree node access (own copy -- module doc: not shared with
// `hfsplus`, whose key length field is 2 bytes wide, not 1) -------------

const BT_FLINK: usize = 0;
const BT_KIND: usize = 8;
const BT_NUM_RECORDS: usize = 10;
const BT_DESC_SIZE: usize = 14;
const KIND_LEAF: i8 = -1;
const KIND_INDEX: i8 = 0;
const KIND_HEADER: i8 = 1;
const BTH_ROOT_NODE: usize = BT_DESC_SIZE + 2;
const BTH_NODE_SIZE: usize = BT_DESC_SIZE + 18;
const MAX_BTREE_DEPTH: u32 = 64;
const MAX_LEAF_HOPS: usize = 1 << 20;

#[derive(Debug, Clone, Copy)]
struct BTreeInfo {
    node_size: u32,
    root_node: u32,
}

fn read_btree_header(source: &dyn DataSource) -> Result<BTreeInfo, ForensicsError> {
    const BOOTSTRAP: u64 = 8192;
    let head = source.read_range(0..BOOTSTRAP).map_err(io_err)?;
    if head.len() < BTH_NODE_SIZE + 2 {
        return Err(fs_err("HFS B-tree header node too short"));
    }
    if head[BT_KIND] as i8 != KIND_HEADER {
        return Err(fs_err("HFS B-tree does not start with a header node"));
    }
    let node_size = u16be(&head, BTH_NODE_SIZE) as u32;
    if node_size < 512 || !node_size.is_power_of_two() {
        return Err(fs_err("implausible HFS B-tree node size"));
    }
    Ok(BTreeInfo {
        node_size,
        root_node: u32be(&head, BTH_ROOT_NODE),
    })
}

fn read_node(
    source: &dyn DataSource,
    node_size: u32,
    index: u32,
) -> Result<Vec<u8>, ForensicsError> {
    let off = index as u64 * node_size as u64;
    let buf = source
        .read_range(off..off + node_size as u64)
        .map_err(io_err)?;
    if buf.len() != node_size as usize {
        return Err(fs_err("short read for an HFS B-tree node"));
    }
    Ok(buf)
}

fn record_range(node: &[u8], node_size: u32, i: u16) -> Result<(usize, usize), ForensicsError> {
    let entry = |k: u16| -> Result<usize, ForensicsError> {
        let pos = (node_size as usize)
            .checked_sub(2 * (k as usize + 1))
            .ok_or_else(|| fs_err("HFS B-tree record-offset table underflow"))?;
        Ok(u16be(node, pos) as usize)
    };
    let start = entry(i)?;
    let end = entry(i + 1)?;
    if end < start || end > node.len() || end - start < 1 {
        return Err(fs_err("corrupt HFS B-tree record offsets"));
    }
    Ok((start, end))
}

/// The record's own on-disk key length (a 1-byte field, unlike HFS+'s
/// 2-byte one -- module doc) and the even-aligned offset its data starts
/// at, right after the key.
fn key_len_and_data_start(node: &[u8], key_start: usize) -> Result<(usize, usize), ForensicsError> {
    let key_len = u8_at(node, key_start)? as usize;
    let mut data_off = key_start + 1 + key_len;
    if !data_off.is_multiple_of(2) {
        data_off += 1;
    }
    Ok((key_len, data_off))
}

fn index_child(node: &[u8], key_start: usize) -> Result<u32, ForensicsError> {
    let (_, data_off) = key_len_and_data_start(node, key_start)?;
    node.get(data_off..data_off + 4)
        .map(|s| u32::from_be_bytes(s.try_into().unwrap()))
        .ok_or_else(|| fs_err("truncated HFS B-tree index record"))
}

type KeyOf<'a, K> = dyn Fn(&[u8], usize) -> Result<K, ForensicsError> + 'a;
type KeyMatches<'a> = dyn Fn(&[u8], usize) -> Result<bool, ForensicsError> + 'a;
type RecordVisitor<'a> = dyn FnMut(&[u8], usize, usize) -> Result<(), ForensicsError> + 'a;

/// Same lower-bound descent as `hfsplus::btree_lower_bound` (module doc for
/// the rationale: coarse key, `>=` on an index node picks the run's first
/// child rather than skipping past several index records sharing a key).
fn btree_lower_bound<K: Ord + Copy>(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    target: K,
    key_of: &KeyOf<'_, K>,
) -> Result<(u32, u16), ForensicsError> {
    let mut node_index = tree.root_node;
    for _ in 0..MAX_BTREE_DEPTH {
        let node = read_node(source, tree.node_size, node_index)?;
        let kind = node[BT_KIND] as i8;
        let n = u16be(&node, BT_NUM_RECORDS);
        if n == 0 {
            return Err(fs_err("empty HFS B-tree node"));
        }
        if kind == KIND_LEAF {
            for i in 0..n {
                let (start, _) = record_range(&node, tree.node_size, i)?;
                if key_of(&node, start)? >= target {
                    return Ok((node_index, i));
                }
            }
            return Ok((node_index, n));
        } else if kind == KIND_INDEX {
            let mut chosen: Option<u32> = None;
            for i in 0..n {
                let (start, _) = record_range(&node, tree.node_size, i)?;
                if key_of(&node, start)? >= target {
                    break;
                }
                chosen = Some(index_child(&node, start)?);
            }
            node_index = match chosen {
                Some(c) => c,
                None => {
                    let (start, _) = record_range(&node, tree.node_size, 0)?;
                    index_child(&node, start)?
                }
            };
        } else {
            return Err(fs_err(
                "unexpected node kind while descending an HFS B-tree",
            ));
        }
    }
    Err(fs_err("HFS B-tree descent too deep (cyclic index nodes?)"))
}

fn btree_collect(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    start: (u32, u16),
    still_matches: &KeyMatches<'_>,
    visit: &mut RecordVisitor<'_>,
) -> Result<(), ForensicsError> {
    let (mut node_index, mut record_index) = start;
    // Leaves already walked: a cyclic fLink (corrupt or crafted) is caught
    // on its first repeat, not after `MAX_LEAF_HOPS` nodes' worth of
    // records have piled up in the caller's output.
    let mut visited = std::collections::HashSet::from([node_index]);
    loop {
        let node = read_node(source, tree.node_size, node_index)?;
        let n = u16be(&node, BT_NUM_RECORDS);
        if record_index >= n {
            let flink = u32be(&node, BT_FLINK);
            if flink == 0 {
                return Ok(());
            }
            if !visited.insert(flink) || visited.len() > MAX_LEAF_HOPS {
                return Err(fs_err("HFS leaf chain too long (cyclic fLink?)"));
            }
            node_index = flink;
            record_index = 0;
            continue;
        }
        let (start_off, end_off) = record_range(&node, tree.node_size, record_index)?;
        if !still_matches(&node, start_off)? {
            return Ok(());
        }
        let (_, data_start) = key_len_and_data_start(&node, start_off)?;
        visit(&node[..end_off], start_off, data_start)?;
        record_index += 1;
    }
}

// --- Catalog keys and records -----------------------------------------------

const REC_FOLDER: i16 = 0x0100;
const REC_FILE: i16 = 0x0200;
const REC_FOLDER_THREAD: i16 = 0x0300;
const REC_FILE_THREAD: i16 = 0x0400;

/// `HFSCatalogKey`: keyLength(1)@0, reserved(1)@1, parentID(4)@2,
/// nameLength(1)@6, name@7.
fn catalog_key_parent(node: &[u8], key_start: usize) -> Result<u32, ForensicsError> {
    u32be_at(node, key_start + 2)
}

fn catalog_key_name(node: &[u8], key_start: usize) -> Result<String, ForensicsError> {
    let len = u8_at(node, key_start + 6)? as usize;
    let bytes = node
        .get(key_start + 7..key_start + 7 + len)
        .ok_or_else(|| oob("catalog key name"))?;
    Ok(hfs_name(bytes))
}

/// `HFSCatalogFolder` (70 bytes, right after the key).
#[derive(Debug, Clone)]
struct CatalogFolder {
    folder_id: u32,
    valence: u16,
    create: u32,
    modify: u32,
    backup: u32,
}
const CF_VALENCE: usize = 4;
const CF_FOLDER_ID: usize = 6;
const CF_CREATE: usize = 10;
const CF_MODIFY: usize = 14;
const CF_BACKUP: usize = 18;
const CF_SIZE: usize = 70;

fn parse_catalog_folder(node: &[u8], d: usize) -> Result<CatalogFolder, ForensicsError> {
    if d + CF_SIZE > node.len() {
        return Err(fs_err("truncated HFS folder record"));
    }
    Ok(CatalogFolder {
        folder_id: u32be(node, d + CF_FOLDER_ID),
        valence: u16be(node, d + CF_VALENCE),
        create: u32be(node, d + CF_CREATE),
        modify: u32be(node, d + CF_MODIFY),
        backup: u32be(node, d + CF_BACKUP),
    })
}

/// `HFSCatalogFile` (102 bytes, right after the key). `dataStartBlock`/
/// `rsrcStartBlock` (the format's own single-extent-era leftovers) are
/// never read: `dataExtents[0]`/`rsrcExtents[0]` are the authoritative,
/// always-present equivalent.
#[derive(Debug, Clone)]
struct CatalogFile {
    file_id: u32,
    flags: u8,
    file_type: [u8; 4],
    file_creator: [u8; 4],
    finder_flags: u16,
    data_fork: ForkData,
    resource_fork: ForkData,
    create: u32,
    modify: u32,
    backup: u32,
}
const CFI_FLAGS: usize = 2;
const CFI_USER_INFO: usize = 4;
const CFI_FILE_ID: usize = 20;
const CFI_DATA_LOGICAL_SIZE: usize = 26;
const CFI_RSRC_LOGICAL_SIZE: usize = 36;
const CFI_CREATE: usize = 44;
const CFI_MODIFY: usize = 48;
const CFI_BACKUP: usize = 52;
const CFI_DATA_EXTENTS: usize = 74;
const CFI_RSRC_EXTENTS: usize = 86;
const CFI_SIZE: usize = 102;
const FLAG_LOCKED: u8 = 0x01;

fn parse_catalog_file(node: &[u8], d: usize) -> Result<CatalogFile, ForensicsError> {
    if d + CFI_SIZE > node.len() {
        return Err(fs_err("truncated HFS file record"));
    }
    Ok(CatalogFile {
        file_id: u32be(node, d + CFI_FILE_ID),
        flags: node[d + CFI_FLAGS],
        file_type: node[d + CFI_USER_INFO..d + CFI_USER_INFO + 4]
            .try_into()
            .unwrap(),
        file_creator: node[d + CFI_USER_INFO + 4..d + CFI_USER_INFO + 8]
            .try_into()
            .unwrap(),
        finder_flags: u16be(node, d + CFI_USER_INFO + 8),
        data_fork: ForkData {
            logical_size: u32be(node, d + CFI_DATA_LOGICAL_SIZE) as u64,
            extents: parse_extents3(
                &node[d + CFI_DATA_EXTENTS..d + CFI_DATA_EXTENTS + 3 * ED_SIZE],
            ),
        },
        resource_fork: ForkData {
            logical_size: u32be(node, d + CFI_RSRC_LOGICAL_SIZE) as u64,
            extents: parse_extents3(
                &node[d + CFI_RSRC_EXTENTS..d + CFI_RSRC_EXTENTS + 3 * ED_SIZE],
            ),
        },
        create: u32be(node, d + CFI_CREATE),
        modify: u32be(node, d + CFI_MODIFY),
        backup: u32be(node, d + CFI_BACKUP),
    })
}

/// `HFSCatalogThread` (variable length): recordType(2)@0, reserved(8)@2,
/// parentID(4)@10, nameLength(1)@14, name@15.
fn parse_catalog_thread(node: &[u8], d: usize) -> Option<(u32, String)> {
    let parent = u32be_at(node, d + 10).ok()?;
    let len = *node.get(d + 14)? as usize;
    let name = hfs_name(node.get(d + 15..d + 15 + len)?);
    Some((parent, name))
}

enum CatalogChild {
    Folder { name: String, folder: CatalogFolder },
    File { name: String, file: CatalogFile },
    Thread { true_parent: u32, name: String },
}

fn child_name(c: &CatalogChild) -> Option<&str> {
    match c {
        CatalogChild::Folder { name, .. } | CatalogChild::File { name, .. } => Some(name),
        CatalogChild::Thread { .. } => None,
    }
}

fn catalog_children(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    parent: u32,
) -> Result<Vec<CatalogChild>, ForensicsError> {
    let start = btree_lower_bound(source, tree, parent, &catalog_key_parent)?;
    let mut out = Vec::new();
    btree_collect(
        source,
        tree,
        start,
        &|node, key_start| Ok(catalog_key_parent(node, key_start)? == parent),
        &mut |node, key_start, data_start| {
            let Ok(name) = catalog_key_name(node, key_start) else {
                return Ok(());
            };
            let Ok(rt) = i16be_at(node, data_start) else {
                return Ok(());
            };
            match rt {
                REC_FOLDER => {
                    if let Ok(folder) = parse_catalog_folder(node, data_start) {
                        out.push(CatalogChild::Folder { name, folder });
                    }
                }
                REC_FILE => {
                    if let Ok(file) = parse_catalog_file(node, data_start) {
                        out.push(CatalogChild::File { name, file });
                    }
                }
                REC_FOLDER_THREAD | REC_FILE_THREAD => {
                    if let Some((true_parent, name)) = parse_catalog_thread(node, data_start) {
                        out.push(CatalogChild::Thread { true_parent, name });
                    }
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    Ok(out)
}

fn catalog_children_raw_bytes(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    parent: u32,
) -> Result<Vec<u8>, ForensicsError> {
    let (mut node_index, mut record_index) =
        btree_lower_bound(source, tree, parent, &catalog_key_parent)?;
    let mut out = Vec::new();
    // Leaves already walked: a cyclic fLink (corrupt or crafted) is caught
    // on its first repeat, not after `MAX_LEAF_HOPS` nodes' worth of
    // records have piled up in the caller's output.
    let mut visited = std::collections::HashSet::from([node_index]);
    loop {
        let node = read_node(source, tree.node_size, node_index)?;
        let n = u16be(&node, BT_NUM_RECORDS);
        if record_index >= n {
            let flink = u32be(&node, BT_FLINK);
            if flink == 0 {
                return Ok(out);
            }
            if !visited.insert(flink) || visited.len() > MAX_LEAF_HOPS {
                return Err(fs_err("HFS leaf chain too long (cyclic fLink?)"));
            }
            node_index = flink;
            record_index = 0;
            continue;
        }
        let (start, end) = record_range(&node, tree.node_size, record_index)?;
        if catalog_key_parent(&node, start)? != parent {
            return Ok(out);
        }
        let (_, data_start) = key_len_and_data_start(&node, start)?;
        if let Ok(rt) = i16be_at(&node, data_start) {
            if rt == REC_FOLDER || rt == REC_FILE {
                out.extend_from_slice(&node[start..end]);
            }
        }
        record_index += 1;
    }
}

// --- Extents overflow key (8 bytes: keyLength(1) + forkType(1) +
// fileID(4) + startBlock(2)) -------------------------------------------

const EK_FORK_TYPE: usize = 1;
const EK_FILE_ID: usize = 2;
const EK_START_BLOCK: usize = 6;
const FORK_TYPE_DATA: u8 = 0;
const FORK_TYPE_RESOURCE: u8 = 0xFF;

fn extents_key(node: &[u8], key_start: usize) -> Result<(u32, u8, u16), ForensicsError> {
    let fork_type = u8_at(node, key_start + EK_FORK_TYPE)?;
    let file_id = u32be_at(node, key_start + EK_FILE_ID)?;
    let start_block = u16be_at(node, key_start + EK_START_BLOCK)?;
    Ok((file_id, fork_type, start_block))
}

fn extents_overflow_records(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    file_id: u32,
    fork_type: u8,
) -> Result<Vec<[(u16, u16); 3]>, ForensicsError> {
    let target = (file_id, fork_type, 0u16);
    let start = btree_lower_bound(source, tree, target, &|node, key_start| {
        let (fid, ft, sb) = extents_key(node, key_start)?;
        Ok((fid, ft, sb))
    })?;
    let mut out = Vec::new();
    btree_collect(
        source,
        tree,
        start,
        &|node, key_start| {
            let (fid, ft, _) = extents_key(node, key_start)?;
            Ok(fid == file_id && ft == fork_type)
        },
        &mut |node, _key_start, data_start| {
            // `node` ends with this record: a key length claiming more than
            // the record holds (damaged or crafted) must be an error, not a
            // slice past its end -- same fallible read HFS+ uses here.
            let data = node
                .get(data_start..data_start + 3 * ED_SIZE)
                .ok_or_else(|| fs_err("truncated HFS extents-overflow record"))?;
            out.push(parse_extents3(data));
            Ok(())
        },
    )?;
    Ok(out)
}

fn resolve_fork_runs(
    extents_source: &dyn DataSource,
    extents_tree: &BTreeInfo,
    alloc_start: u64,
    alloc_block_size: u64,
    file_id: u32,
    fork_type: u8,
    fork: &ForkData,
) -> Result<Vec<(u64, u64)>, ForensicsError> {
    let mut runs = inline_runs(&fork.extents, alloc_start, alloc_block_size);
    let inline_blocks: u64 = fork.extents.iter().map(|&(_, c)| c as u64).sum();
    let needed_blocks = (fork.logical_size).div_ceil(alloc_block_size);
    if inline_blocks < needed_blocks {
        for batch in extents_overflow_records(extents_source, extents_tree, file_id, fork_type)? {
            for &(start, count) in &batch {
                if count == 0 {
                    continue;
                }
                let byte_start = alloc_start * 512 + start as u64 * alloc_block_size;
                runs.push((byte_start, count as u64 * alloc_block_size));
            }
        }
    }
    Ok(runs)
}

// --- Reserved CNIDs (same across classic HFS and HFS+, TN1150) -----------
const CNID_ROOT_FOLDER: u32 = 2;
const CNID_CATALOG_FILE: u32 = 4;

// --- The mounted filesystem -------------------------------------------------

pub struct HfsFs {
    source: Arc<dyn DataSource>,
    vh: VolumeHeader,
    catalog_source: Arc<dyn DataSource>,
    catalog_tree: BTreeInfo,
    extents_source: Arc<dyn DataSource>,
    extents_tree: BTreeInfo,
    /// `FXInfo.fdComment`/`DXInfo.frComment` -> its Finder comment text,
    /// resolved once and cached (module doc on `finder_comments`).
    finder_comments: std::sync::OnceLock<std::collections::HashMap<u32, String>>,
}

impl HfsFs {
    fn children(&self, parent: u32) -> Result<Vec<CatalogChild>, ForensicsError> {
        catalog_children(self.catalog_source.as_ref(), &self.catalog_tree, parent)
    }

    fn thread(&self, cnid: u32) -> Result<Option<(u32, String)>, ForensicsError> {
        for c in self.children(cnid)? {
            if let CatalogChild::Thread { true_parent, name } = c {
                return Ok(Some((true_parent, name)));
            }
        }
        Ok(None)
    }

    /// Resolves [`DirEntry::address`] (`hfs:<cnid>`) to its own record, via
    /// its thread record's recorded parent -- same convention as
    /// `hfsplus::record_by_cnid`. Unlike HFS+ (TN1150: guaranteed since Mac
    /// OS 8.1), classic HFS doesn't guarantee every *file* has a thread
    /// record (confirmed live, 2026-09-29, against a real System 7 volume:
    /// a real application had none); when the fast, thread-based lookup
    /// fails, [`Self::find_by_id_scan`] falls back to a full catalog scan
    /// before giving up.
    fn record_by_cnid(&self, cnid: u32) -> Result<CatalogChild, ForensicsError> {
        if let Some((true_parent, _name)) = self.thread(cnid)? {
            if let Some(hit) = self.children(true_parent)?.into_iter().find(|c| match c {
                CatalogChild::Folder { folder, .. } => folder.folder_id == cnid,
                CatalogChild::File { file, .. } => file.file_id == cnid,
                CatalogChild::Thread { .. } => false,
            }) {
                return Ok(hit);
            }
        }
        self.find_by_id_scan(cnid)?
            .ok_or_else(|| fs_err(format!("no such HFS record: cnid {cnid}")))
    }

    /// Whole-catalog fallback for [`Self::record_by_cnid`]: walks every
    /// leaf (same traversal shape as [`scan_comment_tree`]) looking for a
    /// folder/file record whose own id is `cnid`, regardless of which
    /// parent it's filed under -- needed only for the rare real file with
    /// no thread record of its own (module doc there). A read/parse
    /// failure on one node is skipped, not fatal, same §22 tolerance as
    /// every other tree walk here.
    fn find_by_id_scan(&self, cnid: u32) -> Result<Option<CatalogChild>, ForensicsError> {
        let mut stack = vec![self.catalog_tree.root_node];
        let mut seen = std::collections::HashSet::new();
        while let Some(idx) = stack.pop() {
            if !seen.insert(idx) || seen.len() > MAX_LEAF_HOPS {
                break;
            }
            let Ok(node) = read_node(
                self.catalog_source.as_ref(),
                self.catalog_tree.node_size,
                idx,
            ) else {
                continue;
            };
            let kind = node[BT_KIND] as i8;
            let n = u16be(&node, BT_NUM_RECORDS);
            if kind == KIND_INDEX {
                for i in 0..n {
                    let Ok((s, _)) = record_range(&node, self.catalog_tree.node_size, i) else {
                        break;
                    };
                    if let Ok(child) = index_child(&node, s) {
                        stack.push(child);
                    }
                }
            } else if kind == KIND_LEAF {
                for i in 0..n {
                    let Ok((s, _)) = record_range(&node, self.catalog_tree.node_size, i) else {
                        break;
                    };
                    let Ok(name) = catalog_key_name(&node, s) else {
                        continue;
                    };
                    let Ok((_, data_start)) = key_len_and_data_start(&node, s) else {
                        continue;
                    };
                    match i16be_at(&node, data_start) {
                        Ok(REC_FOLDER) => {
                            if let Ok(folder) = parse_catalog_folder(&node, data_start) {
                                if folder.folder_id == cnid {
                                    return Ok(Some(CatalogChild::Folder { name, folder }));
                                }
                            }
                        }
                        Ok(REC_FILE) => {
                            if let Ok(file) = parse_catalog_file(&node, data_start) {
                                if file.file_id == cnid {
                                    return Ok(Some(CatalogChild::File { name, file }));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(None)
    }

    fn resolve_dir(&self, segments: &[&str]) -> Result<u32, ForensicsError> {
        let cmp = self.name_compare();
        let mut cur = CNID_ROOT_FOLDER;
        for seg in segments {
            let hit = self.children(cur)?.into_iter().find_map(|c| match c {
                CatalogChild::Folder { name, folder } if cmp.eq(&name, seg) => {
                    Some(folder.folder_id)
                }
                _ => None,
            });
            cur = hit.ok_or_else(|| fs_err(format!("no such directory: {seg}")))?;
        }
        Ok(cur)
    }

    fn find_child(&self, segments: &[&str]) -> Result<CatalogChild, ForensicsError> {
        let (want_name, parent_segs) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let parent = self.resolve_dir(parent_segs)?;
        let cmp = self.name_compare();
        self.children(parent)?
            .into_iter()
            .find(|c| child_name(c).is_some_and(|n| cmp.eq(n, want_name)))
            .ok_or_else(|| fs_err(format!("no such entry: {want_name}")))
    }

    fn fork_runs(
        &self,
        file_id: u32,
        fork_type: u8,
        fork: &ForkData,
    ) -> Result<Vec<(u64, u64)>, ForensicsError> {
        resolve_fork_runs(
            self.extents_source.as_ref(),
            &self.extents_tree,
            self.vh.alloc_block_start,
            self.vh.alloc_block_size as u64,
            file_id,
            fork_type,
            fork,
        )
    }

    fn open_child_content(
        &self,
        child: CatalogChild,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        match child {
            CatalogChild::File { file, .. } => {
                let runs = self.fork_runs(file.file_id, FORK_TYPE_DATA, &file.data_fork)?;
                Ok(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    runs,
                    file.data_fork.logical_size,
                    format!("cnid {}", file.file_id),
                    hfsplus::hfs_datetime(file.create),
                    hfsplus::hfs_datetime(file.modify),
                    None,
                )))
            }
            // A folder has no fork of its own -- its "raw content" (§9) is
            // its own catalog records' real on-disk bytes, same role as
            // `hfsplus::open_child_content`'s equivalent case.
            CatalogChild::Folder { folder, .. } => {
                let bytes = catalog_children_raw_bytes(
                    self.catalog_source.as_ref(),
                    &self.catalog_tree,
                    folder.folder_id,
                )?;
                Ok(Box::new(OwnedBytesSource::new(
                    bytes,
                    format!("cnid {}", folder.folder_id),
                )))
            }
            CatalogChild::Thread { .. } => {
                unreachable!("record_by_cnid/find_child never return a Thread")
            }
        }
    }

    fn resource_fork_source(
        &self,
        file: &CatalogFile,
    ) -> Result<Arc<dyn DataSource>, ForensicsError> {
        let runs = self.fork_runs(file.file_id, FORK_TYPE_RESOURCE, &file.resource_fork)?;
        Ok(Arc::new(RunFileSource::new(
            Arc::clone(&self.source),
            runs,
            file.resource_fork.logical_size,
            format!("cnid {} resource fork", file.file_id),
            hfsplus::hfs_datetime(file.create),
            hfsplus::hfs_datetime(file.modify),
            None,
        )))
    }

    /// A Finder comment (§9 "Métadonnées") is user-typed text from the
    /// classic Finder's "Get Info" window. **Not** what `FXInfo.fdComment`/
    /// `DXInfo.frComment` might suggest (an ID into some resource-keyed
    /// table) -- verified directly against two real, independently sourced
    /// volumes, since no primary Apple spec for this exists: the real text
    /// lives in **"Desktop DB"**'s own *data fork*, which is itself a
    /// classic B*-tree (the very same node/header/1-byte-key-length shape
    /// as this module's own catalog tree -- read with the exact same
    /// primitives), keyed by record kind `3` followed by the commented
    /// item's own **CNID** (`file_id`/`folder_id`, not `fdComment` at all,
    /// which real Desktop DB implementations apparently never populate for
    /// this purpose). The comment text is a Pascal string right after the
    /// key. Two other kinds share this tree (`1`: file type+creator -> a
    /// cached icon; `2`: creator signature -> `BNDL` app info) and are
    /// simply skipped.
    ///
    /// Resolved once per mount (parsing an unrelated file's B-tree for
    /// every single row listed would be wasteful, and most volumes have no
    /// comments at all) and cached; a missing, unreadable, or malformed
    /// "Desktop DB" simply yields no comments -- best-effort, never an
    /// error (§22: one missing amenity file must not cost the caller its
    /// whole listing).
    fn finder_comments(&self) -> &std::collections::HashMap<u32, String> {
        self.finder_comments
            .get_or_init(|| self.read_finder_comments().unwrap_or_default())
    }

    fn read_finder_comments(&self) -> Option<std::collections::HashMap<u32, String>> {
        let cmp = self.name_compare();
        let file = self
            .children(CNID_ROOT_FOLDER)
            .ok()?
            .into_iter()
            .find_map(|c| match c {
                CatalogChild::File { name, file } if cmp.eq(&name, "Desktop DB") => Some(file),
                _ => None,
            })?;
        if file.data_fork.logical_size == 0 {
            return None;
        }
        let runs = self
            .fork_runs(file.file_id, FORK_TYPE_DATA, &file.data_fork)
            .ok()?;
        let source = RunFileSource::new(
            Arc::clone(&self.source),
            runs,
            file.data_fork.logical_size,
            "Desktop DB".to_string(),
            None,
            None,
            None,
        );
        Some(scan_comment_tree(&source))
    }
}

/// Full-leaf-chain scan of a Desktop DB-shaped B-tree, collecting every
/// kind-`3` (comment) record into `cnid -> text` (module doc on
/// `HfsFs::finder_comments`). A single corrupt/unreadable node is skipped,
/// not fatal to the rest of the scan; the node-visit count is capped the
/// same way `MAX_LEAF_HOPS` bounds this module's other tree walks, against
/// a cyclic index.
fn scan_comment_tree(source: &dyn DataSource) -> std::collections::HashMap<u32, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(tree) = read_btree_header(source) else {
        return out;
    };
    let mut stack = vec![tree.root_node];
    let mut seen = std::collections::HashSet::new();
    while let Some(idx) = stack.pop() {
        if !seen.insert(idx) || seen.len() > MAX_LEAF_HOPS {
            break;
        }
        let Ok(node) = read_node(source, tree.node_size, idx) else {
            continue;
        };
        let kind = node[BT_KIND] as i8;
        let n = u16be(&node, BT_NUM_RECORDS);
        if kind == KIND_INDEX {
            for i in 0..n {
                let Ok((s, _)) = record_range(&node, tree.node_size, i) else {
                    break;
                };
                if let Ok(child) = index_child(&node, s) {
                    stack.push(child);
                }
            }
        } else if kind == KIND_LEAF {
            for i in 0..n {
                let Ok((s, e)) = record_range(&node, tree.node_size, i) else {
                    break;
                };
                if node.get(s + 1) != Some(&3) {
                    continue; // not a comment record (kind 1/2: icon/BNDL caches)
                }
                let Ok(cnid) = u32be_at(&node, s + 2) else {
                    continue;
                };
                let Ok((_, data_start)) = key_len_and_data_start(&node, s) else {
                    continue;
                };
                let Some(&str_len) = node.get(data_start) else {
                    continue;
                };
                // Bounded by the record's own end (`e`, from the node's own
                // offset table), not just the node buffer as a whole -- a
                // `str_len` claiming more than the record actually holds is
                // rejected outright rather than silently truncated.
                let text_end = data_start + 1 + str_len as usize;
                if text_end > e {
                    continue;
                }
                let Some(text) = node.get(data_start + 1..text_end) else {
                    continue;
                };
                out.insert(cnid, mac_roman(text));
            }
        }
    }
    out
}

fn folder_dir_entry(name: String, f: &CatalogFolder, comment: Option<&str>) -> DirEntry {
    DirEntry {
        time_basis: None,
        children: None,
        name,
        is_dir: true,
        logical_size: 0,
        physical_size: 0,
        created: hfsplus::hfs_datetime(f.create),
        modified: hfsplus::hfs_datetime(f.modify),
        accessed: None,
        attributes: Vec::new(),
        node_id: f.folder_id as u64,
        clusters_used: 0,
        deleted: false,
        recovery_status: None,
        virtual_file: false,
        filesystem_metadata: folder_metadata_fields(f, comment),
        extended_attributes: Vec::new(),
        address: format!("hfs:{}", f.folder_id),
    }
}

fn folder_metadata_fields(f: &CatalogFolder, comment: Option<&str>) -> Vec<MetadataField> {
    let mut fields = vec![MetadataField::new("Valence", f.valence.to_string())];
    if let Some(d) = hfsplus::hfs_datetime(f.backup) {
        fields.push(MetadataField::timestamp("Last backed up", d));
    }
    if let Some(c) = comment {
        fields.push(MetadataField::new("Comment", c));
    }
    fields
}

fn file_dir_entry(
    name: String,
    file: &CatalogFile,
    block_size: u32,
    comment: Option<&str>,
) -> DirEntry {
    let mut attributes = Vec::new();
    if file.flags & FLAG_LOCKED != 0 {
        attributes.push("locked");
    }
    let children = (file.resource_fork.logical_size > 0).then_some(ChildInfo {
        kind: ChildKind::ResourceFork,
        count: Some(1),
    });
    DirEntry {
        time_basis: None,
        children,
        name,
        is_dir: false,
        logical_size: file.data_fork.logical_size,
        physical_size: file.data_fork.logical_size.div_ceil(block_size as u64) * block_size as u64,
        created: hfsplus::hfs_datetime(file.create),
        modified: hfsplus::hfs_datetime(file.modify),
        accessed: None,
        attributes,
        node_id: file.file_id as u64,
        clusters_used: file.data_fork.logical_size.div_ceil(block_size as u64),
        deleted: false,
        recovery_status: None,
        virtual_file: false,
        filesystem_metadata: file_metadata_fields(file, comment),
        extended_attributes: Vec::new(),
        address: format!("hfs:{}", file.file_id),
    }
}

/// The "Métadonnées" tab's format-specific rows for a file: type/creator
/// OSType codes and classic Finder flags (`hfsplus`'s own decoders, exactly
/// the same Apple ABI in both formats), the backup date, and a Finder
/// comment when one was typed for this file (`HfsFs::finder_comments`).
fn file_metadata_fields(file: &CatalogFile, comment: Option<&str>) -> Vec<MetadataField> {
    let mut fields = vec![
        MetadataField::new("Type", hfsplus::format_ostype(file.file_type)),
        MetadataField::new("Creator", hfsplus::format_ostype(file.file_creator)),
    ];
    let flags = hfsplus::finder_flag_names(file.finder_flags);
    if !flags.is_empty() {
        fields.push(MetadataField::new("Finder flags", flags.join(", ")));
    }
    if let Some(d) = hfsplus::hfs_datetime(file.backup) {
        fields.push(MetadataField::timestamp("Last backed up", d));
    }
    if let Some(c) = comment {
        fields.push(MetadataField::new("Comment", c));
    }
    fields
}

fn parse_address(addr: &str) -> Option<u32> {
    addr.strip_prefix("hfs:")?.parse().ok()
}

impl FileSystem for HfsFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["locked"]
    }

    fn name_compare(&self) -> NameCompare {
        // Classic HFS never had a case-sensitive variant -- unlike HFS+'s
        // HFSX, this is a format-wide constant, not a per-volume flag.
        NameCompare::Insensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let vh = &self.vh;
        let total_bytes = vh.total_alloc_blocks as u64 * vh.alloc_block_size as u64;
        let free_bytes = vh.free_blocks as u64 * vh.alloc_block_size as u64;
        let mut p = vec![
            FsProperty::byte_count("totalBytes", total_bytes),
            FsProperty::bytes("blockSize", vh.alloc_block_size as u64),
            FsProperty::number("totalBlocks", vh.total_alloc_blocks as u64),
            FsProperty::ratio(
                "freeBlocks",
                vh.free_blocks as u64,
                vh.total_alloc_blocks as u64,
            ),
            FsProperty::number("hfsFiles", vh.file_count as u64),
            FsProperty::number("hfsFolders", vh.dir_count as u64),
            FsProperty::flag("hfsCaseSensitive", false),
            FsProperty::flag("hfsCleanUnmount", vh.attributes & ATTR_UNMOUNTED != 0),
            FsProperty::flag(
                "hfsBootInconsistent",
                vh.attributes & ATTR_BOOT_INCONSISTENT != 0,
            ),
            FsProperty::flag("hfsSoftwareLocked", vh.attributes & ATTR_SOFTWARE_LOCK != 0),
        ];
        if let Some(d) = hfsplus::hfs_datetime(vh.modify_date) {
            p.push(FsProperty::timestamp("hfsModified", d));
        }
        if let Some(d) = hfsplus::hfs_datetime(vh.backup_date) {
            p.push(FsProperty::timestamp("hfsBackup", d));
        }
        p.push(FsProperty::number("hfsNextCatalogId", vh.next_cnid as u64));
        p.push(FsProperty::number("hfsWriteCount", vh.write_count as u64));
        Ok(FsInfo {
            time_basis: TimeBasis::Local,
            fs_type: "HFS".to_string(),
            label: (!vh.volume_name.is_empty()).then(|| vh.volume_name.clone()),
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free_bytes),
            free_bytes,
            properties: p,
            created: hfsplus::hfs_datetime(vh.create_date).map(|timestamp| FsCreated {
                timestamp,
                source: "volume header (creation date, local time)".to_string(),
                basis: TimeBasis::Local,
            }),
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let folder_id = self.resolve_dir(&path_segments(path))?;
        let mut out: Vec<DirEntry> = self
            .children(folder_id)?
            .into_iter()
            .filter_map(|c| match c {
                CatalogChild::Folder { name, folder } => {
                    let comment = self
                        .finder_comments()
                        .get(&folder.folder_id)
                        .map(String::as_str);
                    Some(folder_dir_entry(name, &folder, comment))
                }
                CatalogChild::File { name, file } => {
                    let comment = self
                        .finder_comments()
                        .get(&file.file_id)
                        .map(String::as_str);
                    Some(file_dir_entry(
                        name,
                        &file,
                        self.vh.alloc_block_size,
                        comment,
                    ))
                }
                CatalogChild::Thread { .. } => None,
            })
            .collect();
        out.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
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
        let child = match address.and_then(parse_address) {
            Some(cnid) => self.record_by_cnid(cnid)?,
            None if segments.is_empty() => self.record_by_cnid(CNID_ROOT_FOLDER)?,
            None => self.find_child(&segments)?,
        };
        self.open_child_content(child)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.vh.file_count as u64 + self.vh.dir_count as u64 + 1)
    }

    /// A file's resource fork (`:rsrc`) -- see module doc: classic HFS has
    /// no compression concept at all, so unlike `hfsplus`/`apfs` this is
    /// never anything but the fork read as stored.
    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        let Some(cnid) = parse_address(address) else {
            return Ok(None);
        };
        let CatalogChild::File { file, .. } = self.record_by_cnid(cnid)? else {
            return Ok(None);
        };
        if file.resource_fork.logical_size == 0 {
            return Ok(None);
        }
        let source = self.resource_fork_source(&file)?;
        Ok(Some(Box::new(StaticContainer::new(vec![StaticEntry {
            raw: Vec::new(),
            name: ":rsrc".to_string(),
            address: "rsrc".to_string(),
            attributes: vec!["resource fork"],
            source,
            nested: Some(super::container::RESOURCE_FORK_CONTENT),
        }]))))
    }

    fn root_address(&self) -> String {
        format!("hfs:{CNID_ROOT_FOLDER}")
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        let folder_id = match address.and_then(parse_address) {
            Some(id) => id,
            None => self.resolve_dir(&path_segments(path))?,
        };
        Ok(self
            .children(folder_id)?
            .into_iter()
            .filter_map(|c| match c {
                CatalogChild::Folder { name, folder } => {
                    let comment = self
                        .finder_comments()
                        .get(&folder.folder_id)
                        .map(String::as_str);
                    Some(folder_dir_entry(name, &folder, comment))
                }
                CatalogChild::File { name, file } => {
                    let comment = self
                        .finder_comments()
                        .get(&file.file_id)
                        .map(String::as_str);
                    Some(file_dir_entry(
                        name,
                        &file,
                        self.vh.alloc_block_size,
                        comment,
                    ))
                }
                CatalogChild::Thread { .. } => None,
            })
            .collect())
    }
}

pub struct HfsParser;

impl FileSystemParser for HfsParser {
    fn name(&self) -> &'static str {
        "HFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        parse_volume_header(source, 0).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let vh = parse_volume_header(source.as_ref(), 0)?;

        // A System 7.5.x-Mac OS 9 "wrapper" volume around a real HFS+ one
        // (module doc) -- delegate entirely rather than parse this shell's
        // own (nearly empty) catalog.
        if let Some((_sig, (embed_start, embed_count))) = vh.embedded {
            let byte_start =
                vh.alloc_block_start * 512 + embed_start as u64 * vh.alloc_block_size as u64;
            let byte_size = embed_count as u64 * vh.alloc_block_size as u64;
            let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
                Arc::clone(&source),
                byte_start,
                byte_size,
                "Embedded HFS+ volume".to_string(),
            ));
            return hfsplus::HfsPlusParser.mount(view);
        }

        let extents_runs = inline_runs(
            &vh.extents_file.extents,
            vh.alloc_block_start,
            vh.alloc_block_size as u64,
        );
        let extents_source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
            Arc::clone(&source),
            extents_runs,
            vh.extents_file.logical_size,
            "Extents overflow file".to_string(),
            None,
            None,
            None,
        ));
        let extents_tree = read_btree_header(extents_source.as_ref())?;

        let catalog_runs = resolve_fork_runs(
            extents_source.as_ref(),
            &extents_tree,
            vh.alloc_block_start,
            vh.alloc_block_size as u64,
            CNID_CATALOG_FILE,
            FORK_TYPE_DATA,
            &vh.catalog_file,
        )?;
        let catalog_source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
            Arc::clone(&source),
            catalog_runs,
            vh.catalog_file.logical_size,
            "Catalog file".to_string(),
            None,
            None,
            None,
        ));
        let catalog_tree = read_btree_header(catalog_source.as_ref())?;

        Ok(Box::new(HfsFs {
            source,
            vh,
            catalog_source,
            catalog_tree,
            extents_source,
            extents_tree,
            finder_comments: std::sync::OnceLock::new(),
        }))
    }
}

fn u16be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn u32be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u8_at(b: &[u8], off: usize) -> Result<u8, ForensicsError> {
    b.get(off).copied().ok_or_else(|| oob("byte"))
}
fn u16be_at(b: &[u8], off: usize) -> Result<u16, ForensicsError> {
    let s = b.get(off..off + 2).ok_or_else(|| oob("u16"))?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}
fn i16be_at(b: &[u8], off: usize) -> Result<i16, ForensicsError> {
    u16be_at(b, off).map(|v| v as i16)
}
fn u32be_at(b: &[u8], off: usize) -> Result<u32, ForensicsError> {
    let s = b.get(off..off + 4).ok_or_else(|| oob("u32"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn oob(what: &str) -> ForensicsError {
    fs_err(format!(
        "corrupt HFS structure: {what} read past the end of a node"
    ))
}
fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}
fn io_err(e: io::Error) -> ForensicsError {
    ForensicsError::FileSystem(format!("read error: {e}"))
}

struct OwnedBytesSource {
    data: Vec<u8>,
    metadata: crate::datasource::SourceMetadata,
}
impl OwnedBytesSource {
    fn new(data: Vec<u8>, name: String) -> Self {
        let metadata = super::container::element_metadata(name, data.len() as u64, true);
        Self { data, metadata }
    }
}
impl DataSource for OwnedBytesSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let start = offset.min(self.data.len() as u64) as usize;
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }
    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        &self.metadata
    }
}
