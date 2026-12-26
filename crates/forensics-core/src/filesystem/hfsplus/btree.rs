//! The on-disk B*-trees below the catalog: node access, lookup and leaf
//! walks shared by every tree, the extents overflow tree (forks beyond 8
//! extents) and the attributes tree (extended attributes). Moved out of
//! `mod.rs` as is.

use super::*;

// --- B-tree node access -----------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub(super) struct BTreeInfo {
    pub(super) node_size: u32,
    pub(super) root_node: u32,
    /// `BTHeaderRec.keyCompareType`. Only the catalog's own value is ever
    /// consulted, and only to answer "is this volume case-sensitive?"
    /// ([`HfsPlusFs::name_compare`]) -- never to drive a tree descent,
    /// which compares `parentID` alone (module doc).
    pub(super) key_compare: u8,
}

/// Reads node 0 (always the header node) and extracts `nodeSize`,
/// `rootNode` and `keyCompareType` -- the rest of `BTHeaderRec` (leaf
/// counts, free nodes, ...) is informational and not needed by this reader.
pub(super) fn read_btree_header(source: &dyn DataSource) -> Result<BTreeInfo, ForensicsError> {
    // Bootstrap read, generous enough to cover BTNodeDescriptor+BTHeaderRec
    // (120 bytes) regardless of the tree's real node size, which we don't
    // know yet -- same two-step pattern as `apfs::read_superblock`'s own
    // block-size bootstrap.
    const BOOTSTRAP: u64 = 8192;
    let head = source.read_range(0..BOOTSTRAP).map_err(io_err)?;
    if head.len() < BTH_NODE_SIZE + 2 {
        return Err(fs_err("HFS+ B-tree header node too short"));
    }
    if head[BT_KIND] as i8 != KIND_HEADER {
        return Err(fs_err("HFS+ B-tree does not start with a header node"));
    }
    let node_size = u16be(&head, BTH_NODE_SIZE) as u32;
    // TN1150's own floor is 512. Enforcing it (rather than only "a power of
    // two") is what structurally guarantees every node buffer is at least
    // `BT_DESC_SIZE` long, so the BTNodeDescriptor reads below need no
    // per-call bounds check of their own -- a declared node size of 2 would
    // otherwise pass `is_power_of_two` and make `node[BT_KIND]` panic.
    if node_size < 512 || !node_size.is_power_of_two() {
        return Err(fs_err("implausible HFS+ B-tree node size"));
    }
    Ok(BTreeInfo {
        node_size,
        root_node: u32be(&head, BTH_ROOT_NODE),
        key_compare: head[BTH_KEY_COMPARE_TYPE],
    })
}

pub(super) fn read_node(
    source: &dyn DataSource,
    node_size: u32,
    index: u32,
) -> Result<Vec<u8>, ForensicsError> {
    let off = index as u64 * node_size as u64;
    let buf = source
        .read_range(off..off + node_size as u64)
        .map_err(io_err)?;
    if buf.len() != node_size as usize {
        return Err(fs_err("short read for an HFS+ B-tree node"));
    }
    Ok(buf)
}

/// The `[start, end)` byte range of record `i` within `node`, from the
/// trailing record-offset table (TN1150: `numRecords + 1` big-endian `u16`
/// entries stored back-to-front from the end of the node -- entry `i` at
/// `node_size - 2*(i+1)`, the last entry marking free-space start).
pub(super) fn record_range(
    node: &[u8],
    node_size: u32,
    i: u16,
) -> Result<(usize, usize), ForensicsError> {
    let entry = |k: u16| -> Result<usize, ForensicsError> {
        let pos = (node_size as usize)
            .checked_sub(2 * (k as usize + 1))
            .ok_or_else(|| fs_err("HFS+ B-tree record-offset table underflow"))?;
        Ok(u16be(node, pos) as usize)
    };
    let start = entry(i)?;
    let end = entry(i + 1)?;
    // `end - start >= 2` matters as much as the bounds themselves: every
    // record begins with its own `keyLength` u16, so a record too short to
    // even hold that field is corrupt. Rejecting it here is what stops a
    // record offset pointing at (or just before) the end of the node from
    // reaching the key accessors below with nothing left to read.
    if end < start || end > node.len() || end - start < 2 {
        return Err(fs_err("corrupt HFS+ B-tree record offsets"));
    }
    Ok((start, end))
}

/// The child node number an index-node record points to: right after its
/// key, padded to an even offset (TN1150's general B-tree alignment rule).
pub(super) fn index_child(node: &[u8], key_start: usize) -> Result<u32, ForensicsError> {
    let key_len = u16be_at(node, key_start)? as usize;
    let mut data_off = key_start + 2 + key_len;
    if !data_off.is_multiple_of(2) {
        data_off += 1;
    }
    node.get(data_off..data_off + 4)
        .map(|s| u32::from_be_bytes(s.try_into().unwrap()))
        .ok_or_else(|| fs_err("truncated HFS+ B-tree index record"))
}

/// Extracts the comparison key of the record starting at `(node, key_start)`
/// -- fallible, since the offset it is handed comes from the node's own
/// on-disk record table and may not leave a whole key to read.
type KeyOf<'a, K> = dyn Fn(&[u8], usize) -> Result<K, ForensicsError> + 'a;

/// Whether the record at `(node, key_start)` still belongs to the run being
/// collected. Fallible for the same reason as [`KeyOf`].
type KeyMatches<'a> = dyn Fn(&[u8], usize) -> Result<bool, ForensicsError> + 'a;

/// Descends from `tree`'s root to the leaf that would hold the first record
/// whose key (per `key_of`) is `>= target` -- standard B-tree lower-bound
/// search, using only whatever coarser key `key_of` extracts (see the
/// module doc: deliberately just `parentID` for the catalog, never a name
/// comparison, to avoid needing Apple's exact Unicode fold table for
/// navigation).
pub(super) fn btree_lower_bound<K: Ord>(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    target: K,
    key_of: &KeyOf<'_, K>,
) -> Result<(u32, u16), ForensicsError> {
    let mut node_index = tree.root_node;
    // A B-tree deep enough to need more hops than this is corrupt (or
    // cyclic: an index node whose child pointer leads back to an ancestor
    // would otherwise loop forever, re-reading the same nodes). Same
    // reasoning as `apfs::collect_omap`'s own depth cap; real catalogs are
    // a handful of levels deep.
    for _ in 0..MAX_BTREE_DEPTH {
        let node = read_node(source, tree.node_size, node_index)?;
        let kind = node[BT_KIND] as i8;
        let n = u16be(&node, BT_NUM_RECORDS);
        if n == 0 {
            return Err(fs_err("empty HFS+ B-tree node"));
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
                // `>=`, not `>`: `key_of` is coarse (just the parentID for
                // the catalog), so several index records can equal `target`
                // -- the run starts in the child *before* the first of them,
                // and picking the last equal one skipped every earlier leaf.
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
                "unexpected node kind while descending an HFS+ B-tree",
            ));
        }
    }
    Err(fs_err("HFS+ B-tree descent too deep (cyclic index nodes?)"))
}

/// Walks forward from `start` (as found by [`btree_lower_bound`]) through
/// leaf `fLink` links, calling `visit` for every record whose key still
/// satisfies `still_matches` -- correct because matching records are always
/// contiguous (see module doc), so this stops at the first non-match or the
/// end of the leaf chain.
/// A record visitor: `(node bytes, key start, data start)`.
type RecordVisitor<'a> = dyn FnMut(&[u8], usize, usize) -> Result<(), ForensicsError> + 'a;

pub(super) fn btree_collect(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    start: (u32, u16),
    still_matches: &KeyMatches<'_>,
    visit: &mut RecordVisitor<'_>,
) -> Result<(), ForensicsError> {
    let (mut node_index, mut record_index) = start;
    // The `fLink` chain is on-disk data like any other: a cycle in it
    // (node A -> node B -> node A) whose records still match would collect
    // the same records forever, growing without bound. The key predicate
    // terminates the normal case; this bounds the corrupt one. A leaf
    // chain longer than this would need a catalog far larger than any
    // volume this reader targets.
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
                return Err(fs_err("HFS+ leaf chain too long (cyclic fLink?)"));
            }
            node_index = flink;
            record_index = 0;
            continue;
        }
        let (start_off, end_off) = record_range(&node, tree.node_size, record_index)?;
        if !still_matches(&node, start_off)? {
            return Ok(());
        }
        let key_len = u16be_at(&node, start_off)? as usize;
        let mut data_start = start_off + 2 + key_len;
        if !data_start.is_multiple_of(2) {
            data_start += 1;
        }
        // The visitor sees the node only up to *this record's* end: a record
        // too short for a field it reads (a truncated or crafted file record
        // with no room for its resource fork) must fail that read, not
        // quietly parse the next record's bytes as if they were its own --
        // which showed up as phantom resource forks once those became
        // visible children of their file.
        visit(&node[..end_off], start_off, data_start)?;
        record_index += 1;
    }
}

// --- Extents overflow --------------------------------------------------------

/// Comparison order is `(fileID, forkType, startBlock)` -- TN1150 states
/// this explicitly, and it does **not** match the on-disk field order
/// (`forkType, pad, fileID, startBlock`).
pub(super) fn extents_key(node: &[u8], key_start: usize) -> Result<(u32, u8, u32), ForensicsError> {
    let fork_type = u8_at(node, key_start + EK_FORK_TYPE)?;
    let file_id = u32be_at(node, key_start + EK_FILE_ID)?;
    let start_block = u32be_at(node, key_start + EK_START_BLOCK)?;
    Ok((file_id, fork_type, start_block))
}

pub(super) fn extents_overflow_records(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    file_id: u32,
    fork_type: u8,
) -> Result<Vec<[(u32, u32); 8]>, ForensicsError> {
    let target = (file_id, fork_type, 0u32);
    let start = btree_lower_bound(source, tree, target, &extents_key)?;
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
            let mut rec = [(0u32, 0u32); 8];
            for (i, slot) in rec.iter_mut().enumerate() {
                let off = data_start + i * 8;
                *slot = (u32be_at(node, off)?, u32be_at(node, off + 4)?);
            }
            out.push(rec);
            Ok(())
        },
    )?;
    Ok(out)
}

/// A fork's full run-list: its 8 inline extents, then (only if they don't
/// already cover `fork.total_blocks`) as many Extents Overflow records as
/// needed.
pub(super) fn resolve_fork_runs(
    extents_source: &dyn DataSource,
    extents_tree: &BTreeInfo,
    block_size: u32,
    file_id: u32,
    fork_type: u8,
    fork: &ForkData,
) -> Result<Vec<(u64, u64)>, ForensicsError> {
    let bs = block_size as u64;
    let mut runs = inline_runs(fork, block_size);
    let consumed: u64 = runs.iter().map(|&(_, l)| l / bs).sum();
    if consumed < fork.total_blocks as u64 {
        for batch in extents_overflow_records(extents_source, extents_tree, file_id, fork_type)? {
            for &(start, count) in &batch {
                if count == 0 {
                    continue;
                }
                runs.push((start as u64 * bs, count as u64 * bs));
            }
        }
    }
    Ok(runs)
}

// --- Attributes B-tree (extended attributes) --------------------------------

pub(super) fn attr_key_file_id(node: &[u8], key_start: usize) -> Result<u32, ForensicsError> {
    u32be_at(node, key_start + AK_FILE_ID)
}

pub(super) fn attr_key_name(node: &[u8], key_start: usize) -> Result<String, ForensicsError> {
    let len = u16be_at(node, key_start + AK_NAME_LEN)? as usize;
    Ok(decode_utf16be(node, key_start + AK_NAME, len))
}

/// An inline-data attribute record's own raw bytes (past its 16-byte header
/// -- module doc on `AR_INLINE_DATA_SIZE`), shared by [`attr_record_value`]
/// and [`attribute_records`] (the latter needs the raw bytes themselves,
/// not yet formatted, to try [`finder_tag_metadata_fields`] first).
pub(super) fn inline_data_bytes(node: &[u8], data_start: usize) -> Option<&[u8]> {
    let size = u32be_at(node, data_start + AR_INLINE_DATA_SIZE).ok()?;
    node.get(data_start + AR_INLINE_DATA_BYTES..data_start + AR_INLINE_DATA_BYTES + size as usize)
}

/// One attribute record's displayed value, from its own data (right after
/// the record-type `u32` `attribute_records` already read to dispatch
/// here) -- `None` for a record type this reader doesn't show a value for
/// (extents-overflow, or one too short/corrupt to hold what its own type
/// declares). A fork-data record (a value too large to embed, e.g. a real
/// `com.apple.ResourceFork` stored this way rather than in the dedicated
/// resource fork) is shown only as a size placeholder, never resolved
/// through its own extents -- same deliberate limit as APFS's own xattr
/// reader (module doc there).
pub(super) fn attr_record_value(
    record_type: u32,
    node: &[u8],
    data_start: usize,
) -> Option<String> {
    match record_type {
        AR_TYPE_INLINE_DATA => {
            let data = inline_data_bytes(node, data_start)?;
            Some(format_xattr_value(data))
        }
        AR_TYPE_FORK_DATA => {
            let fd = node
                .get(data_start + AR_FORK_DESCRIPTOR..data_start + AR_FORK_DESCRIPTOR + FD_SIZE)?;
            let fork = parse_fork_data(fd);
            Some(format!(
                "(données externes, {} octets — non affichées)",
                fork.logical_size
            ))
        }
        // Overflow-extents continuation of a fork-data attribute's own
        // extent list -- never shown standalone (libyal's own
        // documentation: "unclear when created", and this reader never
        // resolves fork-data content regardless).
        AR_TYPE_EXTENTS => None,
        _ => None,
    }
}

/// `file_id`'s own extended attributes, as "Métadonnées" table rows -- a
/// Finder tags attribute expands to one row *per tag*, its own color
/// swatch included ([`finder_tag_metadata_fields`]); everything else is one
/// row per attribute record ([`attr_record_value`]).
pub(super) fn attribute_records(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    file_id: u32,
) -> Result<Vec<MetadataField>, ForensicsError> {
    let start = btree_lower_bound(source, tree, file_id, &attr_key_file_id)?;
    let mut out = Vec::new();
    btree_collect(
        source,
        tree,
        start,
        &|node, key_start| Ok(attr_key_file_id(node, key_start)? == file_id),
        &mut |node, key_start, data_start| {
            let Ok(name) = attr_key_name(node, key_start) else {
                return Ok(());
            };
            let Ok(record_type) = u32be_at(node, data_start) else {
                return Ok(());
            };
            if record_type == AR_TYPE_INLINE_DATA {
                if let Some(fields) = inline_data_bytes(node, data_start)
                    .and_then(|data| finder_tag_metadata_fields(&name, data))
                {
                    out.extend(fields);
                    return Ok(());
                }
            }
            if let Some(value) = attr_record_value(record_type, node, data_start) {
                out.push(MetadataField::new(name, value));
            }
            Ok(())
        },
    )?;
    Ok(out)
}
