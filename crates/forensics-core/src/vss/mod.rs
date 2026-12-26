//! Volume Shadow Copy (VSS) reader. Enumerates the shadow copies (restore
//! points) an NTFS volume carries, and reconstructs any one of them as its
//! own [`DataSource`] -- a byte-for-byte NTFS volume at that point in time,
//! openable through exactly the same [`crate::filesystem::ntfs`] reader as
//! a live volume, no changes needed there at all.
//!
//! No third-party crate exists for this format at a maturity this project
//! otherwise requires (checked, not assumed: the only two Rust crates
//! found had a few hundred downloads each, one abandoned the day it was
//! published, the other AGPL-3.0-licensed) -- written by hand instead,
//! same as FAT/exFAT, from the community's own reverse-engineered
//! specification (`libyal/libvshadow`'s "Volume Shadow Snapshot (VSS)
//! format" document, the de facto reference this whole industry relies on
//! for the format Microsoft has never published). Verified against that
//! document's own raw source, not a paraphrase of it.
//!
//! OS-independent, exactly like [`crate::apfs`]: every VSS structure is
//! addressed by a **plain byte offset relative to the start of the NTFS
//! volume**, not through any NTFS path or MFT lookup -- so this reads
//! straight through the plain [`DataSource`] trait, the same as
//! [`crate::apfs::read_container`] reads an APFS container at a known
//! partition offset. `partition_offset` below is exactly that: added to
//! every VSS-spec offset before it reaches `source.read_at`.
//!
//! Scope for this module: `read_catalog` (enumeration -- every shadow copy
//! this volume knows about, with its own identity/creation time) and
//! [`VssSnapshotSource`] (reconstruction -- one shadow copy's own bytes).
//! Both operate on the same parsed catalog; `read_catalog` alone never
//! resolves a single byte of snapshot content.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;

use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// Every VSS block-sized structure (catalog blocks, store block headers,
/// block descriptor lists, bitmaps) is this size.
const BLOCK_SIZE: u64 = 0x4000;

/// Fixed offset of the VSS volume header, relative to the start of the
/// volume -- not discovered, always here on a volume that has VSS at all.
const VOLUME_HEADER_OFFSET: u64 = 0x1e00;
const VOLUME_HEADER_MIN_SIZE: usize = 512;

const RECORD_TYPE_OFF: usize = 20;
const VOLUME_HEADER_RECORD_TYPE: u32 = 0x01;
const VOLUME_HEADER_CATALOG_OFFSET_OFF: usize = 48;

const CATALOG_BLOCK_RECORD_TYPE: u32 = 0x02;
const CATALOG_BLOCK_HEADER_SIZE: usize = 128;
const CATALOG_BLOCK_NEXT_OFFSET_OFF: usize = 40;
const CATALOG_ENTRY_SIZE: usize = 128;
const CATALOG_ENTRIES_PER_BLOCK: usize =
    (BLOCK_SIZE as usize - CATALOG_BLOCK_HEADER_SIZE) / CATALOG_ENTRY_SIZE;

const CATALOG_ENTRY_TYPE_OFF: usize = 0;
const CATALOG_ENTRY_TYPE_STORE: u64 = 0x02;
const CATALOG_ENTRY_TYPE_STORE_REFERENCE: u64 = 0x03;

// Catalog entry type 0x02 -- one shadow copy's own identity/metadata.
const CE2_VOLUME_SIZE_OFF: usize = 8;
const CE2_STORE_GUID_OFF: usize = 16;
const CE2_CREATION_TIME_OFF: usize = 48;

// Catalog entry type 0x03 -- where to find that same store's structures.
const CE3_BLOCK_LIST_OFFSET_OFF: usize = 8;
const CE3_STORE_GUID_OFF: usize = 16;
const CE3_CURRENT_BITMAP_OFFSET_OFF: usize = 48;
const CE3_PREVIOUS_BITMAP_OFFSET_OFF: usize = 72;

/// One shadow copy (restore point) this volume's VSS catalog knows about.
/// Ordered oldest first by [`read_catalog`] -- see its own doc comment for
/// why that's the order reconstruction needs.
#[derive(Debug, Clone)]
pub struct ShadowCopyStore {
    pub guid: String,
    /// `None` when the FILETIME field was zero/unreadable -- shown to the
    /// user as "unknown" rather than a fabricated date.
    pub created_at: Option<String>,
    /// The volume's own size at the time this shadow copy was made --
    /// what a reconstructed [`VssSnapshotSource`] for it reports as its
    /// own `len()`.
    pub size_bytes: u64,
    block_list_offset: u64,
    current_bitmap_offset: u64,
    previous_bitmap_offset: u64,
}

/// Reads the VSS catalog of the NTFS volume that starts at
/// `partition_offset` in `source`, and returns every shadow copy it lists,
/// **oldest first**. `Err` only for a volume that has a VSS *header* but a
/// structurally broken catalog; a volume with no VSS at all (by far the
/// common case -- most NTFS volumes have never had a shadow copy made) is
/// `Ok(vec![])`, not an error, same convention as
/// [`crate::apfs::read_container`]'s caller treating "nothing to
/// enumerate" as the normal case rather than a failure.
pub fn read_catalog(
    source: &dyn DataSource,
    partition_offset: u64,
) -> Result<Vec<ShadowCopyStore>, ForensicsError> {
    let header = read_at(
        source,
        partition_offset + VOLUME_HEADER_OFFSET,
        VOLUME_HEADER_MIN_SIZE,
    )?;
    if read_u32(&header, RECORD_TYPE_OFF)? != VOLUME_HEADER_RECORD_TYPE {
        // Not a VSS volume header at all -- no shadow copies to enumerate.
        return Ok(Vec::new());
    }
    let catalog_offset = read_u64(&header, VOLUME_HEADER_CATALOG_OFFSET_OFF)?;
    if catalog_offset == 0 {
        return Ok(Vec::new());
    }

    let mut metadata: HashMap<String, (Option<String>, u64)> = HashMap::new();
    let mut structure: HashMap<String, (u64, u64, u64)> = HashMap::new();
    // Preserves catalog order (oldest-created shadow copy's entries appear
    // first) without needing the creation time to sort by -- a store whose
    // FILETIME field is unreadable still comes out in the right place.
    let mut order: Vec<String> = Vec::new();

    let mut block_offset = catalog_offset;
    let mut seen = HashSet::new();
    loop {
        visit_once(&mut seen, block_offset)?;
        let block = read_at(source, partition_offset + block_offset, BLOCK_SIZE as usize)?;
        if read_u32(&block, RECORD_TYPE_OFF)? != CATALOG_BLOCK_RECORD_TYPE {
            return Err(vss_err(format!(
                "catalog block at {block_offset:#x} has the wrong record type"
            )));
        }
        for i in 0..CATALOG_ENTRIES_PER_BLOCK {
            let entry =
                &block[CATALOG_BLOCK_HEADER_SIZE + i * CATALOG_ENTRY_SIZE..][..CATALOG_ENTRY_SIZE];
            let entry_type = read_u64(entry, CATALOG_ENTRY_TYPE_OFF)?;
            if entry_type == CATALOG_ENTRY_TYPE_STORE {
                let guid = read_guid(entry, CE2_STORE_GUID_OFF)?;
                let created_at =
                    crate::dates::text_of_filetime(read_u64(entry, CE2_CREATION_TIME_OFF)?);
                let size_bytes = read_u64(entry, CE2_VOLUME_SIZE_OFF)?;
                if !metadata.contains_key(&guid) {
                    order.push(guid.clone());
                }
                metadata.insert(guid, (created_at, size_bytes));
            } else if entry_type == CATALOG_ENTRY_TYPE_STORE_REFERENCE {
                let guid = read_guid(entry, CE3_STORE_GUID_OFF)?;
                structure.insert(
                    guid,
                    (
                        read_u64(entry, CE3_BLOCK_LIST_OFFSET_OFF)?,
                        read_u64(entry, CE3_CURRENT_BITMAP_OFFSET_OFF)?,
                        read_u64(entry, CE3_PREVIOUS_BITMAP_OFFSET_OFF)?,
                    ),
                );
            }
            // Any other entry type (0x01 unused, anything else unknown) is
            // simply not ours to interpret -- skipped, not an error: the
            // format allows entry kinds this reader has no use for.
        }

        let next = read_u64(&block, CATALOG_BLOCK_NEXT_OFFSET_OFF)?;
        if next == 0 {
            break;
        }
        block_offset = next;
    }

    // A store needs both halves (identity from a 0x02 entry, structure from
    // a 0x03 entry) to be usable -- one without the other is a catalog this
    // reader doesn't fully understand, not a store to silently half-show.
    let mut stores = Vec::with_capacity(order.len());
    for guid in order {
        let Some((created_at, size_bytes)) = metadata.remove(&guid) else {
            continue;
        };
        let Some((block_list_offset, current_bitmap_offset, previous_bitmap_offset)) =
            structure.remove(&guid)
        else {
            continue;
        };
        stores.push(ShadowCopyStore {
            guid,
            created_at,
            size_bytes,
            block_list_offset,
            current_bitmap_offset,
            previous_bitmap_offset,
        });
    }
    Ok(stores)
}

// --- reconstruction ------------------------------------------------------

const STORE_BLOCK_HEADER_SIZE: usize = 128;
const STORE_BLOCK_NEXT_OFFSET_OFF: usize = 40;
const BLOCK_DESCRIPTOR_SIZE: usize = 32;
const DESCRIPTORS_PER_BLOCK: usize =
    (BLOCK_SIZE as usize - STORE_BLOCK_HEADER_SIZE) / BLOCK_DESCRIPTOR_SIZE;

const BD_ORIGINAL_OFFSET_OFF: usize = 0;
const BD_RELATIVE_OFFSET_OFF: usize = 8;
const BD_STORE_OFFSET_OFF: usize = 16;
const BD_FLAGS_OFF: usize = 24;
const BD_ALLOCATION_BITMAP_OFF: usize = 28;
const BD_FLAG_FORWARDER: u32 = 0x01;
const BD_FLAG_OVERLAY: u32 = 0x02;
const BD_FLAG_NOT_USED: u32 = 0x04;

/// One store's own consolidated block descriptors, ready for
/// [`resolve_read`] to walk -- built once per store, at
/// [`VssSnapshotSource::new`] time, from that store's raw on-disk block
/// list chain via `libvshadow`'s own "successive block descriptors"
/// algorithm (reproduced faithfully for the parts it fully specifies; the
/// source document itself flags several of its flag combinations as
/// "meaning ... unknown" verbatim -- this keeps the well-defined behavior
/// and, for the undocumented corner, falls back to "last write wins" on a
/// genuine same-offset collision rather than guessing).
#[derive(Debug, Clone, Default)]
struct ResolvedStore {
    /// Original (live-volume) block offset -> the descriptor that
    /// currently governs it in this store.
    blocks: HashMap<u64, BlockDescriptor>,
    /// Forwarders not yet reconciled away by a later descriptor, keyed by
    /// the relative offset they point at -- consulted only as the "was
    /// this block ever actually touched by *something*" safety check
    /// before [`resolve_read`] zero-fills (see its own doc comment).
    reverse: HashMap<u64, BlockDescriptor>,
    current_bitmap: Vec<u8>,
    previous_bitmap: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct BlockDescriptor {
    original_offset: u64,
    relative_offset: u64,
    store_offset: u64,
    is_forwarder: bool,
    /// An overlay descriptor alone (no base in this store): which 512-byte
    /// sectors of the block are at `store_offset` (bit n = sector n); the
    /// others are read as if this store had no descriptor for the block.
    overlay_bitmap: Option<u32>,
    /// A base descriptor's overlay: `(store offset, sectors)` -- those
    /// sectors are read there, the rest from the base (libvshadow).
    overlay: Option<(u64, u32)>,
}

fn resolve_store(
    source: &dyn DataSource,
    partition_offset: u64,
    cat: &ShadowCopyStore,
) -> Result<ResolvedStore, ForensicsError> {
    let mut resolved = ResolvedStore::default();

    let mut block_offset = cat.block_list_offset;
    let mut seen = HashSet::new();
    while block_offset != 0 {
        visit_once(&mut seen, block_offset)?;
        let raw = read_at(source, partition_offset + block_offset, BLOCK_SIZE as usize)?;
        for i in 0..DESCRIPTORS_PER_BLOCK {
            let d = &raw[STORE_BLOCK_HEADER_SIZE + i * BLOCK_DESCRIPTOR_SIZE..]
                [..BLOCK_DESCRIPTOR_SIZE];
            let original_offset = read_u64(d, BD_ORIGINAL_OFFSET_OFF)?;
            let relative_offset = read_u64(d, BD_RELATIVE_OFFSET_OFF)?;
            let store_offset = read_u64(d, BD_STORE_OFFSET_OFF)?;
            let flags = read_u32(d, BD_FLAGS_OFF)?;
            if flags & BD_FLAG_NOT_USED != 0 {
                continue;
            }
            // An all-zero descriptor (the common padding at the tail of a
            // block list's last block, past its real entries) isn't a real
            // record -- nothing in the format marks the end of the used
            // entries within a block otherwise.
            if original_offset == 0 && relative_offset == 0 && store_offset == 0 && flags == 0 {
                continue;
            }
            let is_forwarder = flags & BD_FLAG_FORWARDER != 0;
            let is_overlay = flags & BD_FLAG_OVERLAY != 0;
            let overlay_bitmap = is_overlay
                .then(|| read_u32(d, BD_ALLOCATION_BITMAP_OFF))
                .transpose()?;

            let mut effective_original = original_offset;
            if !is_overlay {
                if let Some(fwd) = resolved.reverse.remove(&effective_original) {
                    effective_original = fwd.original_offset;
                    if is_forwarder && effective_original == relative_offset {
                        continue; // degenerate self-loop -- spec says ignore
                    }
                }
            }
            if is_overlay {
                let bits = overlay_bitmap.unwrap_or(0);
                if let Some(existing) = resolved.blocks.get_mut(&effective_original) {
                    match (existing.overlay_bitmap, existing.overlay) {
                        // Overlays of one block add sectors to the first.
                        (Some(b), _) => existing.overlay_bitmap = Some(b | bits),
                        (None, Some((at, b))) => existing.overlay = Some((at, b | bits)),
                        // A base: the overlay goes over it, never in its place.
                        (None, None) => existing.overlay = Some((store_offset, bits)),
                    }
                    continue;
                }
            }
            // A base after an overlay alone keeps it over itself.
            let overlay = resolved
                .blocks
                .get(&effective_original)
                .and_then(|e| e.overlay_bitmap.map(|b| (e.store_offset, b)));
            let desc = BlockDescriptor {
                original_offset: effective_original,
                relative_offset,
                store_offset,
                is_forwarder,
                overlay_bitmap,
                overlay: if is_overlay { None } else { overlay },
            };
            resolved.blocks.insert(effective_original, desc);
            if is_forwarder {
                resolved.reverse.insert(relative_offset, desc);
            }
        }
        block_offset = read_u64(&raw, STORE_BLOCK_NEXT_OFFSET_OFF)?;
    }

    resolved.current_bitmap =
        read_bitmap_chain(source, partition_offset, cat.current_bitmap_offset)?;
    resolved.previous_bitmap =
        read_bitmap_chain(source, partition_offset, cat.previous_bitmap_offset)?;
    Ok(resolved)
}

/// Bitmap blocks chain the same way a catalog/store block list does (128
/// byte header, next-offset at the same position, payload after) -- not
/// explicit in the format document for bitmaps specifically, but the only
/// consistent reading given every other VSS block-sized structure follows
/// it and a volume's real bitmap (one bit per 16384-byte block) routinely
/// needs more than one block's worth of payload to hold in full.
fn read_bitmap_chain(
    source: &dyn DataSource,
    partition_offset: u64,
    mut offset: u64,
) -> Result<Vec<u8>, ForensicsError> {
    let mut bitmap = Vec::new();
    let mut seen = HashSet::new();
    while offset != 0 {
        visit_once(&mut seen, offset)?;
        let raw = read_at(source, partition_offset + offset, BLOCK_SIZE as usize)?;
        bitmap.extend_from_slice(&raw[STORE_BLOCK_HEADER_SIZE..]);
        offset = read_u64(&raw, STORE_BLOCK_NEXT_OFFSET_OFF)?;
    }
    Ok(bitmap)
}

fn block_marked_free(bitmap: &[u8], block_index: u64) -> bool {
    let byte = bitmap.get((block_index / 8) as usize).copied().unwrap_or(0);
    byte & (1 << (block_index % 8)) != 0
}

/// Where the bytes covering `offset` (always the start of a whole VSS
/// block -- callers only ever ask this once per block) actually live, for
/// the shadow copy at `stores[target]` given the full chain `stores`
/// (target first, most recent last -- see [`VssSnapshotSource`]'s own doc
/// comment for why the whole chain is needed to resolve any one store in
/// it). Implements `libvshadow`'s own "Reading snapshot data" algorithm,
/// reproduced verbatim in the module's doc comment, one branch at a time.
#[derive(Debug, PartialEq, Eq)]
enum BlockSource {
    /// Read from the live volume at this absolute (volume-relative) offset.
    LiveVolume(u64),
    /// Read from a store's own preserved data at this absolute offset.
    StoreData(u64),
    /// Never allocated at the time of the target snapshot -- all zeros.
    Zero,
    /// The 512-byte sectors set in `sectors` at `at` (a store's data), the
    /// others from `base`.
    Overlaid {
        at: u64,
        sectors: u32,
        base: Box<BlockSource>,
    },
}

fn resolve_block(stores: &[ResolvedStore], target: usize, offset: u64) -> BlockSource {
    let store = &stores[target];
    if let Some(desc) = store.blocks.get(&offset) {
        if let Some(sectors) = desc.overlay_bitmap {
            return BlockSource::Overlaid {
                at: desc.store_offset,
                sectors,
                base: Box::new(resolve_undescribed(stores, target, offset)),
            };
        }
        let base = if desc.is_forwarder {
            match stores.get(target + 1) {
                Some(_) => resolve_block(stores, target + 1, desc.relative_offset),
                // A forwarder with nothing to forward to shouldn't occur in
                // a well-formed catalog; read the live volume rather than
                // fail the whole snapshot over one malformed descriptor.
                None => BlockSource::LiveVolume(offset),
            }
        } else {
            BlockSource::StoreData(desc.store_offset)
        };
        return match desc.overlay {
            Some((at, sectors)) => BlockSource::Overlaid {
                at,
                sectors,
                base: Box::new(base),
            },
            None => base,
        };
    }
    resolve_undescribed(stores, target, offset)
}

/// [`resolve_block`] for a block `stores[target]` has no descriptor of.
fn resolve_undescribed(stores: &[ResolvedStore], target: usize, offset: u64) -> BlockSource {
    let store = &stores[target];
    if target + 1 < stores.len() {
        return resolve_block(stores, target + 1, offset);
    }

    // `store` (== `stores[target]`) is the most recent store in the chain
    // and has no descriptor for this block at all.
    let block_index = offset / BLOCK_SIZE;
    if store.reverse.contains_key(&offset) {
        // Some entry in this store forwarded *away from* this exact offset
        // at some point -- proof the block was touched, even though no
        // descriptor for it survived consolidation. Not safe to assume
        // "never touched" (zero-fill) from that; read the live volume.
        return BlockSource::LiveVolume(offset);
    }
    let free_now = block_marked_free(&store.current_bitmap, block_index);
    let free_before =
        store.previous_bitmap.is_empty() || block_marked_free(&store.previous_bitmap, block_index);
    if free_now && free_before {
        return BlockSource::Zero;
    }
    BlockSource::LiveVolume(offset)
}

// --- reading helpers ---------------------------------------------------

fn read_at(source: &dyn DataSource, offset: u64, len: usize) -> Result<Vec<u8>, ForensicsError> {
    let mut buf = vec![0u8; len];
    let n = source.read_at(offset, &mut buf).map_err(io_err)?;
    if n < len {
        return Err(vss_err(format!(
            "truncated read at {offset:#x}: expected {len} bytes, got {n}"
        )));
    }
    Ok(buf)
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, ForensicsError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| vss_err("truncated u32 field"))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, ForensicsError> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| vss_err("truncated u64 field"))
}

/// A standard Windows/COM GUID: `data1`/`data2`/`data3` little-endian,
/// `data4`'s 8 bytes verbatim -- the layout every Windows structure (and
/// this format) stores a GUID in, distinct from APFS's plain big-endian 16
/// bytes (see `crate::apfs::read_uuid`).
fn read_guid(b: &[u8], off: usize) -> Result<String, ForensicsError> {
    let g = b
        .get(off..off + 16)
        .ok_or_else(|| vss_err("truncated GUID field"))?;
    let data1 = u32::from_le_bytes(g[0..4].try_into().unwrap());
    let data2 = u16::from_le_bytes(g[4..6].try_into().unwrap());
    let data3 = u16::from_le_bytes(g[6..8].try_into().unwrap());
    Ok(format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    ))
}

/// Every VSS chain (catalog, store block list, bitmap) follows on-disk
/// next-offsets: a revisited offset is a cycle in corrupt/crafted data and
/// would otherwise loop forever. Distinct offsets are distinct blocks of the
/// volume, so a cycle-free chain is bounded by the volume's own size.
fn visit_once(seen: &mut HashSet<u64>, offset: u64) -> Result<(), ForensicsError> {
    if seen.insert(offset) {
        Ok(())
    } else {
        Err(vss_err(format!("cyclic VSS block chain at {offset:#x}")))
    }
}

fn vss_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::Vss(msg.into())
}

fn io_err(e: std::io::Error) -> ForensicsError {
    ForensicsError::Vss(format!("read error: {e}"))
}

/// One shadow copy, reconstructed as its own [`DataSource`] -- feed this
/// straight into [`crate::filesystem::FileSystemRegistry::mount`] and it
/// detects/reads NTFS exactly as it would a live volume, since that's
/// genuinely what these bytes are: the volume as it stood at snapshot
/// time, not a special "snapshot view" the filesystem reader needs to know
/// about.
///
/// Holds the **whole chain** from the target snapshot through to the most
/// recent one (`stores[0]` is the target, `stores.last()` the most recent)
/// -- not just the target's own store. [`resolve_block`] needs the whole
/// chain: a block the target snapshot never itself recorded a change for
/// may still need walking forward through newer stores (see the module's
/// own "Reading snapshot data" doc comment) before falling back to the
/// live volume.
pub struct VssSnapshotSource {
    parent: Arc<dyn DataSource>,
    partition_offset: u64,
    stores: Vec<ResolvedStore>,
    metadata: SourceMetadata,
}

impl VssSnapshotSource {
    /// Re-reads and resolves `store_guid`'s own chain fresh from `parent` --
    /// cheap enough (a handful of 16 KiB blocks per store even on a large
    /// volume) that, like [`crate::filesystem::ntfs::NtfsFs`] being
    /// remounted on every command, there's no reason to try to cache this
    /// across calls.
    pub fn new(
        parent: Arc<dyn DataSource>,
        partition_offset: u64,
        store_guid: &str,
        display_name: String,
    ) -> Result<Self, ForensicsError> {
        let catalog = read_catalog(parent.as_ref(), partition_offset)?;
        let target_index = catalog
            .iter()
            .position(|s| s.guid == store_guid)
            .ok_or_else(|| vss_err(format!("shadow copy {store_guid} not found")))?;
        let size_bytes = catalog[target_index].size_bytes;

        let stores = catalog[target_index..]
            .iter()
            .map(|cat| resolve_store(parent.as_ref(), partition_offset, cat))
            .collect::<Result<Vec<_>, _>>()?;

        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::VssSnapshot,
            origin_path: None,
            size: size_bytes,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Ok(Self {
            parent,
            partition_offset,
            stores,
            metadata,
        })
    }
}

impl VssSnapshotSource {
    /// `dest.len()` bytes of the block `source` describes, from `in_block`.
    /// What the catalog says is stored but the image does not hold (cut
    /// short) is an error, never zeros.
    fn read_block(&self, source: &BlockSource, in_block: usize, dest: &mut [u8]) -> io::Result<()> {
        const SECTOR: usize = 512;
        match source {
            BlockSource::Zero => dest.fill(0),
            BlockSource::LiveVolume(o) | BlockSource::StoreData(o) => {
                let abs = self.partition_offset + o + in_block as u64;
                let got = self.parent.read_range(abs..abs + dest.len() as u64)?;
                if got.len() < dest.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("shadow copy data past the end of the image at {abs:#x}"),
                    ));
                }
                dest.copy_from_slice(&got);
            }
            BlockSource::Overlaid { at, sectors, base } => {
                let mut i = 0;
                while i < dest.len() {
                    let pos = in_block + i;
                    let sector = pos / SECTOR;
                    let end = (dest.len()).min((sector + 1) * SECTOR - in_block);
                    let part = &mut dest[i..end];
                    if sector < 32 && sectors & (1 << sector) != 0 {
                        self.read_block(&BlockSource::StoreData(*at), pos, part)?;
                    } else {
                        self.read_block(base, pos, part)?;
                    }
                    i = end;
                }
            }
        }
        Ok(())
    }
}

impl DataSource for VssSnapshotSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.metadata.size.saturating_sub(offset);
        let capped_len = (buf.len() as u64).min(remaining) as usize;
        if capped_len == 0 {
            return Ok(0);
        }
        let mut done = 0usize;
        while done < capped_len {
            let pos = offset + done as u64;
            let block_start = pos - pos % BLOCK_SIZE;
            let in_block = (pos - block_start) as usize;
            let want = (capped_len - done).min(BLOCK_SIZE as usize - in_block);
            let dest = &mut buf[done..done + want];
            let source = resolve_block(&self.stores, 0, block_start);
            self.read_block(&source, in_block, dest)?;
            done += want;
        }
        Ok(done)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn block_size_hint(&self) -> u32 {
        BLOCK_SIZE as u32
    }
}

#[cfg(test)]
mod tests;
