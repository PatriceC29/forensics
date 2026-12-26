//! HFS+ / HFSX (Mac OS Extended, cahier des charges §8/§9, Phase 6 first
//! slice). Hand-written, like FAT/exFAT/ext2/3/4 -- decided explicitly with
//! the user in favor of the two young-but-real third-party crates
//! (`apfs`/`hfsplus`, `Dil4rd/dpp`, MIT) that were also considered, even
//! though the catalog file's B*-tree carries real risk (the same class of
//! risk that justified reaching for the `ntfs` crate instead of hand-
//! rolling NTFS's own $I30 B+-tree). Verified field-by-field against
//! Apple's TN1150 "HFS Plus Volume Format" (the authoritative Apple
//! Developer Archive copy, not a lossy third-party summary -- see
//! `HISTORY.md`), not from memory.
//!
//! **Everything on disk is big-endian** (TN1150: "All multi-byte integer
//! values are stored in big-endian format") -- the one HFS+-specific detail
//! most likely to bite a reader ported carelessly from FAT/ext/NTFS, all of
//! which are little-endian.
//!
//! **The catalog is one shared B*-tree for every directory on the volume**,
//! not a per-directory structure like FAT's cluster chain or ext's linked
//! dirent list -- every file/folder record for every directory lives in the
//! same tree, keyed by `(parentID, name)`, with a directory's own children
//! guaranteed contiguous once found (TN1150: "The file and folder records
//! for the children are all consecutive in the catalog"). Listing a
//! directory therefore means: descend the tree to the first record with
//! that `parentID`, then walk forward through leaf nodes (`fLink`) collecting
//! every record that still has it, stopping at the first one that doesn't.
//!
//! **B-tree navigation deliberately avoids Apple's exact case-insensitive
//! Unicode comparator** (`FastUnicodeCompare`, a large fixed fold table --
//! reimplementing it byte-for-byte is exactly the kind of subtlety that, if
//! ever slightly wrong, would silently route a descent into the wrong
//! subtree and drop directories or files with no error at all). Instead,
//! every index-node descent decision compares **only the `parentID` field**
//! (a plain, unfolded `u32` -- the real key's own primary sort component,
//! so this is always exact, never an approximation) to find a leaf at or
//! before the target range, then the leaf-forward walk collects the whole
//! contiguous run for that `parentID` with no further comparison needed.
//! Name comparison only ever happens *after* landing on that already-narrow
//! run, to pick one specific sibling by name (`find_child`) -- there, the
//! shared [`super::NameCompare`] applies the volume's *own* rule: standard
//! HFS+ is always case-insensitive, while HFSX says so in its catalog's own
//! `keyCompareType` (`kHFSBinaryCompare` = case-sensitive, so `Rapport.doc`
//! and `rapport.doc` are genuinely two files there). Case-insensitive
//! matching folds the whole of Unicode, not just ASCII. What it still does
//! *not* do is normalize: HFS+ stores decomposed names, so a composed `é`
//! typed in a path won't match a decomposed one on disk -- a narrow,
//! documented limitation (see `TODO.md`), not a silent tree-navigation bug,
//! since descent itself never compares names at all.
//!
//! **CNID → path resolution goes through the catalog's own thread
//! records** (`kHFSPlusFolderThreadRecord`/`kHFSPlusFileThreadRecord`,
//! keyed by `(own_cnid, "")` -- an empty name always sorts first, so it's
//! unambiguous and found by the exact same `parentID`-only descent as
//! everything else): [`DirEntry::address`] `hfsplus:<cnid>` resolves via
//! this record for its recorded parent, then a normal children lookup finds
//! the real folder/file record. The root folder is not special-cased at
//! all here -- it has an ordinary catalog record keyed by
//! `(kHFSRootParentID=1, volume_name)`, found by the same machinery.
//!
//! **Known scope limits, documented rather than silently missing**:
//! - **The Extents Overflow file's own fork is resolved from its 8 inline
//!   extents only**, never through a further overflow lookup (a
//!   self-referential edge case -- the overflow file needing its own
//!   overflow record -- real but exceptionally rare in practice).
//! - **No resource-fork exposure** -- only the data fork is read; a
//!   resource fork (icons, `com.apple.ResourceFork`-flavored content) is
//!   parsed from the catalog record but never opened as its own stream.
//! - **No Attributes B-tree / extended attributes** (`com.apple.decmpfs`
//!   transparent decompression included) -- TN1150 confirms it's optional
//!   and structurally just a third B-tree of the same shape, but its own
//!   key/record layout wasn't needed for this first pass.
//! - **`scan_unreachable` stays at its default no-op** (deleted-file
//!   recovery): unlike NTFS/ext, HFS+ keeps no separate inode/MFT-style
//!   table to sweep -- a deleted catalog record simply vanishes from the
//!   B*-tree immediately, recoverable (if at all) only by inspecting dead
//!   space inside already-read tree nodes, a real sub-project of its own
//!   left for later rather than half-done here.

#[cfg(test)]
mod tests;

mod btree;
mod catalog;

use btree::*;
use catalog::*;

use std::io;
use std::sync::{Arc, OnceLock};

use super::container::{
    element_metadata, LazySource, StaticContainer, StaticEntry, RESOURCE_FORK_CONTENT,
};
use super::decmpfs;
use super::{
    finder_tag_metadata_fields, format_xattr_value, path_segments, ChildInfo, ChildKind, DirEntry,
    FileSystem, FileSystemParser, FsCreated, FsInfo, FsProperty, MetadataField, NameCompare,
    RawStream, RunFileSource, TimeBasis,
};
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

// --- Volume Header (512 bytes at byte offset 1024) -----------------------
const VH_OFFSET: u64 = 1024;
const VH_SIZE: usize = 512;
const VH_SIGNATURE: usize = 0;
/// Volume header `attributes` bits (TN1150).
/// BSD `UF_COMPRESSED` in a catalog record's `ownerFlags`: the file is stored
/// compressed (`com.apple.decmpfs`), its data fork empty.
const UF_COMPRESSED: u8 = 0x20;
const VH_ATTR_UNMOUNTED: u32 = 1 << 8;
const VH_ATTR_INCONSISTENT: u32 = 1 << 11;
const VH_ATTR_JOURNALED: u32 = 1 << 13;
const VH_ATTR_SOFTWARE_LOCK: u32 = 1 << 15;
const VH_VERSION: usize = 2;
const VH_ATTRIBUTES: usize = 4;
const VH_LAST_MOUNTED_VERSION: usize = 8;
// createDate (local time -- the only one, TN1150), modifyDate, backupDate,
// checkedDate (all GMT), consecutive u32s.
const VH_CREATE_DATE: usize = 16;
const VH_FILE_COUNT: usize = 32; // then folderCount at 36
const VH_BLOCK_SIZE: usize = 40;
const VH_TOTAL_BLOCKS: usize = 44;
const VH_FREE_BLOCKS: usize = 48;
const VH_NEXT_CATALOG_ID: usize = 64;
const VH_WRITE_COUNT: usize = 68;
const VH_ALLOCATION_FILE: usize = 112;
const VH_EXTENTS_FILE: usize = 192;
const VH_CATALOG_FILE: usize = 272;
const VH_ATTRIBUTES_FILE: usize = 352;

const SIG_HFSPLUS: u16 = 0x482B; // "H+"
const SIG_HFSX: u16 = 0x4858; // "HX"

// --- HFSPlusForkData (80 bytes: logicalSize u64, clumpSize u32 (unused),
// totalBlocks u32, then 8x HFSPlusExtentDescriptor) -------------------------
const FD_LOGICAL_SIZE: usize = 0;
const FD_TOTAL_BLOCKS: usize = 12;
const FD_EXTENTS: usize = 16;
const FD_SIZE: usize = 80;

// --- BTNodeDescriptor (14 bytes, start of every node) ---------------------
const BT_FLINK: usize = 0;
const BT_KIND: usize = 8;
const BT_NUM_RECORDS: usize = 10;
const BT_DESC_SIZE: usize = 14;

const KIND_LEAF: i8 = -1;
const KIND_INDEX: i8 = 0;
const KIND_HEADER: i8 = 1;

// --- BTHeaderRec (starts right after BTNodeDescriptor, in node 0 only) ----
const BTH_ROOT_NODE: usize = BT_DESC_SIZE + 2;
const BTH_NODE_SIZE: usize = BT_DESC_SIZE + 18;
/// `BTHeaderRec.keyCompareType`, right after the 1-byte `btreeType` at +36.
/// Offset corroborated by the two anchors above, both already verified
/// against real volumes: TN1150's field order puts `rootNode` at +2 and
/// `nodeSize` at +18, which this layout reproduces exactly.
const BTH_KEY_COMPARE_TYPE: usize = BT_DESC_SIZE + 37;

/// `kHFSBinaryCompare` -- HFSX only: names sort and compare as raw
/// big-endian Unicode, i.e. the volume is **case-sensitive**.
const KEY_COMPARE_BINARY: u8 = 0xBC;

// --- Catalog records -------------------------------------------------------
const REC_FOLDER: i16 = 1;
const REC_FILE: i16 = 2;
const REC_FOLDER_THREAD: i16 = 3;
const REC_FILE_THREAD: i16 = 4;

// HFSPlusCatalogFolder (record data, after the key)
const CF_FOLDER_ID: usize = 8;
const CF_CREATE_DATE: usize = 12;
const CF_CONTENT_MOD_DATE: usize = 16;
const CF_ATTRIBUTE_MOD_DATE: usize = 20;
const CF_ACCESS_DATE: usize = 24;
const CF_BACKUP_DATE: usize = 28;
const CF_PERMISSIONS: usize = 32; // HFSPlusBSDInfo, 16 bytes
const CF_MIN_SIZE: usize = CF_PERMISSIONS + BSD_INFO_SIZE;

// HFSPlusCatalogFile (record data, after the key)
const CFI_FLAGS: usize = 2;
const CFI_FILE_ID: usize = 8;
const CFI_CREATE_DATE: usize = 12;
const CFI_CONTENT_MOD_DATE: usize = 16;
const CFI_ATTRIBUTE_MOD_DATE: usize = 20;
const CFI_ACCESS_DATE: usize = 24;
const CFI_BACKUP_DATE: usize = 28;
const CFI_PERMISSIONS: usize = 32; // HFSPlusBSDInfo, 16 bytes
                                   // FileInfo (16 bytes, TN1150 "userInfo") -- the classic Mac OS four-char
                                   // type/creator codes and the original Finder flag bits (kIsInvisible,
                                   // kIsAlias, ...), both stable, publicly documented ABI unchanged since
                                   // classic Mac OS. Folders have their own `FolderInfo` at the same offset
                                   // (window bounds/view state) with no type/creator equivalent -- not read,
                                   // since it carries nothing a forensic reader needs beyond what's already
                                   // exposed for a folder.
const CFI_USER_INFO: usize = 48;
const UI_FILE_TYPE: usize = 0;
const UI_FILE_CREATOR: usize = 4;
const UI_FINDER_FLAGS: usize = 8;
// ExtendedFileInfo (16 bytes, TN1150 "finderInfo") -- only
// `extendedFinderFlags` is read; the rest is reserved/alias-related.
const CFI_FINDER_INFO: usize = 64;
const FI_EXTENDED_FINDER_FLAGS: usize = 8;
const CFI_TEXT_ENCODING: usize = 80;
const CFI_DATA_FORK: usize = 88;
const CFI_MIN_SIZE: usize = CFI_DATA_FORK + FD_SIZE;
// The resource fork sits right after the data fork -- both `HFSPlusForkData`
// (80 bytes each). Reading it needs the record's *full* on-disk length
// (248 bytes), well past `CFI_MIN_SIZE` above; `CFI_MIN_SIZE` itself stays
// unchanged so an older/shorter/truncated record keeps behaving exactly as
// before, simply without this and the other fields below it.
const CFI_RESOURCE_FORK: usize = CFI_DATA_FORK + FD_SIZE;

// HFSPlusBSDInfo (16 bytes, at CF_PERMISSIONS/CFI_PERMISSIONS in both
// records): ownerID u32, groupID u32, adminFlags u8, ownerFlags u8,
// fileMode u16, then a 4-byte union (iNodeNum/linkCount/rawDevice).
const BSD_OWNER_ID: usize = 0;
const BSD_GROUP_ID: usize = 4;
const BSD_ADMIN_FLAGS: usize = 8;
const BSD_OWNER_FLAGS: usize = 9;
const BSD_FILE_MODE: usize = 10;
const BSD_SPECIAL: usize = 12;
const BSD_INFO_SIZE: usize = 16;

const S_IFCHR: u16 = 0x2000;
const S_IFBLK: u16 = 0x6000;

const FLAG_LOCKED: u16 = 0x0001;
const S_IFMT: u16 = 0xF000;
const S_IFLNK: u16 = 0xA000;

// HFSPlusCatalogThread (record data, after the key)
const CT_PARENT_ID: usize = 4;
const CT_NODE_NAME: usize = 8;
const CT_MIN_SIZE: usize = CT_NODE_NAME + 2;

// --- Extents overflow key (HFSPlusExtentKey, 12 bytes incl. keyLength) ---
const EK_FORK_TYPE: usize = 2;
const EK_FILE_ID: usize = 4;
const EK_START_BLOCK: usize = 8;

const FORK_TYPE_DATA: u8 = 0;
/// The resource fork's `forkType` in an extents-overflow key -- a fragmented
/// fork's extents past the record's own eight are filed under this.
const FORK_TYPE_RESOURCE: u8 = 0xFF;

// --- Attributes B-tree key (HFSPlusAttrKey, 14 bytes + name incl. keyLength)
// -- offsets confirmed empirically this session against a real Apple-written
// volume (`hdiutil create -fs "Case-sensitive Journaled HFS+"`, a real
// `xattr -w`): a hand-decoded key/record byte-for-byte, not from a doc alone
// (Apple's own public `hfs_format.h` header text disagrees with what's
// actually on disk for the inline-data record below -- see `AR_INLINE_DATA`).
const AK_FILE_ID: usize = 4;
const AK_NAME_LEN: usize = 12;
const AK_NAME: usize = 14;

// --- Attributes file data records (union HFSPlusAttrRecord) -----------------
const AR_TYPE_INLINE_DATA: u32 = 0x10;
const AR_TYPE_FORK_DATA: u32 = 0x20;
const AR_TYPE_EXTENTS: u32 = 0x30;
/// Inline-data record: recordType(4)@0, reserved(4)@4, **a second 4-byte
/// reserved/unknown field@8** (present on disk; absent from Apple's own
/// `HFSPlusAttrInlineData` struct text -- confirmed against libyal's
/// independent reverse-engineering, then verified byte-for-byte against a
/// real volume, module doc above), logicalSize(4)@12, data@16.
const AR_INLINE_DATA_SIZE: usize = 12;
const AR_INLINE_DATA_BYTES: usize = 16;
/// Fork-data record: recordType(4)@0, reserved(4)@4, `HFSPlusForkData`
/// (80 bytes, same shape as a volume-header fork descriptor)@8.
const AR_FORK_DESCRIPTOR: usize = 8;

// --- Reserved CNIDs (TN1150) -----------------------------------------------
const CNID_ROOT_FOLDER: u32 = 2;
const CNID_CATALOG_FILE: u32 = 4;
/// `kHFSAttributesFileID` -- the Attributes B-tree's own file, when the
/// volume has one at all (module doc: optional per TN1150).
const CNID_ATTRIBUTES_FILE: u32 = 8;

/// Traversal caps, guarding against a corrupt (or crafted) tree whose node
/// pointers form a cycle -- neither loop below can otherwise terminate.
/// Both are far above anything a real volume produces.
const MAX_BTREE_DEPTH: u32 = 64;
const MAX_LEAF_HOPS: usize = 1 << 20;
const CNID_ALLOCATION_FILE: u32 = 6;

/// `"HFS+"`/`"HFSX"` if the signature at `start + 1024` matches, cheap
/// probe (just the 2-byte signature, no full volume-header parse) used by
/// `partition::detect_filesystem` to label an `Apple_HFS`/GPT "Apple HFS"
/// partition's detected filesystem column -- mirrors
/// `apfs::looks_like_container`'s own role for an APFS partition.
pub fn probe_signature(source: &dyn DataSource, start: u64) -> Option<&'static str> {
    let mut buf = [0u8; 2];
    let n = source.read_at(start + VH_OFFSET, &mut buf).ok()?;
    if n < 2 {
        return None;
    }
    match u16::from_be_bytes(buf) {
        SIG_HFSPLUS => Some("HFS+"),
        SIG_HFSX => Some("HFSX"),
        _ => None,
    }
}

pub struct HfsPlusParser;

impl FileSystemParser for HfsPlusParser {
    fn name(&self) -> &'static str {
        "HFS+"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        parse_volume_header(source).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let vh = parse_volume_header(source.as_ref())?;

        // The Extents Overflow file's own fork is resolved from its inline
        // extents only (module doc: a self-referential overflow-of-the-
        // overflow-file case, real but exceptionally rare, documented as a
        // known limit rather than chased).
        let extents_runs = inline_runs(&vh.extents_file, vh.block_size);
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
            vh.block_size,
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

        let attributes = if vh.attributes_file.total_blocks > 0 {
            let attrs_runs = resolve_fork_runs(
                extents_source.as_ref(),
                &extents_tree,
                vh.block_size,
                CNID_ATTRIBUTES_FILE,
                FORK_TYPE_DATA,
                &vh.attributes_file,
            )?;
            let attrs_source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
                Arc::clone(&source),
                attrs_runs,
                vh.attributes_file.logical_size,
                "Attributes file".to_string(),
                None,
                None,
                None,
            ));
            let attrs_tree = read_btree_header(attrs_source.as_ref())?;
            Some((attrs_source, attrs_tree))
        } else {
            None
        };

        Ok(Box::new(HfsPlusFs {
            source,
            vh,
            catalog_source,
            catalog_tree,
            extents_source,
            extents_tree,
            attributes,
            link_dirs: Default::default(),
        }))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ForkData {
    logical_size: u64,
    total_blocks: u32,
    /// `(startBlock, blockCount)`, up to 8 inline extents; an unused
    /// trailing slot has `blockCount == 0`.
    extents: [(u32, u32); 8],
}

fn parse_fork_data(b: &[u8]) -> ForkData {
    let mut extents = [(0u32, 0u32); 8];
    for (i, slot) in extents.iter_mut().enumerate() {
        let off = FD_EXTENTS + i * 8;
        *slot = (u32be(b, off), u32be(b, off + 4));
    }
    ForkData {
        logical_size: u64be(b, FD_LOGICAL_SIZE),
        total_blocks: u32be(b, FD_TOTAL_BLOCKS),
        extents,
    }
}

/// The 8 inline extents only, ignoring `total_blocks` -- used for the
/// Extents Overflow file's own fork (module doc: never chases its own
/// overflow) and as the first stage of [`resolve_fork_runs`] for everything
/// else.
fn inline_runs(fork: &ForkData, block_size: u32) -> Vec<(u64, u64)> {
    let bs = block_size as u64;
    fork.extents
        .iter()
        .take_while(|&&(_, count)| count != 0)
        .map(|&(start, count)| (start as u64 * bs, count as u64 * bs))
        .collect()
}

struct VolumeHeader {
    is_hfsx: bool,
    block_size: u32,
    total_blocks: u32,
    free_blocks: u32,
    /// `fileCount` + `folderCount`: progress-bar estimate only.
    entry_count: u64,
    /// Everything else the header records, shown in the volume's properties.
    version: u16,
    attributes: u32,
    last_mounted_version: [u8; 4],
    /// createDate (local time), modifyDate, backupDate, checkedDate.
    dates: [u32; 4],
    file_count: u32,
    folder_count: u32,
    next_catalog_id: u32,
    write_count: u32,
    allocation_file: ForkData,
    extents_file: ForkData,
    catalog_file: ForkData,
    /// `total_blocks == 0` means this volume has no Attributes B-tree at all
    /// (TN1150: optional) -- callers check that before trying to open it.
    attributes_file: ForkData,
}

fn parse_volume_header(source: &dyn DataSource) -> Result<VolumeHeader, ForensicsError> {
    let raw = source
        .read_range(VH_OFFSET..VH_OFFSET + VH_SIZE as u64)
        .map_err(io_err)?;
    if raw.len() < VH_SIZE {
        return Err(fs_err("HFS+ volume header too short"));
    }
    let is_hfsx = match u16be(&raw, VH_SIGNATURE) {
        SIG_HFSPLUS => false,
        SIG_HFSX => true,
        _ => return Err(fs_err("not an HFS+/HFSX volume")),
    };
    let block_size = u32be(&raw, VH_BLOCK_SIZE);
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(fs_err("implausible HFS+ block size"));
    }
    Ok(VolumeHeader {
        is_hfsx,
        block_size,
        total_blocks: u32be(&raw, VH_TOTAL_BLOCKS),
        free_blocks: u32be(&raw, VH_FREE_BLOCKS),
        entry_count: u32be(&raw, VH_FILE_COUNT) as u64 + u32be(&raw, VH_FILE_COUNT + 4) as u64,
        version: u16be(&raw, VH_VERSION),
        attributes: u32be(&raw, VH_ATTRIBUTES),
        last_mounted_version: raw[VH_LAST_MOUNTED_VERSION..VH_LAST_MOUNTED_VERSION + 4]
            .try_into()
            .unwrap(),
        dates: std::array::from_fn(|i| u32be(&raw, VH_CREATE_DATE + 4 * i)),
        file_count: u32be(&raw, VH_FILE_COUNT),
        folder_count: u32be(&raw, VH_FILE_COUNT + 4),
        next_catalog_id: u32be(&raw, VH_NEXT_CATALOG_ID),
        write_count: u32be(&raw, VH_WRITE_COUNT),
        allocation_file: parse_fork_data(&raw[VH_ALLOCATION_FILE..VH_ALLOCATION_FILE + FD_SIZE]),
        extents_file: parse_fork_data(&raw[VH_EXTENTS_FILE..VH_EXTENTS_FILE + FD_SIZE]),
        catalog_file: parse_fork_data(&raw[VH_CATALOG_FILE..VH_CATALOG_FILE + FD_SIZE]),
        attributes_file: parse_fork_data(&raw[VH_ATTRIBUTES_FILE..VH_ATTRIBUTES_FILE + FD_SIZE]),
    })
}

/// Classic Finder flag bits (`userInfo.finderFlags`) -- a public, long-
/// stable ABI unchanged since classic Mac OS (Carbon's `Finder.h`), not
/// something specific to HFS+ itself. Only the bits with real forensic
/// signal are named; the 3-bit label-color field (`kColor`, bits 1-3) is
/// intentionally left out of this table (a UI label color, not evidence).
const FINDER_FLAG_NAMES: &[(u16, &str)] = &[
    (0x0001, "on desktop"),
    (0x0040, "shared (multi-user launch)"),
    (0x0100, "has been inited by the Finder"),
    (0x0400, "has custom icon"),
    (0x0800, "stationery"),
    (0x1000, "name locked"),
    (0x2000, "has bundle"),
    (0x4000, "invisible"),
    (0x8000, "alias"),
];

pub(super) fn finder_flag_names(flags: u16) -> Vec<&'static str> {
    FINDER_FLAG_NAMES
        .iter()
        .filter(|&&(bit, _)| flags & bit != 0)
        .map(|&(_, name)| name)
        .collect()
}

/// An `OSType` (`fileType`/`fileCreator`) as TN1150/Carbon tools always
/// display it: the 4 raw bytes read as ASCII when every one is printable
/// (the overwhelming common case -- `"TEXT"`, `"ttxt"`, ...), falling back
/// to hex for the rare binary/non-printable code.
pub(super) fn format_ostype(raw: [u8; 4]) -> String {
    if raw.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        String::from_utf8_lossy(&raw).into_owned()
    } else {
        format!("0x{:02X}{:02X}{:02X}{:02X}", raw[0], raw[1], raw[2], raw[3])
    }
}

// --- The mounted filesystem ---------------------------------------------------

pub struct HfsPlusFs {
    source: Arc<dyn DataSource>,
    vh: VolumeHeader,
    catalog_source: Arc<dyn DataSource>,
    catalog_tree: BTreeInfo,
    extents_source: Arc<dyn DataSource>,
    extents_tree: BTreeInfo,
    /// `None` when the volume has no Attributes B-tree at all (`VolumeHeader::
    /// attributes_file`'s own doc comment) -- an older/minimal HFS+ volume,
    /// not an error.
    attributes: Option<(Arc<dyn DataSource>, BTreeInfo)>,
    /// CNIDs of the two hidden folders holding hard links' real records
    /// ([`FILE_LINKS_DIR`], [`DIR_LINKS_DIR`]), looked up once.
    link_dirs: [OnceLock<Option<u32>>; 2],
}

/// TN1150 hard links: a link is a small file record (type `hlnk`, creator
/// `hfs+`; a directory link -- Time Machine -- `fdrp`/`MACS`) whose BSD
/// `special` is a link reference number; the real record is
/// `iNode<number>` in [`FILE_LINKS_DIR`] (`dir_<number>` in
/// [`DIR_LINKS_DIR`]), at the root. Every name of the file then lists,
/// opens and is identified (`address`) as that one real record.
const FILE_LINKS_DIR: &str = "\0\0\0\0HFS+ Private Data";
const DIR_LINKS_DIR: &str = ".HFS+ Private Directory Data\r";

impl HfsPlusFs {
    /// `child` itself, or -- for a hard link -- the record it stands for,
    /// under the link's own name; `true` when it was a link. A link whose
    /// target can't be found stays as it is (§22).
    fn resolve_link(&self, child: CatalogChild) -> (CatalogChild, bool) {
        let CatalogChild::File { name, file } = &child else {
            return (child, false);
        };
        let kind = match (file.file_type.as_ref(), file.file_creator.as_ref()) {
            (Some(b"hlnk"), Some(b"hfs+")) => 0,
            (Some(b"fdrp"), Some(b"MACS")) => 1,
            _ => return (child, false),
        };
        let (dir, wanted) = if kind == 0 {
            (FILE_LINKS_DIR, format!("iNode{}", file.bsd.special))
        } else {
            (DIR_LINKS_DIR, format!("dir_{}", file.bsd.special))
        };
        let dir_id = *self.link_dirs[kind].get_or_init(|| {
            self.children(CNID_ROOT_FOLDER)
                .ok()?
                .into_iter()
                .find_map(|c| match c {
                    CatalogChild::Folder { name, folder } if name == dir => Some(folder.folder_id),
                    _ => None,
                })
        });
        let case_sensitive = self.name_compare() == NameCompare::Sensitive;
        let target = dir_id.and_then(|id| {
            catalog_find(
                self.catalog_source.as_ref(),
                &self.catalog_tree,
                id,
                &wanted,
                case_sensitive,
            )
            // A read error falls back to listing the folder; a clean miss
            // (the target really is gone) doesn't -- that listing is what
            // made a folder of links take ~19 s per 5 000.
            .or_else(|_| {
                Ok::<_, ForensicsError>(
                    self.children(id)?
                        .into_iter()
                        .find(|c| child_name(c) == Some(&wanted)),
                )
            })
            .ok()
            .flatten()
        });
        match target {
            Some(CatalogChild::File { file, .. }) if kind == 0 => (
                CatalogChild::File {
                    name: name.clone(),
                    file,
                },
                true,
            ),
            Some(CatalogChild::Folder { folder, .. }) if kind == 1 => (
                CatalogChild::Folder {
                    name: name.clone(),
                    folder,
                },
                true,
            ),
            _ => (child, false),
        }
    }

    fn children(&self, parent: u32) -> Result<Vec<CatalogChild>, ForensicsError> {
        catalog_children(self.catalog_source.as_ref(), &self.catalog_tree, parent)
    }

    /// `cnid`'s own extended attributes (§9 "Métadonnées", the extended-
    /// attributes table) -- `Vec::new()` when the volume has no Attributes
    /// B-tree at all, or on any read failure (best-effort extra detail,
    /// never something the rest of the listing depends on).
    fn attribute_fields(&self, cnid: u32) -> Vec<MetadataField> {
        let Some((source, tree)) = &self.attributes else {
            return Vec::new();
        };
        attribute_records(source.as_ref(), tree, cnid).unwrap_or_default()
    }

    /// `(true parent CNID, own name)` for `cnid`'s own thread record.
    fn thread(&self, cnid: u32) -> Result<Option<(u32, String)>, ForensicsError> {
        for c in self.children(cnid)? {
            if let CatalogChild::Thread { true_parent, name } = c {
                return Ok(Some((true_parent, name)));
            }
        }
        Ok(None)
    }

    fn volume_label(&self) -> Result<Option<String>, ForensicsError> {
        Ok(self.thread(CNID_ROOT_FOLDER)?.map(|(_, name)| name))
    }

    /// Resolves path segments to the CNID of the folder they name (root for
    /// `[]`).
    fn resolve_dir(&self, segments: &[&str]) -> Result<u32, ForensicsError> {
        let cmp = self.name_compare();
        let mut cur = CNID_ROOT_FOLDER;
        for seg in segments {
            let hit = self.children(cur)?.into_iter().find_map(|c| {
                if !child_name(&c).is_some_and(|n| cmp.eq(n, seg)) {
                    return None;
                }
                match self.resolve_link(c).0 {
                    CatalogChild::Folder { folder, .. } => Some(folder.folder_id),
                    _ => None,
                }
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
            .map(|c| self.resolve_link(c).0)
            .ok_or_else(|| fs_err(format!("no such entry: {want_name}")))
    }

    /// Resolves [`DirEntry::address`] (`hfsplus:<cnid>`) to its own record,
    /// via its thread record's recorded parent (module doc).
    fn record_by_cnid(&self, cnid: u32) -> Result<CatalogChild, ForensicsError> {
        let (true_parent, _name) = self
            .thread(cnid)?
            .ok_or_else(|| fs_err(format!("no such HFS+ record: cnid {cnid}")))?;
        self.children(true_parent)?
            .into_iter()
            .find(|c| match c {
                CatalogChild::Folder { folder, .. } => folder.folder_id == cnid,
                CatalogChild::File { file, .. } => file.file_id == cnid,
                CatalogChild::Thread { .. } => false,
            })
            // A link's own CNID (an address recorded before links were
            // followed) still reaches the real record.
            .map(|c| self.resolve_link(c).0)
            .ok_or_else(|| fs_err(format!("no such HFS+ record: cnid {cnid}")))
    }

    fn open_child_content(
        &self,
        child: CatalogChild,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        match child {
            CatalogChild::File { file, .. } => {
                if let Some((value, _)) = self.decmpfs_of(&file) {
                    return self.open_compressed(&file, &value);
                }
                let runs = resolve_fork_runs(
                    self.extents_source.as_ref(),
                    &self.extents_tree,
                    self.vh.block_size,
                    file.file_id,
                    FORK_TYPE_DATA,
                    &file.data_fork,
                )?;
                Ok(Box::new(RunFileSource::new(
                    Arc::clone(&self.source),
                    runs,
                    file.data_fork.logical_size,
                    format!("cnid {}", file.file_id),
                    hfs_datetime(file.create),
                    hfs_datetime(file.content_mod),
                    hfs_datetime(file.access),
                )))
            }
            // A directory has no dedicated fork of its own (module doc: no
            // per-directory byte range exists at all, unlike FAT/ext/NTFS) --
            // its "raw content" (§9: "as if it were a plain file") is
            // synthesized as the real on-disk bytes of its own catalog
            // records, the same role NTFS's `$I30` raw bytes play for
            // `open_directory_bytes` there: genuine structural bytes, not a
            // fabricated stand-in.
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

    /// The inline value of the extended attribute `wanted` of `cnid` (a value
    /// stored as its own fork -- too large to embed -- is not resolved).
    fn attribute_value(&self, cnid: u32, wanted: &str) -> Option<Vec<u8>> {
        let (source, tree) = self.attributes.as_ref()?;
        let start = btree_lower_bound(source.as_ref(), tree, cnid, &attr_key_file_id).ok()?;
        let mut found = None;
        btree_collect(
            source.as_ref(),
            tree,
            start,
            &|node, key_start| Ok(attr_key_file_id(node, key_start)? == cnid),
            &mut |node, key_start, data_start| {
                if found.is_none()
                    && attr_key_name(node, key_start).is_ok_and(|n| n == wanted)
                    && u32be_at(node, data_start)? == AR_TYPE_INLINE_DATA
                {
                    found = inline_data_bytes(node, data_start).map(<[u8]>::to_vec);
                }
                Ok(())
            },
        )
        .ok()?;
        found
    }

    /// A compressed file's whole `com.apple.decmpfs` value and its header.
    /// Only a file flagged `UF_COMPRESSED` is looked up at all, so an
    /// ordinary listing costs no attribute-tree read per file.
    fn decmpfs_of(&self, file: &CatalogFile) -> Option<(Vec<u8>, decmpfs::Header)> {
        if file.bsd.owner_flags & UF_COMPRESSED == 0 {
            return None;
        }
        let value = self.attribute_value(file.file_id, decmpfs::DECMPFS_XATTR)?;
        let header = decmpfs::parse_header(&value)?;
        Some((value, header))
    }

    /// `file`'s resource fork read through its own extents (empty when it
    /// has none) -- resolved when called, so a caller listing many forks
    /// wraps it in a [`LazySource`].
    fn resource_fork_source(
        &self,
        file: &CatalogFile,
    ) -> Result<Arc<dyn DataSource>, ForensicsError> {
        let fork = file.resource_fork.unwrap_or_default();
        Self::fork_source(
            &self.source,
            self.extents_source.as_ref(),
            &self.extents_tree,
            self.vh.block_size,
            file,
            &fork,
            FORK_TYPE_RESOURCE,
            format!("cnid {} resource fork", file.file_id),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fork_source(
        volume: &Arc<dyn DataSource>,
        extents_source: &dyn DataSource,
        extents_tree: &BTreeInfo,
        block_size: u32,
        file: &CatalogFile,
        fork: &ForkData,
        fork_type: u8,
        name: String,
    ) -> Result<Arc<dyn DataSource>, ForensicsError> {
        let runs = resolve_fork_runs(
            extents_source,
            extents_tree,
            block_size,
            file.file_id,
            fork_type,
            fork,
        )?;
        Ok(Arc::new(RunFileSource::new(
            Arc::clone(volume),
            runs,
            fork.logical_size,
            name,
            hfs_datetime(file.create),
            hfs_datetime(file.content_mod),
            hfs_datetime(file.access),
        )))
    }

    /// A compressed file's decompressed content (`filesystem::decmpfs`).
    fn open_compressed(
        &self,
        file: &CatalogFile,
        decmpfs_value: &[u8],
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let rsrc = if decmpfs::needs_resource_fork(decmpfs_value) {
            Some(self.resource_fork_source(file)?)
        } else {
            None
        };
        let meta = RunFileSource::new(
            Arc::clone(&self.source),
            Vec::new(),
            0,
            format!("cnid {}", file.file_id),
            hfs_datetime(file.create),
            hfs_datetime(file.content_mod),
            hfs_datetime(file.access),
        );
        decmpfs::open(decmpfs_value, rsrc, meta.metadata().clone())
            .map(|s| Box::new(s) as Box<dyn DataSource>)
            .map_err(|e| fs_err(format!("compressed file (decmpfs): {e}")))
    }

    /// The listing row of a file -- with a compressed file's real size (its
    /// data fork is empty; the decmpfs header says what it decompresses to).
    fn file_entry(&self, name: String, file: &CatalogFile) -> DirEntry {
        let bs = self.vh.block_size;
        let mut e = file_dir_entry(name, file, bs);
        if let Some((_, header)) = self.decmpfs_of(file) {
            let stored = file.resource_fork.map_or(0, |f| f.total_blocks as u64);
            e.logical_size = header.uncompressed_size;
            e.physical_size += stored * bs as u64;
            e.clusters_used += stored;
            e.attributes.push("compressed");
        }
        e
    }

    fn read_runs(&self, runs: &[(u64, u64)]) -> Result<Vec<u8>, ForensicsError> {
        let mut out = Vec::new();
        for &(off, len) in runs {
            out.extend_from_slice(&self.source.read_range(off..off + len).map_err(io_err)?);
        }
        Ok(out)
    }

    /// Free allocation blocks as byte runs, from the Allocation File's own
    /// bitmap (one bit per block, MSB-first within each byte -- TN1150's own
    /// general bit-numbering convention, bit 0 = block 0 = the byte's most
    /// significant bit).
    fn free_space_runs(&self) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let alloc_runs = resolve_fork_runs(
            self.extents_source.as_ref(),
            &self.extents_tree,
            self.vh.block_size,
            CNID_ALLOCATION_FILE,
            FORK_TYPE_DATA,
            &self.vh.allocation_file,
        )?;
        let bitmap = self.read_runs(&alloc_runs)?;
        let bs = self.vh.block_size as u64;
        let mut runs: Vec<(u64, u64)> = Vec::new();
        // Bounded by the bitmap actually read (blocks past it count as
        // allocated anyway, see below).
        let covered = (self.vh.total_blocks as u64).min(bitmap.len() as u64 * 8);
        for block in 0..covered {
            // A block past the end of a short-read bitmap is treated as
            // allocated, never free -- a read failure must never make a
            // real block look spuriously recoverable.
            let byte = bitmap.get((block / 8) as usize).copied().unwrap_or(0xFF);
            let allocated = (byte >> (7 - block % 8)) & 1 != 0;
            if !allocated {
                match runs.last_mut() {
                    Some((off, len)) if *off + *len == block * bs => *len += bs,
                    _ => runs.push((block * bs, bs)),
                }
            }
        }
        Ok(runs)
    }

    fn virtual_root_entries(&self) -> Vec<DirEntry> {
        let mk = |name: &str, size: u64| DirEntry {
            time_basis: None,
            children: None,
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
            address: format!("hfsplus:virtual:{name}"),
        };
        vec![
            mk("Volume Header", VH_SIZE as u64),
            mk("Catalog file", self.vh.catalog_file.logical_size),
            mk("Extents overflow file", self.vh.extents_file.logical_size),
            mk("Allocation file", self.vh.allocation_file.logical_size),
            mk(
                "Free space",
                self.vh.free_blocks as u64 * self.vh.block_size as u64,
            ),
        ]
    }

    fn open_virtual_root_file(
        &self,
        name: &str,
    ) -> Result<Option<Box<dyn DataSource>>, ForensicsError> {
        let one = |runs: Vec<(u64, u64)>, size: u64, name: &str| {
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
            "Volume Header" => Ok(Some(Box::new(one(
                vec![(VH_OFFSET, VH_SIZE as u64)],
                VH_SIZE as u64,
                name,
            )))),
            "Catalog file" => {
                let runs = resolve_fork_runs(
                    self.extents_source.as_ref(),
                    &self.extents_tree,
                    self.vh.block_size,
                    CNID_CATALOG_FILE,
                    FORK_TYPE_DATA,
                    &self.vh.catalog_file,
                )?;
                Ok(Some(Box::new(one(
                    runs,
                    self.vh.catalog_file.logical_size,
                    name,
                ))))
            }
            "Extents overflow file" => Ok(Some(Box::new(one(
                inline_runs(&self.vh.extents_file, self.vh.block_size),
                self.vh.extents_file.logical_size,
                name,
            )))),
            "Allocation file" => {
                let runs = resolve_fork_runs(
                    self.extents_source.as_ref(),
                    &self.extents_tree,
                    self.vh.block_size,
                    CNID_ALLOCATION_FILE,
                    FORK_TYPE_DATA,
                    &self.vh.allocation_file,
                )?;
                Ok(Some(Box::new(one(
                    runs,
                    self.vh.allocation_file.logical_size,
                    name,
                ))))
            }
            "Free space" => {
                let runs = self.free_space_runs()?;
                let size: u64 = runs.iter().map(|&(_, l)| l).sum();
                Ok(Some(Box::new(one(runs, size, name))))
            }
            _ => Ok(None),
        }
    }
}

impl FileSystem for HfsPlusFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["locked", "symlink", "compressed", "hard link"]
    }

    /// Standard HFS+ (`H+`) is always case-insensitive. HFSX (`HX`) is the
    /// one that can go either way, and says so in its *catalog's* own
    /// `keyCompareType`: `kHFSBinaryCompare` means names sort as raw
    /// Unicode, i.e. `Rapport.doc` and `rapport.doc` are two different
    /// files on that volume. Read from the volume rather than assumed --
    /// a case-sensitive HFSX volume resolved case-insensitively would hand
    /// back whichever homonym happened to come first in the catalog.
    fn name_compare(&self) -> NameCompare {
        if self.vh.is_hfsx && self.catalog_tree.key_compare == KEY_COMPARE_BINARY {
            NameCompare::Sensitive
        } else {
            NameCompare::Insensitive
        }
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let vh = &self.vh;
        let total_bytes = vh.total_blocks as u64 * vh.block_size as u64;
        let free_bytes = vh.free_blocks as u64 * vh.block_size as u64;
        let mut p = vec![
            FsProperty::byte_count("totalBytes", total_bytes),
            FsProperty::bytes("blockSize", vh.block_size as u64),
            FsProperty::number("totalBlocks", vh.total_blocks as u64),
            FsProperty::ratio("freeBlocks", vh.free_blocks as u64, vh.total_blocks as u64),
            FsProperty::number("hfsFiles", vh.file_count as u64),
            FsProperty::number("hfsFolders", vh.folder_count as u64),
            FsProperty::number("hfsVersion", vh.version as u64),
            FsProperty::flag(
                "hfsCaseSensitive",
                self.name_compare() == NameCompare::Sensitive,
            ),
            FsProperty::flag("hfsJournaled", vh.attributes & VH_ATTR_JOURNALED != 0),
            FsProperty::flag("hfsCleanUnmount", vh.attributes & VH_ATTR_UNMOUNTED != 0),
            FsProperty::flag(
                "hfsBootInconsistent",
                vh.attributes & VH_ATTR_INCONSISTENT != 0,
            ),
            FsProperty::flag(
                "hfsSoftwareLocked",
                vh.attributes & VH_ATTR_SOFTWARE_LOCK != 0,
            ),
        ];
        // `lastMountedVersion`: a 4-char tag ("10.0" Mac OS X, "HFSJ"
        // journaled, "fsck", "8.10" classic) naming the last implementation
        // that mounted the volume.
        let tag: String = vh
            .last_mounted_version
            .iter()
            .filter(|b| b.is_ascii_graphic())
            .map(|&b| b as char)
            .collect();
        if !tag.is_empty() {
            p.push(FsProperty::text("hfsLastMountedBy", tag));
        }
        for (key, secs) in [
            ("hfsModified", vh.dates[1]),
            ("hfsBackup", vh.dates[2]),
            ("hfsChecked", vh.dates[3]),
        ] {
            if let Some(d) = hfs_datetime(secs) {
                p.push(FsProperty::timestamp(key, d));
            }
        }
        p.push(FsProperty::number(
            "hfsNextCatalogId",
            vh.next_catalog_id as u64,
        ));
        p.push(FsProperty::number("hfsWriteCount", vh.write_count as u64));
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: if vh.is_hfsx { "HFSX" } else { "HFS+" }.to_string(),
            label: self.volume_label().ok().flatten(),
            total_bytes,
            used_bytes: total_bytes.saturating_sub(free_bytes),
            free_bytes,
            properties: p,
            created: hfs_datetime(vh.dates[0]).map(|timestamp| FsCreated {
                timestamp,
                source: "volume header (createDate)".to_string(),
                basis: TimeBasis::Local,
            }),
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let segments = path_segments(path);
        let folder_id = self.resolve_dir(&segments)?;
        let mut out: Vec<DirEntry> = self
            .children(folder_id)?
            .into_iter()
            .filter_map(|c| {
                let (c, linked) = self.resolve_link(c);
                let mut e = match c {
                    CatalogChild::Folder { name, folder } => folder_dir_entry(name, &folder),
                    CatalogChild::File { name, file } => self.file_entry(name, &file),
                    CatalogChild::Thread { .. } => return None,
                };
                if linked {
                    e.attributes.push("hard link");
                }
                Some(e)
            })
            .map(|mut e| {
                e.extended_attributes = self.attribute_fields(e.node_id as u32);
                e
            })
            .collect();
        if segments.is_empty() {
            out.extend(self.virtual_root_entries());
        }
        out.sort_by(|a, b| {
            a.virtual_file
                .cmp(&b.virtual_file)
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
            if address.is_none_or(|a| a.starts_with("hfsplus:virtual:")) {
                if let Some(v) = self.open_virtual_root_file(name)? {
                    return Ok(v);
                }
            }
        }
        let child = match address.and_then(parse_address) {
            Some(cnid) => self.record_by_cnid(cnid)?,
            None if segments.is_empty() => self.record_by_cnid(CNID_ROOT_FOLDER)?,
            None => self.find_child(&segments)?,
        };
        self.open_child_content(child)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.vh.entry_count)
    }

    /// A file's resource fork (`:rsrc`), opened through its own extents --
    /// including any past the record's eight inline ones, filed in the
    /// extents-overflow tree under fork type `0xFF`.
    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        let Some(cnid) = parse_address(address) else {
            return Ok(None);
        };
        let CatalogChild::File { file, .. } = self.record_by_cnid(cnid)? else {
            return Ok(None);
        };
        if file.resource_fork.is_none_or(|f| f.logical_size == 0) {
            return Ok(None);
        }
        let stored = self.resource_fork_source(&file)?;
        // The fork of a *compressed* file holds its compressed blocks: like
        // any compressed data it reads decompressed (lazily -- a volume
        // inventory lists every fork), while its stored bytes are the
        // element's "Données brutes".
        let compression = self
            .decmpfs_of(&file)
            .filter(|(value, _)| decmpfs::needs_resource_fork(value));
        let (source, raw, attributes, nested): (Arc<dyn DataSource>, _, _, _) = match compression {
            Some((value, header)) => {
                let blocks = Arc::clone(&stored);
                let content = LazySource::new(
                    ":rsrc".to_string(),
                    header.uncompressed_size,
                    true,
                    move || {
                        let meta =
                            element_metadata(":rsrc".to_string(), header.uncompressed_size, true);
                        decmpfs::open(&value, Some(Arc::clone(&blocks)), meta)
                            .map(|s| Arc::new(s) as Arc<dyn DataSource>)
                            .map_err(|e| fs_err(format!("compressed resource fork (decmpfs): {e}")))
                    },
                );
                (
                    Arc::new(content),
                    vec![RawStream {
                        label: "Resource fork".to_string(),
                        source: stored,
                    }],
                    vec!["resource fork", "compressed"],
                    None,
                )
            }
            // An ordinary fork may be a classic resource fork: decoded on
            // demand (`resource_fork`), entered from the `(?)` chevron.
            None => (
                stored,
                Vec::new(),
                vec!["resource fork"],
                Some(RESOURCE_FORK_CONTENT),
            ),
        };
        Ok(Some(Box::new(StaticContainer::new(vec![StaticEntry {
            raw,
            name: ":rsrc".to_string(),
            address: "rsrc".to_string(),
            attributes,
            source,
            nested,
        }]))))
    }

    /// A compressed file's stored form: its (empty) data fork -- shown even
    /// though it holds nothing, it is what the file's own record points at --,
    /// the `com.apple.decmpfs` attribute (header, and the data itself for the
    /// small types) and the resource fork holding the compressed blocks.
    /// Anything else is stored as it reads: no streams.
    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let segments = path_segments(path);
        let child = match address.and_then(parse_address) {
            Some(cnid) => self.record_by_cnid(cnid)?,
            None if segments.is_empty() => return Ok(Vec::new()),
            None => self.find_child(&segments)?,
        };
        let CatalogChild::File { file, .. } = child else {
            return Ok(Vec::new());
        };
        let Some((value, _)) = self.decmpfs_of(&file) else {
            return Ok(Vec::new());
        };
        let data_fork = Self::fork_source(
            &self.source,
            self.extents_source.as_ref(),
            &self.extents_tree,
            self.vh.block_size,
            &file,
            &file.data_fork,
            FORK_TYPE_DATA,
            format!("cnid {} data fork", file.file_id),
        )?;
        let mut streams = vec![
            RawStream {
                label: "Data fork".to_string(),
                source: data_fork,
            },
            RawStream {
                label: decmpfs::DECMPFS_XATTR.to_string(),
                source: Arc::new(OwnedBytesSource::new(
                    value,
                    decmpfs::DECMPFS_XATTR.to_string(),
                )),
            },
        ];
        if file.resource_fork.is_some_and(|f| f.logical_size > 0) {
            streams.push(RawStream {
                label: "Resource fork".to_string(),
                source: self.resource_fork_source(&file)?,
            });
        }
        Ok(streams)
    }

    fn root_address(&self) -> String {
        format!("hfsplus:{CNID_ROOT_FOLDER}")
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
                CatalogChild::Folder { name, folder } => Some(folder_dir_entry(name, &folder)),
                CatalogChild::File { name, file } => Some(self.file_entry(name, &file)),
                CatalogChild::Thread { .. } => None,
            })
            .map(|mut e| {
                e.extended_attributes = self.attribute_fields(e.node_id as u32);
                e
            })
            .collect())
    }
}

fn folder_dir_entry(name: String, f: &CatalogFolder) -> DirEntry {
    DirEntry {
        time_basis: None,
        children: None,
        name,
        is_dir: true,
        logical_size: 0,
        physical_size: 0,
        created: hfs_datetime(f.create),
        modified: hfs_datetime(f.content_mod),
        accessed: hfs_datetime(f.access),
        attributes: Vec::new(),
        node_id: f.folder_id as u64,
        clusters_used: 0,
        deleted: false,
        recovery_status: None,
        virtual_file: false,
        filesystem_metadata: bsd_metadata_fields(&f.bsd)
            .into_iter()
            .chain(hfs_extra_date_fields(f.attribute_mod, f.backup))
            .collect(),
        extended_attributes: Vec::new(),
        address: format!("hfsplus:{}", f.folder_id),
    }
}

fn file_dir_entry(name: String, file: &CatalogFile, block_size: u32) -> DirEntry {
    let mut attributes = Vec::new();
    if file.flags & FLAG_LOCKED != 0 {
        attributes.push("locked");
    }
    if file.bsd.file_mode & S_IFMT == S_IFLNK {
        attributes.push("symlink");
    }
    // The resource fork is the file's own second fork, not an xattr: it
    // only counts as a child when it holds something (the usual case for a
    // file no classic/Carbon software touched is an empty one).
    let children = file
        .resource_fork
        .as_ref()
        .is_some_and(|f| f.logical_size > 0)
        .then_some(ChildInfo {
            kind: ChildKind::ResourceFork,
            count: Some(1),
        });
    DirEntry {
        time_basis: None,
        children,
        name,
        is_dir: false,
        logical_size: file.data_fork.logical_size,
        physical_size: file.data_fork.total_blocks as u64 * block_size as u64,
        created: hfs_datetime(file.create),
        modified: hfs_datetime(file.content_mod),
        accessed: hfs_datetime(file.access),
        attributes,
        node_id: file.file_id as u64,
        clusters_used: file.data_fork.total_blocks as u64,
        deleted: false,
        recovery_status: None,
        virtual_file: false,
        filesystem_metadata: bsd_metadata_fields(&file.bsd)
            .into_iter()
            .chain(hfs_extra_date_fields(file.attribute_mod, file.backup))
            .chain(file_metadata_fields(file))
            .collect(),
        extended_attributes: Vec::new(),
        address: format!("hfsplus:{}", file.file_id),
    }
}

fn parse_address(addr: &str) -> Option<u32> {
    addr.strip_prefix("hfsplus:")?.parse().ok()
}

/// HFS+ dates are seconds since 1904-01-01 00:00:00 **GMT** (TN1150 --
/// unlike classic HFS, which used local time) -- a plain epoch-shift, no
/// timezone conversion of its own, matching [`DirEntry`]'s "naive wall-clock
/// string" convention the same way `ext::ext_datetime` treats a real Unix
/// UTC timestamp.
pub(super) fn hfs_datetime(secs: u32) -> Option<String> {
    if secs == 0 {
        return None;
    }
    crate::dates::text(i64::from(secs) - 2_082_844_800)
}

// The plain accessors below index directly and therefore panic past the
// end of the buffer -- only ever call them where the bounds are already
// established (a fixed-size struct whose length was checked once up front,
// e.g. `parse_catalog_file` after its `CFI_MIN_SIZE` guard). Anywhere an
// offset is derived from on-disk data -- a record offset, a key length --
// use the `*_at` variants instead: §22 says a structural anomaly must come
// back as a `ForensicsError`, never as a panic, and a corrupt B-tree node
// is exactly that (a two-byte corruption in a record-offset table used to
// reach `u32be` past the end of the node).
fn u16be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn u32be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64be(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}

fn u8_at(b: &[u8], off: usize) -> Result<u8, ForensicsError> {
    b.get(off).copied().ok_or_else(|| oob("byte"))
}
fn u16be_at(b: &[u8], off: usize) -> Result<u16, ForensicsError> {
    let s = b.get(off..off + 2).ok_or_else(|| oob("u16"))?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}
fn u32be_at(b: &[u8], off: usize) -> Result<u32, ForensicsError> {
    let s = b.get(off..off + 4).ok_or_else(|| oob("u32"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn oob(what: &str) -> ForensicsError {
    fs_err(format!(
        "corrupt HFS+ structure: {what} read past the end of a node"
    ))
}
fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}
fn io_err(e: io::Error) -> ForensicsError {
    ForensicsError::FileSystem(format!("read error: {e}"))
}

/// A directory's synthesized raw content ([`HfsPlusFs::open_child_content`]),
/// owned outright rather than backed by a run-list -- same tiny shape as
/// every other module's own copy of this (`ext::OwnedBytesSource`,
/// `ntfs::OwnedBytesSource`), matching this codebase's convention of small
/// per-module helpers over a forced shared abstraction for something this
/// small.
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
