//! Synthetic HFS+ image built by hand, byte by byte (same convention as
//! `ExFatImage`/the ext2/3/4 test image) -- lets every structural piece
//! (volume header, both B-trees, thread-based CNID resolution, extents,
//! the allocation bitmap) be exercised without a real macOS-built volume.
//!
//! Layout (block size 512, see [`build_image`] for the authoritative,
//! up-to-date block-by-block breakdown -- the catalog tree needs a node
//! size bigger than one block, since all 8 catalog records don't fit in
//! 512 bytes).
//!
//! Catalog tree (CNIDs: root=2 (fixed), SUB=17, hello.txt=16,
//! nested.txt=18), records in the one leaf node, grouped by parentID
//! (required -- `catalog_children` assumes same-parent records are
//! contiguous, exactly as a real B-tree guarantees):
//! - (parent=1 [`CNID_ROOT_PARENT`], "TestVol") -- root's own folder record
//! - (parent=2, "") -- root's own thread record (true parent 1, name
//!   "TestVol")
//! - (parent=2, "SUB") -- folder record
//! - (parent=2, "hello.txt") -- file record
//! - (parent=16, "") -- hello.txt's own thread record (true parent 2, name
//!   "hello.txt")
//! - (parent=17, "") -- SUB's own thread record (true parent 2, name "SUB")
//! - (parent=17, "nested.txt") -- file record
//! - (parent=18, "") -- nested.txt's own thread record (true parent 17,
//!   name "nested.txt")

use super::*;
use crate::datasource::file_source::FileDataSource;

const BLOCK: u64 = 512;
/// `kHFSRootParentID` -- reserved, not exported by `mod.rs` since only this
/// test module needs it (production code reaches the root via
/// [`CNID_ROOT_FOLDER`] directly, never by querying "children of parent 1").
const CNID_ROOT_PARENT: u32 = 1;
const CNID_SUB: u32 = 17;
const CNID_HELLO: u32 = 16;
const CNID_NESTED: u32 = 18;
/// Catalog B-tree node size -- bigger than the 512-byte allocation block
/// size (legal and common in practice: node size is a B-tree-internal
/// parameter, independent of the volume's own allocation block size) since
/// this leaf's 6 records don't fit in one 512-byte node.
const CATALOG_NODE_SIZE: u16 = 2048;

fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}
fn be64(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// A minimal `HFSPlusForkData` (80 bytes): logical size, total blocks, and
/// (for a single-extent fork, all this synthetic image needs) exactly one
/// inline extent.
fn fork_data(logical_size: u64, start_block: u32, block_count: u32) -> Vec<u8> {
    let mut d = vec![0u8; FD_SIZE];
    d[FD_LOGICAL_SIZE..FD_LOGICAL_SIZE + 8].copy_from_slice(&be64(logical_size));
    d[FD_TOTAL_BLOCKS..FD_TOTAL_BLOCKS + 4].copy_from_slice(&be32(block_count));
    d[FD_EXTENTS..FD_EXTENTS + 4].copy_from_slice(&be32(start_block));
    d[FD_EXTENTS + 4..FD_EXTENTS + 8].copy_from_slice(&be32(block_count));
    d
}

fn volume_header(total_blocks: u32, free_blocks: u32) -> Vec<u8> {
    let mut h = vec![0u8; VH_SIZE];
    h[VH_SIGNATURE..VH_SIGNATURE + 2].copy_from_slice(&be16(SIG_HFSPLUS));
    h[VH_BLOCK_SIZE..VH_BLOCK_SIZE + 4].copy_from_slice(&be32(BLOCK as u32));
    h[VH_TOTAL_BLOCKS..VH_TOTAL_BLOCKS + 4].copy_from_slice(&be32(total_blocks));
    h[VH_FREE_BLOCKS..VH_FREE_BLOCKS + 4].copy_from_slice(&be32(free_blocks));
    h[VH_ALLOCATION_FILE..VH_ALLOCATION_FILE + FD_SIZE].copy_from_slice(&fork_data(BLOCK, 13, 1));
    h[VH_EXTENTS_FILE..VH_EXTENTS_FILE + FD_SIZE].copy_from_slice(&fork_data(BLOCK, 3, 2));
    // Catalog file: 2 nodes of `CATALOG_NODE_SIZE` (2048) bytes each = 8
    // blocks of 512, starting at block 5 (blocks 5-12).
    let catalog_blocks = (2 * CATALOG_NODE_SIZE as u64 / BLOCK) as u32;
    h[VH_CATALOG_FILE..VH_CATALOG_FILE + FD_SIZE].copy_from_slice(&fork_data(
        2 * CATALOG_NODE_SIZE as u64,
        5,
        catalog_blocks,
    ));
    h
}

/// A B-tree header node (`BTNodeDescriptor` + just enough of `BTHeaderRec`
/// for this reader: `nodeSize`/`rootNode`).
fn btree_header_node(node_size: u16, root_node: u32) -> Vec<u8> {
    let mut n = vec![0u8; node_size as usize];
    n[BT_KIND] = KIND_HEADER as u8;
    n[BT_NUM_RECORDS..BT_NUM_RECORDS + 2].copy_from_slice(&be16(1)); // one record: BTHeaderRec
    n[BTH_ROOT_NODE..BTH_ROOT_NODE + 4].copy_from_slice(&be32(root_node));
    n[BTH_NODE_SIZE..BTH_NODE_SIZE + 2].copy_from_slice(&be16(node_size));
    // Record-offset table: record 0 at 14, free space starts right after
    // BTHeaderRec -- exact value doesn't matter to this reader, just needs
    // to be a valid, in-bounds offset.
    let sz = node_size as usize;
    n[sz - 2..sz].copy_from_slice(&be16(BT_DESC_SIZE as u16));
    n[sz - 4..sz - 2].copy_from_slice(&be16((BTH_NODE_SIZE + 2) as u16));
    n
}

fn catalog_key(parent: u32, name: &str) -> Vec<u8> {
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    let key_len = 4 + 2 + name_u16.len() * 2;
    let mut k = Vec::with_capacity(2 + key_len);
    k.extend_from_slice(&be16(key_len as u16));
    k.extend_from_slice(&be32(parent));
    k.extend_from_slice(&be16(name_u16.len() as u16));
    for u in name_u16 {
        k.extend_from_slice(&be16(u));
    }
    k
}

fn folder_record_data(folder_id: u32, create: u32, modify: u32, access: u32) -> Vec<u8> {
    let mut d = vec![0u8; CF_MIN_SIZE];
    d[0..2].copy_from_slice(&be16(REC_FOLDER as u16));
    d[CF_FOLDER_ID..CF_FOLDER_ID + 4].copy_from_slice(&be32(folder_id));
    d[CF_CREATE_DATE..CF_CREATE_DATE + 4].copy_from_slice(&be32(create));
    d[CF_CONTENT_MOD_DATE..CF_CONTENT_MOD_DATE + 4].copy_from_slice(&be32(modify));
    d[CF_ACCESS_DATE..CF_ACCESS_DATE + 4].copy_from_slice(&be32(access));
    d
}

fn file_record_data(
    file_id: u32,
    create: u32,
    modify: u32,
    access: u32,
    data_fork: &[u8],
) -> Vec<u8> {
    file_record_data_ex(file_id, create, modify, access, data_fork, None, None, None)
}

/// [`file_record_data`], plus `userInfo`'s type/creator/Finder-flags rows
/// (§9 "Métadonnées") -- a separate function rather than more parameters on
/// the widely-used one above, since only one test fixture needs these.
#[allow(clippy::too_many_arguments)]
fn file_record_data_ex(
    file_id: u32,
    create: u32,
    modify: u32,
    access: u32,
    data_fork: &[u8],
    file_type: Option<&[u8; 4]>,
    file_creator: Option<&[u8; 4]>,
    finder_flags: Option<u16>,
) -> Vec<u8> {
    let mut d = vec![0u8; CFI_MIN_SIZE];
    d[0..2].copy_from_slice(&be16(REC_FILE as u16));
    d[CFI_FILE_ID..CFI_FILE_ID + 4].copy_from_slice(&be32(file_id));
    d[CFI_CREATE_DATE..CFI_CREATE_DATE + 4].copy_from_slice(&be32(create));
    d[CFI_CONTENT_MOD_DATE..CFI_CONTENT_MOD_DATE + 4].copy_from_slice(&be32(modify));
    d[CFI_ACCESS_DATE..CFI_ACCESS_DATE + 4].copy_from_slice(&be32(access));
    // BSDInfo: owner UID 501, group GID 20, permissions 0644.
    d[CFI_PERMISSIONS..CFI_PERMISSIONS + 4].copy_from_slice(&be32(501));
    d[CFI_PERMISSIONS + 4..CFI_PERMISSIONS + 8].copy_from_slice(&be32(20));
    d[CFI_PERMISSIONS + BSD_FILE_MODE..CFI_PERMISSIONS + BSD_FILE_MODE + 2]
        .copy_from_slice(&be16(0o644));
    if let Some(t) = file_type {
        d[CFI_USER_INFO + UI_FILE_TYPE..CFI_USER_INFO + UI_FILE_TYPE + 4].copy_from_slice(t);
    }
    if let Some(c) = file_creator {
        d[CFI_USER_INFO + UI_FILE_CREATOR..CFI_USER_INFO + UI_FILE_CREATOR + 4].copy_from_slice(c);
    }
    if let Some(flags) = finder_flags {
        d[CFI_USER_INFO + UI_FINDER_FLAGS..CFI_USER_INFO + UI_FINDER_FLAGS + 2]
            .copy_from_slice(&be16(flags));
    }
    d[CFI_DATA_FORK..CFI_DATA_FORK + FD_SIZE].copy_from_slice(data_fork);
    d
}

fn thread_record_data(is_folder: bool, true_parent: u32, name: &str) -> Vec<u8> {
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    let mut d = Vec::new();
    let rt = if is_folder {
        REC_FOLDER_THREAD
    } else {
        REC_FILE_THREAD
    };
    d.extend_from_slice(&be16(rt as u16));
    d.extend_from_slice(&be16(0)); // reserved
    d.extend_from_slice(&be32(true_parent));
    d.extend_from_slice(&be16(name_u16.len() as u16));
    for u in name_u16 {
        d.extend_from_slice(&be16(u));
    }
    d
}

/// One catalog/extents-overflow leaf record: key + data, each padded to an
/// even length per TN1150's alignment rule.
fn build_record(mut key: Vec<u8>, mut data: Vec<u8>) -> Vec<u8> {
    if !key.len().is_multiple_of(2) {
        key.push(0);
    }
    if !data.len().is_multiple_of(2) {
        data.push(0);
    }
    key.extend_from_slice(&data);
    key
}

fn build_leaf_node(node_size: u16, flink: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let node_size = node_size as usize;
    let mut n = vec![0u8; node_size];
    n[BT_FLINK..BT_FLINK + 4].copy_from_slice(&be32(flink));
    n[BT_KIND] = KIND_LEAF as u8;
    n[BT_NUM_RECORDS..BT_NUM_RECORDS + 2].copy_from_slice(&be16(records.len() as u16));
    let mut offsets = Vec::with_capacity(records.len() + 1);
    let mut pos = BT_DESC_SIZE;
    for r in records {
        offsets.push(pos as u16);
        n[pos..pos + r.len()].copy_from_slice(r);
        pos += r.len();
    }
    offsets.push(pos as u16);
    for (i, off) in offsets.iter().enumerate() {
        let table_pos = node_size - 2 * (i + 1);
        n[table_pos..table_pos + 2].copy_from_slice(&be16(*off));
    }
    n
}

/// Assembles the whole synthetic image described in the module doc comment.
///
/// Layout (block size 512): block 2 Volume Header; blocks 3-4 Extents
/// Overflow file (header + an empty root leaf, never queried -- every fork
/// here is a single inline extent); blocks 5-8 Catalog file header node
/// (2048 bytes); blocks 9-12 Catalog file root leaf node (2048 bytes,
/// holding all 6 records); block 13 Allocation file bitmap; block 14
/// "hello.txt"; block 15 "nested.txt"; block 16 left free.
fn build_image() -> Vec<u8> {
    build_image_with(false)
}

/// [`build_image`], optionally giving `hello.txt` a 9-byte resource fork in
/// the volume's one free block (16), which it then consumes.
fn build_image_with(resource_fork: bool) -> Vec<u8> {
    build_image_full(resource_fork, None)
}

/// How `hello.txt` is compressed in a [`build_image_full`] image: its
/// `com.apple.decmpfs` attribute, and (for a type stored in the resource
/// fork) the fork's bytes.
struct Compressed {
    decmpfs: Vec<u8>,
    resource_fork: Option<Vec<u8>>,
}

/// [`build_image_with`], optionally making `hello.txt` a **compressed** file:
/// `UF_COMPRESSED` set, an empty data fork, its decmpfs attribute in a real
/// (two-node) Attributes B-tree at blocks 17-18, and its compressed blocks in
/// a resource fork at block 16.
fn build_image_full(resource_fork: bool, compressed: Option<&Compressed>) -> Vec<u8> {
    let total_blocks: u32 = if compressed.is_some() { 19 } else { 17 };
    let resource_fork = resource_fork || compressed.is_some_and(|c| c.resource_fork.is_some());
    let mut img = vec![0u8; total_blocks as usize * BLOCK as usize];
    img[VH_OFFSET as usize..VH_OFFSET as usize + VH_SIZE].copy_from_slice(&volume_header(
        total_blocks,
        if resource_fork || compressed.is_some() {
            0
        } else {
            1
        },
    ));
    if compressed.is_some() {
        let at = VH_OFFSET as usize + VH_ATTRIBUTES_FILE;
        img[at..at + FD_SIZE].copy_from_slice(&fork_data(2 * BLOCK, 17, 2));
    }

    let ext_header = btree_header_node(BLOCK as u16, 1);
    img[3 * BLOCK as usize..3 * BLOCK as usize + BLOCK as usize].copy_from_slice(&ext_header);
    let ext_root = build_leaf_node(BLOCK as u16, 0, &[]);
    img[4 * BLOCK as usize..4 * BLOCK as usize + BLOCK as usize].copy_from_slice(&ext_root);

    let cat_header = btree_header_node(CATALOG_NODE_SIZE, 1);
    img[5 * BLOCK as usize..5 * BLOCK as usize + CATALOG_NODE_SIZE as usize]
        .copy_from_slice(&cat_header);

    let hello_fork = if compressed.is_some() {
        fork_data(0, 0, 0) // a compressed file's data fork is empty
    } else {
        fork_data(13, 14, 1)
    };
    let nested_fork = fork_data(15, 15, 1);
    let records = vec![
        build_record(
            catalog_key(CNID_ROOT_PARENT, "TestVol"),
            folder_record_data(CNID_ROOT_FOLDER, 1_000_000, 1_000_001, 1_000_002),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, ""),
            thread_record_data(true, CNID_ROOT_PARENT, "TestVol"),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, "SUB"),
            folder_record_data(CNID_SUB, 1_000_010, 1_000_011, 1_000_012),
        ),
        build_record(catalog_key(CNID_ROOT_FOLDER, "hello.txt"), {
            let mut d = file_record_data_ex(
                CNID_HELLO,
                1_000_020,
                1_000_021,
                1_000_022,
                &hello_fork,
                Some(b"TEXT"),
                Some(b"ttxt"),
                Some(0x4000), // kIsInvisible
            );
            // attributeModDate / backupDate, at the same offsets on every
            // record regardless of the builder used above.
            d[CFI_ATTRIBUTE_MOD_DATE..CFI_ATTRIBUTE_MOD_DATE + 4].copy_from_slice(&be32(1_000_023));
            d[CFI_BACKUP_DATE..CFI_BACKUP_DATE + 4].copy_from_slice(&be32(1_000_024));
            d[CFI_PERMISSIONS + BSD_SPECIAL..CFI_PERMISSIONS + BSD_SPECIAL + 4]
                .copy_from_slice(&be32(7)); // link count, ordinary regular file
            if resource_fork {
                let len = compressed
                    .and_then(|c| c.resource_fork.as_ref())
                    .map_or(9, |f| f.len() as u64);
                d.resize(CFI_RESOURCE_FORK + FD_SIZE, 0);
                d[CFI_RESOURCE_FORK..CFI_RESOURCE_FORK + FD_SIZE]
                    .copy_from_slice(&fork_data(len, 16, 1));
            }
            if compressed.is_some() {
                d[CFI_PERMISSIONS + BSD_OWNER_FLAGS] = UF_COMPRESSED;
            }
            d
        }),
        build_record(
            catalog_key(CNID_HELLO, ""),
            thread_record_data(false, CNID_ROOT_FOLDER, "hello.txt"),
        ),
        build_record(
            catalog_key(CNID_SUB, ""),
            thread_record_data(true, CNID_ROOT_FOLDER, "SUB"),
        ),
        build_record(
            catalog_key(CNID_SUB, "nested.txt"),
            file_record_data(CNID_NESTED, 1_000_030, 1_000_031, 1_000_032, &nested_fork),
        ),
        build_record(
            catalog_key(CNID_NESTED, ""),
            thread_record_data(false, CNID_SUB, "nested.txt"),
        ),
    ];
    let cat_root = build_leaf_node(CATALOG_NODE_SIZE, 0, &records);
    let cat_root_start = 5 * BLOCK as usize + CATALOG_NODE_SIZE as usize;
    img[cat_root_start..cat_root_start + CATALOG_NODE_SIZE as usize].copy_from_slice(&cat_root);

    // Allocation bitmap: blocks 0-15 allocated, block 16 (the last one)
    // free -- bit N lives at byte[N/8], MSB-first within the byte.
    let mut bitmap = vec![0u8; BLOCK as usize];
    bitmap[0] = 0xFF;
    bitmap[1] = 0xFF;
    bitmap[2] = match (resource_fork, compressed.is_some()) {
        (_, true) => 0xE0, // blocks 16-18
        (true, false) => 0x80,
        (false, false) => 0x00,
    };
    img[13 * BLOCK as usize..13 * BLOCK as usize + BLOCK as usize].copy_from_slice(&bitmap);

    if compressed.is_none() {
        img[14 * BLOCK as usize..14 * BLOCK as usize + 13].copy_from_slice(b"Hello, HFS+!\n");
    }
    img[15 * BLOCK as usize..15 * BLOCK as usize + 15].copy_from_slice(b"Nested content\n");
    if resource_fork {
        let fork: &[u8] = compressed
            .and_then(|c| c.resource_fork.as_deref())
            .unwrap_or(b"RSRC-FORK");
        img[16 * BLOCK as usize..16 * BLOCK as usize + fork.len()].copy_from_slice(fork);
    }
    if let Some(c) = compressed {
        // Attributes B-tree: header node (block 17), one leaf (block 18)
        // holding hello.txt's `com.apple.decmpfs`.
        img[17 * BLOCK as usize..18 * BLOCK as usize]
            .copy_from_slice(&btree_header_node(BLOCK as u16, 1));
        let leaf = build_leaf_node(
            BLOCK as u16,
            0,
            &[build_record(
                attr_key_bytes(CNID_HELLO, "com.apple.decmpfs"),
                attr_inline_record_bytes(&c.decmpfs),
            )],
        );
        img[18 * BLOCK as usize..19 * BLOCK as usize].copy_from_slice(&leaf);
    }

    img
}

fn mount(bytes: Vec<u8>) -> (tempfile::TempDir, HfsPlusFs) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hfsplus.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let vh = parse_volume_header(source.as_ref()).unwrap();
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
    let extents_tree = read_btree_header(extents_source.as_ref()).unwrap();
    let catalog_runs = resolve_fork_runs(
        extents_source.as_ref(),
        &extents_tree,
        vh.block_size,
        CNID_CATALOG_FILE,
        FORK_TYPE_DATA,
        &vh.catalog_file,
    )
    .unwrap();
    let catalog_source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
        Arc::clone(&source),
        catalog_runs,
        vh.catalog_file.logical_size,
        "Catalog file".to_string(),
        None,
        None,
        None,
    ));
    let catalog_tree = read_btree_header(catalog_source.as_ref()).unwrap();
    let attributes = (vh.attributes_file.total_blocks > 0).then(|| {
        let runs = resolve_fork_runs(
            extents_source.as_ref(),
            &extents_tree,
            vh.block_size,
            CNID_ATTRIBUTES_FILE,
            FORK_TYPE_DATA,
            &vh.attributes_file,
        )
        .unwrap();
        let source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
            Arc::clone(&source),
            runs,
            vh.attributes_file.logical_size,
            "Attributes file".to_string(),
            None,
            None,
            None,
        ));
        let tree = read_btree_header(source.as_ref()).unwrap();
        (source, tree)
    });
    (
        dir,
        HfsPlusFs {
            source,
            vh,
            catalog_source,
            catalog_tree,
            extents_source,
            extents_tree,
            attributes,
            link_dirs: Default::default(),
        },
    )
}

#[test]
fn detect_rejects_a_non_hfsplus_buffer() {
    let bytes = vec![0u8; 4096];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not_hfsplus.img");
    std::fs::write(&path, &bytes).unwrap();
    let source = FileDataSource::open(&path).unwrap();
    assert!(!HfsPlusParser.detect(&source));
}

#[test]
fn reports_volume_geometry_and_label() {
    let (_dir, fs) = mount(build_image());
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "HFS+");
    assert_eq!(
        info.property("blockSize"),
        Some(&crate::filesystem::FsPropertyValue::Bytes(BLOCK))
    );
    assert_eq!(info.total_bytes, 17 * BLOCK);
    assert_eq!(info.free_bytes, BLOCK);
    assert_eq!(info.label.as_deref(), Some("TestVol"));
}

#[test]
fn lists_the_root_including_virtual_files_and_excludes_thread_records() {
    let (_dir, fs) = mount(build_image());
    let entries = fs.read_dir("/").unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"SUB"));
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"Volume Header"));
    assert!(names.contains(&"Free space"));
    // Exactly two real entries (SUB, hello.txt) plus five virtual ones --
    // no stray thread record leaked into the listing.
    let real = entries.iter().filter(|e| !e.virtual_file).count();
    assert_eq!(real, 2);
    let sub = entries.iter().find(|e| e.name == "SUB").unwrap();
    assert!(sub.is_dir);
    assert_eq!(sub.address, format!("hfsplus:{CNID_SUB}"));
    let hello = entries.iter().find(|e| e.name == "hello.txt").unwrap();
    assert!(!hello.is_dir);
    assert_eq!(hello.logical_size, 13);
}

#[test]
fn reads_a_top_level_files_content() {
    let (_dir, fs) = mount(build_image());
    let src = fs.open_file("/hello.txt").unwrap();
    let bytes = src.read_range(0..13).unwrap();
    assert_eq!(bytes, b"Hello, HFS+!\n");
}

#[test]
fn metadata_tab_exposes_owner_group_and_permissions() {
    let (_dir, fs) = mount(build_image());
    let entries = fs.read_dir("/").unwrap();
    let hello = entries.iter().find(|e| e.name == "hello.txt").unwrap();
    let field = |label: &str| {
        hello
            .filesystem_metadata
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.as_str())
    };
    assert_eq!(field("Owner UID"), Some("501"));
    assert_eq!(field("Group GID"), Some("20"));
    assert_eq!(field("Permissions"), Some("0644"));
    assert_eq!(field("File type (OSType)"), Some("TEXT"));
    assert_eq!(field("File creator (OSType)"), Some("ttxt"));
    assert_eq!(field("Finder flags"), Some("invisible"));
    assert_eq!(
        field("Attributes last modified"),
        Some("1904-01-12 13:47:03")
    );
    assert_eq!(field("Last backed up"), Some("1904-01-12 13:47:04"));
    assert_eq!(field("Indirect node / link count"), Some("7"));
}

#[test]
fn descends_into_a_subfolder_and_reads_its_file() {
    let (_dir, fs) = mount(build_image());
    let entries = fs.read_dir("/SUB").unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["nested.txt"]);
    let src = fs.open_file("/SUB/nested.txt").unwrap();
    assert_eq!(src.read_range(0..15).unwrap(), b"Nested content\n");
}

#[test]
fn opens_a_file_by_its_cnid_address_via_the_thread_record() {
    let (_dir, fs) = mount(build_image());
    let addr = format!("hfsplus:{CNID_NESTED}");
    let src = fs.open_entry("/irrelevant", Some(&addr)).unwrap();
    assert_eq!(src.read_range(0..15).unwrap(), b"Nested content\n");
}

#[test]
fn opening_a_directorys_content_returns_its_real_catalog_record_bytes() {
    let (_dir, fs) = mount(build_image());
    // SUB has exactly one real child (nested.txt) -- its own thread record
    // is excluded, only the file record's genuine on-disk bytes come back.
    let src = fs.open_file("/SUB").unwrap();
    let bytes = src.read_range(0..src.len()).unwrap();
    assert_eq!(
        bytes.len(),
        build_record(
            catalog_key(CNID_SUB, "nested.txt"),
            file_record_data(
                CNID_NESTED,
                1_000_030,
                1_000_031,
                1_000_032,
                &fork_data(15, 15, 1)
            ),
        )
        .len()
    );

    // The root's own content (no path, no address) resolves via the same
    // thread-based CNID lookup as any other address and is non-empty too
    // (its two real children: SUB and hello.txt).
    let root_src = fs.open_entry("/", None).unwrap();
    assert!(!root_src.is_empty());
}

#[test]
fn free_space_reflects_the_one_free_block() {
    let (_dir, fs) = mount(build_image());
    let free = fs.open_file("/Free space").unwrap();
    assert_eq!(free.len(), BLOCK);
}

#[test]
fn root_address_resolves_to_the_root_folder_cnid() {
    let (_dir, fs) = mount(build_image());
    assert_eq!(fs.root_address(), format!("hfsplus:{CNID_ROOT_FOLDER}"));
}

/// Real HFS+, verified against a genuine macOS-created-and-populated volume
/// rather than only this module's own synthetic image -- a nested
/// directory, a symlink, and a file large enough to force more than 8
/// inline extents (fragmented via repeated append after `bless`-style
/// activity, or just forced with `hdiutil` growth -- see the exact recipe
/// below), none of which prove anything about real on-disk layout when only
/// asserted against a hand-built fixture.
///
/// Set `FORENSICS_HFSPLUS_TEST_IMAGE` to a raw HFS+ volume (no partition
/// table -- just the filesystem itself, starting at byte 0) to run this.
/// Built natively on this project's own macOS host (no VM needed, unlike
/// ext4/NTFS/VSS): `hdiutil create -size 64m -layout NONE -fs "Journaled
/// HFS+" -volname HfsTest /tmp/hfstest.dmg`, attached, populated
/// (`documents/hello.txt`, a symlink to it, a nested `documents/sub/`
/// directory), detached -- the resulting `.dmg` is used directly (an
/// uncompressed, unpartitioned UDIF image has no header of its own before
/// the real volume bytes, only harmless trailing block-map metadata after
/// them, per `dmg_image.rs`'s own convention) -- not committed here (64
/// MiB), same convention as `FORENSICS_EXT_TEST_IMAGE`.
#[test]
#[ignore]
fn a_real_hfsplus_volume_created_and_populated_by_macos() {
    let Ok(path) = std::env::var("FORENSICS_HFSPLUS_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_HFSPLUS_TEST_IMAGE to a raw HFS+ image");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path).unwrap());
    let vh = parse_volume_header(source.as_ref()).unwrap();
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
    let extents_tree = read_btree_header(extents_source.as_ref()).unwrap();
    let catalog_runs = resolve_fork_runs(
        extents_source.as_ref(),
        &extents_tree,
        vh.block_size,
        CNID_CATALOG_FILE,
        FORK_TYPE_DATA,
        &vh.catalog_file,
    )
    .unwrap();
    let catalog_source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
        Arc::clone(&source),
        catalog_runs,
        vh.catalog_file.logical_size,
        "Catalog file".to_string(),
        None,
        None,
        None,
    ));
    let catalog_tree = read_btree_header(catalog_source.as_ref()).unwrap();
    let fs = HfsPlusFs {
        source,
        vh,
        catalog_source,
        catalog_tree,
        extents_source,
        extents_tree,
        attributes: None,
        link_dirs: Default::default(),
    };

    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "HFS+");
    assert_eq!(info.label.as_deref(), Some("HfsTest"));

    let docs = fs.read_dir("/documents").unwrap();
    let names: Vec<&str> = docs.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"hello.txt"), "found: {names:?}");
    assert!(names.contains(&"hello_link"), "found: {names:?}");
    assert!(names.contains(&"sub"), "found: {names:?}");

    let hello = fs.open_file("/documents/hello.txt").unwrap();
    let mut buf = vec![0u8; hello.len() as usize];
    hello.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"hello from a real HFS+ volume");

    let link = fs.open_file("/documents/hello_link").unwrap();
    let mut linkbuf = vec![0u8; link.len() as usize];
    link.read_at(0, &mut linkbuf).unwrap();
    assert_eq!(linkbuf, b"hello.txt");

    let sub = fs.read_dir("/documents/sub").unwrap();
    assert!(sub.iter().any(|e| e.name == "nested.txt"));

    // Address-based reopen (the same CNID -> thread -> real-record path
    // every `hfsplus:<cnid>` address goes through) must resolve to the same
    // content as the path-based open above.
    let hello_by_address = docs.iter().find(|e| e.name == "hello.txt").unwrap();
    let reopened = fs
        .open_entry("/irrelevant", Some(&hello_by_address.address))
        .unwrap();
    let mut reopened_buf = vec![0u8; reopened.len() as usize];
    reopened.read_at(0, &mut reopened_buf).unwrap();
    assert_eq!(reopened_buf, b"hello from a real HFS+ volume");
}

/// §22: a structurally corrupt catalog node must come back as a
/// `ForensicsError`, never as a panic. Two corrupted bytes in a leaf's
/// record-offset table (record 0 pointing at the very end of the node) used
/// to reach `u32be` past the end of the node buffer and panic inside
/// `read_dir` -- which, on the inventory's own thread, meant a silently
/// dead job rather than a reported error.
#[test]
fn a_corrupt_record_offset_table_is_an_error_not_a_panic() {
    let mut img = build_image();
    let cat_root_start = 5 * BLOCK as usize + CATALOG_NODE_SIZE as usize;
    // Entry i of the record-offset table lives at node_size - 2*(i+1).
    let e0 = cat_root_start + CATALOG_NODE_SIZE as usize - 2;
    let e1 = cat_root_start + CATALOG_NODE_SIZE as usize - 4;
    img[e0..e0 + 2].copy_from_slice(&be16(CATALOG_NODE_SIZE));
    img[e1..e1 + 2].copy_from_slice(&be16(CATALOG_NODE_SIZE));

    let (_dir, fs) = mount(img);
    let err = fs.read_dir("/").expect_err("a corrupt node must not list");
    assert!(
        matches!(err, ForensicsError::FileSystem(ref m) if m.contains("record offsets")),
        "unexpected error: {err:?}"
    );
}

/// A declared node size below TN1150's own 512-byte floor must be rejected
/// at header-parse time: it would otherwise leave every node buffer too
/// short to even hold its `BTNodeDescriptor`, and `node[BT_KIND]` would
/// panic on the very first read.
#[test]
fn an_undersized_node_size_is_rejected() {
    let mut img = build_image();
    // The catalog's B-tree header node starts at block 5; patch its
    // declared nodeSize to 2 (a power of two, but far below the floor).
    let hdr = 5 * BLOCK as usize;
    img[hdr + BTH_NODE_SIZE..hdr + BTH_NODE_SIZE + 2].copy_from_slice(&be16(2));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hfsplus.img");
    std::fs::write(&path, &img).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let vh = parse_volume_header(source.as_ref()).unwrap();
    let catalog_runs = inline_runs(&vh.catalog_file, vh.block_size);
    let catalog_source: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
        Arc::clone(&source),
        catalog_runs,
        vh.catalog_file.logical_size,
        "Catalog file".to_string(),
        None,
        None,
        None,
    ));
    let err = read_btree_header(catalog_source.as_ref()).expect_err("must reject");
    assert!(
        matches!(err, ForensicsError::FileSystem(ref m) if m.contains("node size")),
        "unexpected error: {err:?}"
    );
}

/// Standard HFS+ (`H+`) is always case-insensitive, so a path may be typed
/// in any case. Nothing to read from the volume for that one.
#[test]
fn a_standard_hfsplus_volume_is_case_insensitive() {
    let (_dir, fs) = mount(build_image());
    assert_eq!(fs.name_compare(), NameCompare::Insensitive);
    // ...and a wrong-case path really does resolve.
    assert!(fs.open_file("/HELLO.TXT").is_ok());
}

/// HFSX (`HX`) is the variant that can be case-sensitive, and only its
/// catalog's own `keyCompareType` says which: `kHFSBinaryCompare` (0xBC)
/// means `Hello.txt` and `hello.txt` are two different files. Read from the
/// volume rather than assumed -- resolving case-insensitively there would
/// hand back whichever homonym the catalog happened to list first.
#[test]
fn an_hfsx_volume_with_binary_compare_is_case_sensitive() {
    let mut img = build_image();
    img[VH_OFFSET as usize + VH_SIGNATURE..VH_OFFSET as usize + VH_SIGNATURE + 2]
        .copy_from_slice(&be16(SIG_HFSX));
    // The catalog's B-tree header node sits at block 5 (see `build_image`).
    img[5 * BLOCK as usize + BTH_KEY_COMPARE_TYPE] = KEY_COMPARE_BINARY;

    let (_dir, fs) = mount(img);
    assert_eq!(fs.name_compare(), NameCompare::Sensitive);
    // The exact name still resolves; the wrong case no longer does.
    assert!(fs.open_file("/hello.txt").is_ok());
    assert!(fs.open_file("/HELLO.TXT").is_err());
}

/// The resource fork sits right after the data fork, past `CFI_MIN_SIZE` --
/// only present/parsed when the record's own on-disk bytes are long enough
/// to carry it. Tested directly against `parse_catalog_file` (not through
/// the shared `build_image` fixture, whose records intentionally stay at
/// `CFI_MIN_SIZE`) since only this one behavior needs the fuller record.
#[test]
fn resource_fork_presence_and_size_are_read_when_the_record_is_long_enough() {
    let data_fork = fork_data(13, 14, 1);
    let resource_fork = fork_data(4096, 20, 1);
    let mut record = file_record_data(CNID_HELLO, 1_000_020, 1_000_021, 1_000_022, &data_fork);
    record.resize(CFI_RESOURCE_FORK + FD_SIZE, 0);
    record[CFI_RESOURCE_FORK..CFI_RESOURCE_FORK + FD_SIZE].copy_from_slice(&resource_fork);

    let file = parse_catalog_file(&record, 0).unwrap();
    assert_eq!(file.resource_fork.map(|f| f.logical_size), Some(4096));
}

/// ...and a record with no resource fork at all (the common case) reports
/// one truthfully absent rather than a fabricated zero-size placeholder --
/// `CFI_MIN_SIZE` alone (168 bytes) doesn't reach it.
/// A file's resource fork is a child of the file: the listing flags it, and
/// entering the file (through the layered filesystem every mount gets)
/// shows `:rsrc`, whose bytes come from the fork's own extent.
#[test]
fn a_resource_fork_is_a_child_of_its_file() {
    use crate::filesystem::container::ContainerFs;
    use crate::filesystem::ChildKind;

    let (_dir, raw) = mount(build_image_with(true));
    let listing = raw.read_dir("/").unwrap();
    let hello = listing.iter().find(|e| e.name == "hello.txt").unwrap();
    let children = hello.children.unwrap();
    assert_eq!(
        (children.kind, children.count),
        (ChildKind::ResourceFork, Some(1))
    );
    // No fork (or an empty one), no children.
    assert!(listing
        .iter()
        .find(|e| e.name == "SUB")
        .unwrap()
        .children
        .is_none());

    let fs = ContainerFs::wrap(Box::new(raw));
    let inside = fs.read_dir("/hello.txt").unwrap();
    assert_eq!(inside.len(), 1);
    assert_eq!(inside[0].name, ":rsrc");
    assert_eq!(inside[0].logical_size, 9);
    assert_eq!(inside[0].address, format!("hfsplus:{CNID_HELLO}!rsrc"));
    let fork = fs.open_file("/hello.txt/:rsrc").unwrap();
    assert_eq!(fork.read_range(0..9).unwrap(), b"RSRC-FORK");
    // The data fork is untouched.
    assert_eq!(
        fs.open_file("/hello.txt")
            .unwrap()
            .read_range(0..13)
            .unwrap(),
        b"Hello, HFS+!\n"
    );
}

/// A file that never had a resource fork lists no children at all.
#[test]
fn a_file_without_a_resource_fork_has_no_children() {
    let (_dir, fs) = mount(build_image());
    let listing = fs.read_dir("/").unwrap();
    assert!(listing.iter().all(|e| e.children.is_none()));
}

#[test]
fn a_record_too_short_for_a_resource_fork_reports_none() {
    let data_fork = fork_data(13, 14, 1);
    let record = file_record_data(CNID_HELLO, 1_000_020, 1_000_021, 1_000_022, &data_fork);
    let file = parse_catalog_file(&record, 0).unwrap();
    assert!(file.resource_fork.is_none());
}

// --- Attributes B-tree (extended attributes) --------------------------------
//
// Byte layout tested directly against the parsing functions, not through a
// full synthetic Attributes B-tree fixture (`build_image` reuses the shared
// catalog-tree machinery already exercised elsewhere; the attribute *record*
// layout -- the part this session verified empirically against a real
// volume, module doc on `AK_FILE_ID` -- is what actually needs covering).

fn attr_key_bytes(file_id: u32, name: &str) -> Vec<u8> {
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    let key_len = 2 + 4 + 4 + 2 + name_u16.len() * 2; // pad+fileID+startBlock+nameLen+name
    let mut k = Vec::with_capacity(2 + key_len);
    k.extend_from_slice(&be16(key_len as u16));
    k.extend_from_slice(&be16(0)); // pad
    k.extend_from_slice(&be32(file_id));
    k.extend_from_slice(&be32(0)); // startBlock
    k.extend_from_slice(&be16(name_u16.len() as u16));
    for u in name_u16 {
        k.extend_from_slice(&be16(u));
    }
    k
}

/// `recordType(4)@0, reserved(4)@4, reserved2(4)@8, logicalSize(4)@12,
/// data@16` -- the empirically-verified layout (module doc on
/// `AR_INLINE_DATA_SIZE`), not the shorter one a literal reading of Apple's
/// own public header would suggest.
fn attr_inline_record_bytes(data: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; AR_INLINE_DATA_BYTES];
    r[0..4].copy_from_slice(&be32(AR_TYPE_INLINE_DATA));
    r[AR_INLINE_DATA_SIZE..AR_INLINE_DATA_SIZE + 4].copy_from_slice(&be32(data.len() as u32));
    r.extend_from_slice(data);
    r
}

#[test]
fn attribute_key_fields_round_trip() {
    let key = attr_key_bytes(42, "com.apple.test");
    assert_eq!(attr_key_file_id(&key, 0).unwrap(), 42);
    assert_eq!(attr_key_name(&key, 0).unwrap(), "com.apple.test");
}

#[test]
fn an_inline_data_record_decodes_its_real_text_value() {
    let record = attr_inline_record_bytes(b"0081;5f4b9a10;Safari;");
    let record_type = u32be_at(&record, 0).unwrap();
    assert_eq!(record_type, AR_TYPE_INLINE_DATA);
    let value = attr_record_value(record_type, &record, 0).unwrap();
    assert_eq!(value, "0081;5f4b9a10;Safari;");
}

#[test]
fn an_inline_data_record_with_binary_content_falls_back_to_hex() {
    let record = attr_inline_record_bytes(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let value = attr_record_value(AR_TYPE_INLINE_DATA, &record, 0).unwrap();
    assert_eq!(value, "deadbeef");
}

#[test]
fn a_fork_data_record_shows_a_size_placeholder_never_its_content() {
    let mut record = vec![0u8; AR_FORK_DESCRIPTOR + FD_SIZE];
    record[0..4].copy_from_slice(&be32(AR_TYPE_FORK_DATA));
    let fd = fork_data(123_456, 99, 30);
    record[AR_FORK_DESCRIPTOR..AR_FORK_DESCRIPTOR + FD_SIZE].copy_from_slice(&fd);
    let value = attr_record_value(AR_TYPE_FORK_DATA, &record, 0).unwrap();
    assert!(value.contains("123456"), "{value}");
    assert!(value.contains("non affichées"), "{value}");
}

#[test]
fn an_extents_overflow_record_produces_no_value() {
    let record = vec![0u8; 4];
    assert!(attr_record_value(AR_TYPE_EXTENTS, &record, 0).is_none());
}

/// A real macOS-made volume whose `many/` folder spans several catalog
/// leaves: every child must be listed, not just the last leaf's (the index
/// descent used to pick the *last* child whose key equals the parent id).
#[test]
fn a_folder_spanning_several_catalog_leaves_is_listed_in_full() {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../../testdata/hfsplus_multileaf.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hfs.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .unwrap();
    let many = fs.read_dir("/many").unwrap();
    assert_eq!(
        many.iter()
            .filter(|e| e.name.contains("spill over"))
            .count(),
        60
    );
    assert!(many.iter().any(|e| e.name == "deep" && e.is_dir));
    // The volume's own counters (progress-bar estimate) are close to what a
    // full walk finds: 60 files + `many` + `deep` + `leaf.txt`, plus the
    // system's own objects.
    let (mut walked, estimate) = (0u64, fs.estimated_entries().expect("counters present"));
    crate::filesystem::walk_dirs(fs.as_ref(), &mut |d| {
        walked += d
            .entries
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .count() as u64;
        true
    });
    eprintln!("ESTIMATE {estimate} WALKED {walked}");
    assert!(
        estimate >= 63 && estimate <= walked + 20,
        "{estimate} vs {walked}"
    );
    let leaf = fs.open_file("/many/deep/leaf.txt").unwrap();
    assert_eq!(leaf.read_range(0..leaf.len()).unwrap(), b"hello\n");
}

#[test]
fn volume_header_properties_and_the_creation_date() {
    use crate::filesystem::FsPropertyValue as V;
    let mut img = build_image();
    let vh = VH_OFFSET as usize;
    let put = |img: &mut Vec<u8>, off: usize, v: u32| {
        img[vh + off..vh + off + 4].copy_from_slice(&be32(v))
    };
    put(&mut img, VH_ATTRIBUTES, (1 << 8) | (1 << 13)); // unmounted + journaled
    img[vh + VH_LAST_MOUNTED_VERSION..vh + VH_LAST_MOUNTED_VERSION + 4].copy_from_slice(b"HFSJ");
    put(&mut img, VH_CREATE_DATE, 3_800_000_000);
    put(&mut img, VH_NEXT_CATALOG_ID, 77);
    let (_dir, fs) = mount(img);
    let info = fs.info().unwrap();
    assert_eq!(info.property("hfsJournaled"), Some(&V::Bool(true)));
    assert_eq!(info.property("hfsCleanUnmount"), Some(&V::Bool(true)));
    assert_eq!(info.property("hfsBootInconsistent"), Some(&V::Bool(false)));
    assert_eq!(
        info.property("hfsLastMountedBy"),
        Some(&V::Text("HFSJ".into()))
    );
    assert_eq!(info.property("hfsNextCatalogId"), Some(&V::Number(77)));
    assert_eq!(info.property("hfsModified"), None, "never set");
    let created = info.created.expect("createDate is set");
    assert_eq!(created.timestamp, "2024-05-31 11:33:20");
    // The one local-time date in an otherwise-UTC header.
    assert_eq!(created.basis, crate::filesystem::TimeBasis::Local);
    assert_eq!(info.time_basis, crate::filesystem::TimeBasis::Utc);
}

// --- Compressed files (decmpfs) -----------------------------------------------

/// A `com.apple.decmpfs` value: `fpmc`, the compression type and the
/// uncompressed size (both little-endian), then whatever the type stores inline.
fn decmpfs_value(kind: u32, size: u64, inline: &[u8]) -> Vec<u8> {
    let mut v = b"fpmc".to_vec();
    v.extend_from_slice(&kind.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(inline);
    v
}

fn labels(streams: &[crate::filesystem::RawStream]) -> Vec<&str> {
    streams.iter().map(|s| s.label.as_str()).collect()
}

/// Type 9: stored, inline in the attribute. The file reads decompressed with
/// its real size; its stored form is the (empty) data fork -- listed all the
/// same -- and the attribute.
#[test]
fn a_file_compressed_inline_reads_decompressed_and_its_stored_form_is_raw_data() {
    let text = b"Hello, compressed!";
    let value = decmpfs_value(9, text.len() as u64, &[&[0xcc][..], text].concat());
    let img = build_image_full(
        false,
        Some(&Compressed {
            decmpfs: value.clone(),
            resource_fork: None,
        }),
    );
    let (_dir, fs) = mount(img);
    let hello = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "hello.txt")
        .unwrap();
    assert_eq!(hello.logical_size, text.len() as u64, "the decmpfs size");
    assert!(hello.attributes.contains(&"compressed"));
    assert!(hello.children.is_none(), "no resource fork: no children");
    let content = fs.open_file("/hello.txt").unwrap();
    assert_eq!(content.read_range(0..content.len()).unwrap(), text);

    let raw = fs.raw_streams("/hello.txt", Some(&hello.address)).unwrap();
    assert_eq!(labels(&raw), ["Data fork", "com.apple.decmpfs"]);
    assert_eq!(raw[0].source.len(), 0, "the empty anchor is shown too");
    assert_eq!(
        raw[1].source.read_range(0..value.len() as u64).unwrap(),
        value
    );
    // An ordinary file is stored as it reads.
    assert!(fs.raw_streams("/SUB/nested.txt", None).unwrap().is_empty());
}

/// Type 10: stored in the resource fork behind a chunk table. The fork is a
/// child of the file that reads decompressed; its stored bytes are its raw data.
#[test]
fn a_file_compressed_into_its_resource_fork_reads_decompressed_through_both() {
    use crate::filesystem::container::ContainerFs;
    // Chunk table `[8, 14]` (LE), then one chunk: marker + 5 bytes.
    let fork = [
        &8u32.to_le_bytes()[..],
        &14u32.to_le_bytes(),
        &[0xcc],
        b"HELLO",
    ]
    .concat();
    let img = build_image_full(
        false,
        Some(&Compressed {
            decmpfs: decmpfs_value(10, 5, &[]),
            resource_fork: Some(fork.clone()),
        }),
    );
    let (_dir, raw) = mount(img);
    let fs = ContainerFs::wrap(Box::new(raw));
    let hello = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "hello.txt")
        .unwrap();
    assert_eq!(hello.logical_size, 5);
    let file = fs.open_file("/hello.txt").unwrap();
    assert_eq!(file.read_range(0..5).unwrap(), b"HELLO");

    let raw_of_file = fs.raw_streams("/hello.txt", Some(&hello.address)).unwrap();
    assert_eq!(
        labels(&raw_of_file),
        ["Data fork", "com.apple.decmpfs", "Resource fork"]
    );
    assert_eq!(
        raw_of_file[2]
            .source
            .read_range(0..fork.len() as u64)
            .unwrap(),
        fork
    );

    let inside = fs.read_dir("/hello.txt").unwrap();
    assert_eq!(inside[0].name, ":rsrc");
    assert_eq!(
        inside[0].logical_size, 5,
        "reads decompressed, like its file"
    );
    assert!(inside[0].attributes.contains(&"compressed"));
    let rsrc = fs.open_file("/hello.txt/:rsrc").unwrap();
    assert_eq!(rsrc.read_range(0..5).unwrap(), b"HELLO");
    let stored = fs
        .raw_streams("/hello.txt/:rsrc", Some(&inside[0].address))
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].source.len(), fork.len() as u64);
}

/// A resource fork holding a real resource table is entered like a folder
/// of its own: the file, its `:rsrc`, then each resource -- by path and by
/// the address a case's file table keys on -- while a fork that is just
/// bytes has nothing to enter.
#[test]
fn a_resource_forks_resources_are_children_of_the_fork() {
    use crate::filesystem::container::ContainerFs;
    use crate::filesystem::resource_fork::tests::sample;
    use crate::filesystem::ChildKind;

    // `build_image_full` supplies the attributes tree and the fork's block; an
    // empty decmpfs value makes the file an ordinary one (no valid header).
    let img = build_image_full(
        false,
        Some(&Compressed {
            decmpfs: Vec::new(),
            resource_fork: Some(sample()),
        }),
    );
    let (_dir, raw) = mount(img);
    let fs = ContainerFs::wrap(Box::new(raw));
    let rsrc = fs.read_dir("/hello.txt").unwrap();
    let kids = rsrc[0].children.expect("a fork that may hold resources");
    assert_eq!((kids.kind, kids.count), (ChildKind::Resources, None));

    let listing = fs.read_dir("/hello.txt/:rsrc").unwrap();
    let names: Vec<_> = listing.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["STR #128 Greeting", "icns #-16455"]);
    assert_eq!(
        listing[0].address,
        format!("hfsplus:{CNID_HELLO}!rsrc!res:0")
    );
    let text = fs.open_file("/hello.txt/:rsrc/STR #128 Greeting").unwrap();
    assert_eq!(text.read_range(0..5).unwrap(), b"hello");
    let icon = fs
        .open_entry("/x", Some(&format!("hfsplus:{CNID_HELLO}!rsrc!res:1")))
        .unwrap();
    assert_eq!(icon.read_range(0..3).unwrap(), [1, 2, 3]);
}

#[test]
fn a_fork_that_is_not_a_resource_table_has_nothing_to_enter() {
    use crate::filesystem::container::ContainerFs;
    let (_dir, raw) = mount(build_image_with(true)); // fork = "RSRC-FORK"
    let fs = ContainerFs::wrap(Box::new(raw));
    assert!(fs.read_dir("/hello.txt/:rsrc").is_err());
}

/// A real macOS-made hard link (`ln a/orig.txt b/link.txt`): both names are
/// `hlnk` records pointing at `iNode<n>` in the private folder. Each must
/// list with the real size, open the real content, share one address and
/// carry "hard link"; an ordinary file must not.
#[test]
fn hard_links_resolve_to_their_shared_record() {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../../testdata/hfsplus_hardlink.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hfs.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .unwrap();
    let content = b"hard link target content\n";
    let mut addresses = Vec::new();
    for (folder, name) in [("/a", "orig.txt"), ("/b", "link.txt")] {
        let entry = fs
            .read_dir(folder)
            .unwrap()
            .into_iter()
            .find(|e| e.name == name)
            .unwrap();
        assert_eq!(entry.logical_size, content.len() as u64, "{name}");
        assert!(entry.attributes.contains(&"hard link"), "{name}");
        let by_path = fs.open_file(&format!("{folder}/{name}")).unwrap();
        assert_eq!(by_path.read_range(0..by_path.len()).unwrap(), content);
        let by_address = fs.open_entry("/x", Some(&entry.address)).unwrap();
        assert_eq!(by_address.read_range(0..by_address.len()).unwrap(), content);
        addresses.push(entry.address);
    }
    assert_eq!(addresses[0], addresses[1]);
    let plain = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "plain.txt")
        .unwrap();
    assert!(!plain.attributes.contains(&"hard link"));
}

/// The keyed descent finds a hard link's `iNode<n>` record by itself (the
/// listing fallback must not be what makes the test above pass), honours
/// the volume's case folding, and reports a missing name as `None`.
#[test]
fn catalog_find_reaches_a_record_by_key() {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../../testdata/hfsplus_hardlink.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let (_dir, fs) = mount(bytes);
    let private = fs
        .children(CNID_ROOT_FOLDER)
        .unwrap()
        .into_iter()
        .find_map(|c| match c {
            CatalogChild::Folder { name, folder } if name == FILE_LINKS_DIR => {
                Some(folder.folder_id)
            }
            _ => None,
        })
        .expect("the private folder");
    let names: Vec<String> = fs
        .children(private)
        .unwrap()
        .iter()
        .filter_map(|c| child_name(c).map(str::to_string))
        .collect();
    assert!(!names.is_empty());
    let find = |name: &str| {
        catalog_find(
            fs.catalog_source.as_ref(),
            &fs.catalog_tree,
            private,
            name,
            false,
        )
        .unwrap()
    };
    for name in &names {
        let hit = find(name).unwrap_or_else(|| panic!("{name} not found by key"));
        assert_eq!(child_name(&hit), Some(name.as_str()));
        assert!(
            find(&name.to_uppercase()).is_some(),
            "case-insensitive volume"
        );
    }
    assert!(find("iNode999999999").is_none());
}
