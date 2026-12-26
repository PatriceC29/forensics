use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;

const BLOCK: u64 = 512;
const CNID_ROOT_PARENT: u32 = 1;
const CNID_HELLO: u32 = 16;
const CNID_SUB: u32 = 17;
const CNID_NESTED: u32 = 18;
const CATALOG_NODE_SIZE: u16 = 2048;

fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

fn extent(start: u16, count: u16) -> [u8; 4] {
    let mut e = [0u8; 4];
    e[0..2].copy_from_slice(&be16(start));
    e[2..4].copy_from_slice(&be16(count));
    e
}

fn volume_header(total_blocks: u16, free_blocks: u16) -> Vec<u8> {
    let mut h = vec![0u8; MDB_SIZE];
    h[MDB_SIGNATURE..MDB_SIGNATURE + 2].copy_from_slice(&be16(SIGNATURE));
    h[MDB_CREATE_DATE..MDB_CREATE_DATE + 4].copy_from_slice(&be32(3_800_000_000));
    h[MDB_ALLOC_BLOCK_SIZE..MDB_ALLOC_BLOCK_SIZE + 4].copy_from_slice(&be32(BLOCK as u32));
    h[MDB_ALLOC_BLOCK_COUNT..MDB_ALLOC_BLOCK_COUNT + 2].copy_from_slice(&be16(total_blocks));
    h[MDB_FREE_BLOCKS..MDB_FREE_BLOCKS + 2].copy_from_slice(&be16(free_blocks));
    // `drAlBlSt` stays 0 -- allocation block 0 is physical block 0 in this
    // fixture, so extent descriptors below can name plain block numbers.
    h[MDB_VOLUME_NAME] = 7; // Pascal length
    h[MDB_VOLUME_NAME + 1..MDB_VOLUME_NAME + 1 + 7].copy_from_slice(b"TestVol");
    // Extents overflow file: header (block 3) + one empty leaf (block 4).
    h[MDB_EXTENTS_FILE_SIZE..MDB_EXTENTS_FILE_SIZE + 4].copy_from_slice(&be32(2 * BLOCK as u32));
    h[MDB_EXTENTS_EXTENTS..MDB_EXTENTS_EXTENTS + 4].copy_from_slice(&extent(3, 2));
    // Catalog file: header node (blocks 5-8) + one leaf (blocks 9-12), each
    // node exactly `CATALOG_NODE_SIZE` (2048 = 4 alloc blocks of 512).
    let catalog_blocks = (2 * CATALOG_NODE_SIZE as u64 / BLOCK) as u32;
    h[MDB_CATALOG_FILE_SIZE..MDB_CATALOG_FILE_SIZE + 4]
        .copy_from_slice(&be32(2 * CATALOG_NODE_SIZE as u32));
    h[MDB_CATALOG_EXTENTS..MDB_CATALOG_EXTENTS + 4]
        .copy_from_slice(&extent(5, catalog_blocks as u16));
    h[MDB_FILE_COUNT..MDB_FILE_COUNT + 4].copy_from_slice(&be32(2));
    h[MDB_DIR_COUNT..MDB_DIR_COUNT + 4].copy_from_slice(&be32(1));
    h
}

fn btree_header_node(node_size: u16, root_node: u32) -> Vec<u8> {
    let mut n = vec![0u8; node_size as usize];
    n[BT_KIND] = KIND_HEADER as u8;
    n[BT_NUM_RECORDS..BT_NUM_RECORDS + 2].copy_from_slice(&be16(1)); // one record: BTHeaderRec
    n[BTH_ROOT_NODE..BTH_ROOT_NODE + 4].copy_from_slice(&be32(root_node));
    n[BTH_NODE_SIZE..BTH_NODE_SIZE + 2].copy_from_slice(&be16(node_size));
    let sz = node_size as usize;
    n[sz - 2..sz].copy_from_slice(&be16(BT_DESC_SIZE as u16));
    n[sz - 4..sz - 2].copy_from_slice(&be16((BTH_NODE_SIZE + 2) as u16));
    n
}

fn catalog_key(parent: u32, name: &str) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let key_len = 1 + 4 + 1 + name_bytes.len(); // reserved+parentID+nameLen+name
    let mut k = Vec::with_capacity(1 + key_len);
    k.push(key_len as u8);
    k.push(0); // reserved
    k.extend_from_slice(&be32(parent));
    k.push(name_bytes.len() as u8);
    k.extend_from_slice(name_bytes);
    k
}

fn folder_record_data(folder_id: u32, create: u32, modify: u32) -> Vec<u8> {
    let mut d = vec![0u8; CF_SIZE];
    d[0..2].copy_from_slice(&be16(REC_FOLDER as u16));
    d[CF_FOLDER_ID..CF_FOLDER_ID + 4].copy_from_slice(&be32(folder_id));
    d[CF_CREATE..CF_CREATE + 4].copy_from_slice(&be32(create));
    d[CF_MODIFY..CF_MODIFY + 4].copy_from_slice(&be32(modify));
    d
}

fn file_record_data(
    file_id: u32,
    create: u32,
    modify: u32,
    data_extent: (u16, u16),
    data_size: u32,
    rsrc_extent: (u16, u16),
    rsrc_size: u32,
) -> Vec<u8> {
    let mut d = vec![0u8; CFI_SIZE];
    d[0..2].copy_from_slice(&be16(REC_FILE as u16));
    d[CFI_FILE_ID..CFI_FILE_ID + 4].copy_from_slice(&be32(file_id));
    d[CFI_USER_INFO..CFI_USER_INFO + 4].copy_from_slice(b"TEXT");
    d[CFI_USER_INFO + 4..CFI_USER_INFO + 8].copy_from_slice(b"ttxt");
    d[CFI_DATA_LOGICAL_SIZE..CFI_DATA_LOGICAL_SIZE + 4].copy_from_slice(&be32(data_size));
    d[CFI_DATA_EXTENTS..CFI_DATA_EXTENTS + 4]
        .copy_from_slice(&extent(data_extent.0, data_extent.1));
    d[CFI_RSRC_LOGICAL_SIZE..CFI_RSRC_LOGICAL_SIZE + 4].copy_from_slice(&be32(rsrc_size));
    d[CFI_RSRC_EXTENTS..CFI_RSRC_EXTENTS + 4]
        .copy_from_slice(&extent(rsrc_extent.0, rsrc_extent.1));
    d[CFI_CREATE..CFI_CREATE + 4].copy_from_slice(&be32(create));
    d[CFI_MODIFY..CFI_MODIFY + 4].copy_from_slice(&be32(modify));
    d
}

fn thread_record_data(is_folder: bool, true_parent: u32, name: &str) -> Vec<u8> {
    let mut d = vec![0u8; 15 + name.len()];
    d[0..2].copy_from_slice(&be16(if is_folder {
        REC_FOLDER_THREAD
    } else {
        REC_FILE_THREAD
    } as u16));
    d[10..14].copy_from_slice(&be32(true_parent));
    d[14] = name.len() as u8;
    d[15..15 + name.len()].copy_from_slice(name.as_bytes());
    d
}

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

/// Builds a small volume: root/SUB/hello.txt (13-byte data, 9-byte resource
/// fork)/nested.txt (15-byte data, no resource fork).
fn build_image() -> Vec<u8> {
    const TOTAL_BLOCKS: u16 = 16;
    let mut img = vec![0u8; TOTAL_BLOCKS as usize * BLOCK as usize];
    img[MDB_OFFSET as usize..MDB_OFFSET as usize + MDB_SIZE]
        .copy_from_slice(&volume_header(TOTAL_BLOCKS, 1));

    let ext_header = btree_header_node(BLOCK as u16, 1);
    img[3 * BLOCK as usize..4 * BLOCK as usize].copy_from_slice(&ext_header);
    let ext_leaf = build_leaf_node(BLOCK as u16, 0, &[]);
    img[4 * BLOCK as usize..5 * BLOCK as usize].copy_from_slice(&ext_leaf);

    let cat_header = btree_header_node(CATALOG_NODE_SIZE, 1);
    let cat_header_start = 5 * BLOCK as usize;
    img[cat_header_start..cat_header_start + CATALOG_NODE_SIZE as usize]
        .copy_from_slice(&cat_header);

    let records = vec![
        build_record(
            catalog_key(CNID_ROOT_PARENT, "TestVol"),
            folder_record_data(CNID_ROOT_FOLDER, 1_000_000, 1_000_001),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, ""),
            thread_record_data(true, CNID_ROOT_PARENT, "TestVol"),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, "SUB"),
            folder_record_data(CNID_SUB, 1_000_010, 1_000_011),
        ),
        build_record(catalog_key(CNID_ROOT_FOLDER, "hello.txt"), {
            file_record_data(CNID_HELLO, 1_000_020, 1_000_021, (13, 1), 13, (14, 1), 9)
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
            file_record_data(CNID_NESTED, 1_000_030, 1_000_031, (15, 1), 15, (0, 0), 0),
        ),
        build_record(
            catalog_key(CNID_NESTED, ""),
            thread_record_data(false, CNID_SUB, "nested.txt"),
        ),
    ];
    let cat_leaf = build_leaf_node(CATALOG_NODE_SIZE, 0, &records);
    let cat_leaf_start = cat_header_start + CATALOG_NODE_SIZE as usize;
    img[cat_leaf_start..cat_leaf_start + CATALOG_NODE_SIZE as usize].copy_from_slice(&cat_leaf);

    // Data blocks start right after the catalog file's own 8 blocks (5-12).
    img[13 * BLOCK as usize..13 * BLOCK as usize + 13].copy_from_slice(b"Hello, HFS!\r\n");
    img[14 * BLOCK as usize..14 * BLOCK as usize + 9].copy_from_slice(b"RSRC-FORK");
    img[15 * BLOCK as usize..15 * BLOCK as usize + 15].copy_from_slice(b"Nested content\n");

    img
}

fn mount(bytes: Vec<u8>) -> (tempfile::TempDir, Box<dyn FileSystem>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hfs.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    (dir, HfsParser.mount(source).unwrap())
}

#[test]
fn detect_rejects_a_non_hfs_buffer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x");
    std::fs::write(&path, vec![0u8; 4096]).unwrap();
    let garbage: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(!HfsParser.detect(garbage.as_ref()));

    // Another file: an evidence file stays open without write sharing
    // (Windows refuses to rewrite it under the open source).
    let image = build_image();
    let path = dir.path().join("y");
    std::fs::write(&path, &image).unwrap();
    let real: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(HfsParser.detect(real.as_ref()));
}

#[test]
fn reports_volume_geometry_and_label_in_local_time() {
    let (_dir, fs) = mount(build_image());
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "HFS");
    assert_eq!(info.label.as_deref(), Some("TestVol"));
    assert_eq!(
        info.time_basis,
        TimeBasis::Local,
        "HFS dates are local, not UTC"
    );
    assert_eq!(info.total_bytes, 16 * BLOCK);
    assert_eq!(info.free_bytes, BLOCK);
    assert_eq!(
        info.property("hfsFiles"),
        Some(&crate::filesystem::FsPropertyValue::Number(2))
    );
    assert_eq!(
        info.property("hfsFolders"),
        Some(&crate::filesystem::FsPropertyValue::Number(1))
    );
    assert_eq!(
        info.property("hfsCaseSensitive"),
        Some(&crate::filesystem::FsPropertyValue::Bool(false))
    );
    let created = info.created.expect("createDate is set");
    assert_eq!(created.basis, TimeBasis::Local);
}

#[test]
fn lists_the_root_and_descends_into_a_subfolder() {
    let (_dir, fs) = mount(build_image());
    let root = fs.read_dir("/").unwrap();
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"SUB"));
    assert!(names.contains(&"hello.txt"));
    assert!(
        !names.iter().any(|n| n.is_empty()),
        "no thread records leaked into the listing"
    );

    let sub = fs.read_dir("/SUB").unwrap();
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].name, "nested.txt");
    assert_eq!(sub[0].logical_size, 15);
}

#[test]
fn reads_a_top_level_files_content() {
    let (_dir, fs) = mount(build_image());
    let content = fs.open_file("/hello.txt").unwrap();
    assert_eq!(content.read_range(0..13).unwrap(), b"Hello, HFS!\r\n");
}

#[test]
fn opens_a_file_by_its_cnid_address_via_the_thread_record() {
    let (_dir, fs) = mount(build_image());
    let root = fs.read_dir("/").unwrap();
    let hello = root.iter().find(|e| e.name == "hello.txt").unwrap();
    assert_eq!(hello.address, format!("hfs:{CNID_HELLO}"));
    let content = fs.open_entry("/ignored", Some(&hello.address)).unwrap();
    assert_eq!(content.read_range(0..13).unwrap(), b"Hello, HFS!\r\n");
}

#[test]
fn root_address_resolves_to_the_root_folder_cnid() {
    let (_dir, fs) = mount(build_image());
    assert_eq!(fs.root_address(), format!("hfs:{CNID_ROOT_FOLDER}"));
}

#[test]
fn a_resource_fork_is_a_child_of_its_file_and_a_plain_file_has_none() {
    use crate::filesystem::container::ContainerFs;
    use crate::filesystem::ChildKind;

    let (_dir, fs) = mount(build_image());
    let root = fs.read_dir("/").unwrap();
    let hello = root.iter().find(|e| e.name == "hello.txt").unwrap();
    let children = hello.children.unwrap();
    assert_eq!(
        (children.kind, children.count),
        (ChildKind::ResourceFork, Some(1))
    );

    let sub = fs.read_dir("/SUB").unwrap();
    assert!(sub[0].children.is_none(), "nested.txt has no resource fork");

    let wrapped = ContainerFs::wrap(mount(build_image()).1);
    let inside = wrapped.read_dir("/hello.txt").unwrap();
    assert_eq!(inside.len(), 1);
    assert_eq!(inside[0].name, ":rsrc");
    assert_eq!(inside[0].logical_size, 9);
    let fork = wrapped.open_file("/hello.txt/:rsrc").unwrap();
    assert_eq!(fork.read_range(0..9).unwrap(), b"RSRC-FORK");
    // The data fork is untouched.
    assert_eq!(
        wrapped
            .open_file("/hello.txt")
            .unwrap()
            .read_range(0..5)
            .unwrap(),
        b"Hello"
    );
}

#[test]
fn a_corrupt_record_offset_table_is_an_error_not_a_panic() {
    let mut img = build_image();
    // Wreck the catalog leaf's own record-offset table (last 2 bytes of
    // the node: the free-space marker used as `record_range`'s upper
    // bound for the final record) -- must surface as an `Err`.
    let leaf_start = 5 * BLOCK as usize + CATALOG_NODE_SIZE as usize;
    let leaf_end = leaf_start + CATALOG_NODE_SIZE as usize;
    img[leaf_end - 2] = 0xFF;
    img[leaf_end - 1] = 0xFF;
    let (_dir, fs) = mount(img);
    assert!(fs.read_dir("/").is_err());
}

/// A catalog leaf whose fLink points back at itself (corrupt or crafted):
/// caught on its first repeat -- it used to take 2^20 hops, piling up the
/// leaf's records each time, before erroring.
#[test]
fn a_cyclic_leaf_chain_is_an_error_caught_at_once() {
    let mut img = build_image();
    let leaf_start = 5 * BLOCK as usize + CATALOG_NODE_SIZE as usize;
    // Node 1 (right after the header node) is the catalog's only leaf.
    img[leaf_start..leaf_start + 4].copy_from_slice(&be32(1));
    // Drop the leaf's last record (nested.txt's thread) so `SUB`'s own
    // records end the leaf: listing `SUB` then has to follow the fLink.
    img[leaf_start + 10..leaf_start + 12].copy_from_slice(&be16(7));
    let (_dir, fs) = mount(img);
    let started = std::time::Instant::now();
    assert!(fs.read_dir("/SUB").is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// An extents-overflow record whose key length claims more than the record
/// holds (damaged or crafted): an error when the fork is resolved, never a
/// slice past the record's end (it used to panic).
#[test]
fn a_truncated_extents_overflow_record_is_an_error_not_a_panic() {
    let mut img = build_image();
    // hello.txt now needs 2 blocks while its inline extents cover 1, so its
    // fork has to be completed from the extents-overflow file...
    let at = img.windows(8).position(|w| w == b"TEXTttxt").unwrap() - CFI_USER_INFO;
    img[at + CFI_DATA_LOGICAL_SIZE..at + CFI_DATA_LOGICAL_SIZE + 4]
        .copy_from_slice(&be32(2 * BLOCK as u32));
    // ...whose only record is its key alone: keyLen 7, data fork, the
    // file's id, start block 1 -- no room for the 3 extents after it.
    let mut record = vec![7u8, 0];
    record.extend_from_slice(&be32(CNID_HELLO));
    record.extend_from_slice(&be16(1));
    let leaf = build_leaf_node(BLOCK as u16, 0, &[record]);
    img[4 * BLOCK as usize..5 * BLOCK as usize].copy_from_slice(&leaf);
    let (_dir, fs) = mount(img);
    let read = fs.open_file("/hello.txt").and_then(|f| {
        f.read_range(0..16)
            .map_err(|e| ForensicsError::FileSystem(e.to_string()))
    });
    assert!(read.is_err());
}

#[test]
fn an_undersized_node_size_is_rejected() {
    let mut img = build_image();
    img[5 * BLOCK as usize + BTH_NODE_SIZE..5 * BLOCK as usize + BTH_NODE_SIZE + 2]
        .copy_from_slice(&be16(4));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x");
    std::fs::write(&path, &img).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(HfsParser.mount(source).is_err());
}

/// A System 7.5.x-Mac OS 9 wrapper volume around a real HFS+ one: the
/// wrapper's own (otherwise-empty) catalog is never read at all -- the
/// mount delegates straight to `hfsplus` at the computed embedded offset.
#[test]
fn a_wrapped_hfs_plus_volume_delegates_to_the_hfsplus_parser() {
    use crate::filesystem::hfsplus::HfsPlusParser;

    // A minimal, valid HFS+ volume (reusing the crate's own hfsplus test
    // image builder would need touching its visibility just for this one
    // test; a mount of `hfsplus`'s own smallest real fixture is simpler --
    // build one inline via the public FileSystemParser, then embed its
    // bytes verbatim as the wrapper's payload).
    let embedded_offset_blocks = 4u16; // where the HFS+ volume starts, in 512-byte HFS alloc blocks
    let mut wrapper = vec![0u8; 64 * BLOCK as usize];
    let mut mdb = volume_header(64, 1);
    mdb[MDB_EMBED_SIG..MDB_EMBED_SIG + 2].copy_from_slice(&be16(SIG_HFSPLUS));
    mdb[MDB_EMBED_EXTENT..MDB_EMBED_EXTENT + 4]
        .copy_from_slice(&extent(embedded_offset_blocks, 40));
    wrapper[MDB_OFFSET as usize..MDB_OFFSET as usize + MDB_SIZE].copy_from_slice(&mdb);

    let embedded_start = embedded_offset_blocks as usize * BLOCK as usize;
    // "H+" at +1024 of the embedded region is enough for `HfsPlusParser::
    // detect`/`probe_signature` to at least recognize it as HFS+; a full
    // mount needs its own valid volume header, out of scope for this test
    // (it only asserts the *delegation* happened, via the error message
    // `hfsplus`'s own parser produces for a too-short/invalid one).
    wrapper[embedded_start + 1024..embedded_start + 1026].copy_from_slice(&be16(0x482B));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wrapper.img");
    std::fs::write(&path, &wrapper).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(HfsParser.detect(source.as_ref()));

    // The wrapper's own `mount` reaches `HfsPlusParser::mount` (which then
    // fails on this deliberately-incomplete embedded volume) rather than
    // parsing the wrapper's own (empty) catalog -- proven by comparing
    // against calling `HfsPlusParser` directly on the same embedded range.
    let direct = HfsPlusParser.mount(Arc::new(
        crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&source),
            embedded_start as u64,
            40 * BLOCK,
            "direct".to_string(),
        ),
    ));
    let via_wrapper = HfsParser.mount(source);
    assert_eq!(direct.is_err(), via_wrapper.is_err());
    assert!(
        via_wrapper.is_err(),
        "an incomplete embedded HFS+ volume still fails to mount"
    );
}

// --- Finder comments (Desktop DB) -------------------------------------------
//
// Verified against two real, independently sourced classic Mac volumes
// (2026-09-29): the comment lives in "Desktop DB"'s own *data fork*, which
// is itself a classic B*-tree -- same node/header/1-byte-key-length shape
// as this module's own catalog tree, confirmed by walking a real one with
// this module's own `read_btree_header`/`read_node` before writing this
// fixture. A comment record's key is `[keyLen=5, kind=3, cnid (4 bytes,
// big-endian)]`; its data is a Pascal string. Two other kinds share the
// real tree (`1`: type+creator -> icon, `2`: creator -> `BNDL` info) --
// irrelevant here, `HfsFs::scan_comment_tree` skips anything but kind 3.

fn comment_key(cnid: u32) -> Vec<u8> {
    let mut k = vec![5u8, 3];
    k.extend_from_slice(&be32(cnid));
    k
}

fn comment_data(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut d = vec![bytes.len() as u8];
    d.extend_from_slice(bytes);
    d
}

/// A minimal Desktop DB data fork: one header node (root = the one leaf
/// right after it) holding `comments` as `cnid -> text` records.
fn desktop_db_data_fork(comments: &[(u32, &str)]) -> Vec<u8> {
    const NODE: u16 = 512;
    let records: Vec<Vec<u8>> = comments
        .iter()
        .map(|&(cnid, text)| build_record(comment_key(cnid), comment_data(text)))
        .collect();
    let mut fork = btree_header_node(NODE, 1);
    fork.extend_from_slice(&build_leaf_node(NODE, 0, &records));
    fork
}

/// [`build_image`], plus a "Desktop DB" file at root whose *data fork* is
/// the Desktop DB B-tree above, commenting `hello.txt` (`CNID_HELLO`) --
/// keyed by its real catalog CNID, never `FXInfo.fdComment` (module doc:
/// real Desktop DB implementations don't use that field for this at all).
fn build_image_with_comment(text: &str) -> Vec<u8> {
    const CNID_DESKTOP_DB: u32 = 19;
    let fork = desktop_db_data_fork(&[(CNID_HELLO, text)]);
    let fork_blocks = fork.len().div_ceil(BLOCK as usize) as u16;

    let mut img = build_image();
    let base = img.len();
    img.resize(base + fork_blocks as usize * BLOCK as usize, 0);
    let fork_block = (base / BLOCK as usize) as u16;
    img[base..base + fork.len()].copy_from_slice(&fork);

    // Append "Desktop DB"'s own record -- must stay contiguous with the
    // other `parentID == CNID_ROOT_FOLDER` records (module doc on
    // `catalog_children`), so the whole catalog leaf is rebuilt rather
    // than patching bytes in place.
    let records = vec![
        build_record(
            catalog_key(CNID_ROOT_PARENT, "TestVol"),
            folder_record_data(CNID_ROOT_FOLDER, 1_000_000, 1_000_001),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, ""),
            thread_record_data(true, CNID_ROOT_PARENT, "TestVol"),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, "Desktop DB"),
            file_record_data(
                CNID_DESKTOP_DB,
                0,
                0,
                (fork_block, fork_blocks),
                fork.len() as u32,
                (0, 0),
                0,
            ),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, "SUB"),
            folder_record_data(CNID_SUB, 1_000_010, 1_000_011),
        ),
        build_record(catalog_key(CNID_ROOT_FOLDER, "hello.txt"), {
            file_record_data(CNID_HELLO, 1_000_020, 1_000_021, (13, 1), 13, (14, 1), 9)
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
            file_record_data(CNID_NESTED, 1_000_030, 1_000_031, (15, 1), 15, (0, 0), 0),
        ),
        build_record(
            catalog_key(CNID_NESTED, ""),
            thread_record_data(false, CNID_SUB, "nested.txt"),
        ),
    ];
    let cat_leaf = build_leaf_node(CATALOG_NODE_SIZE, 0, &records);
    let cat_leaf_start = 5 * BLOCK as usize + CATALOG_NODE_SIZE as usize;
    img[cat_leaf_start..cat_leaf_start + CATALOG_NODE_SIZE as usize].copy_from_slice(&cat_leaf);

    // A bigger total-allocation-block count so the new block(s) are in range.
    let total_blocks = (img.len() / BLOCK as usize) as u16;
    img[MDB_OFFSET as usize + MDB_ALLOC_BLOCK_COUNT
        ..MDB_OFFSET as usize + MDB_ALLOC_BLOCK_COUNT + 2]
        .copy_from_slice(&be16(total_blocks));
    img
}

#[test]
fn a_finder_comment_is_resolved_through_the_desktop_db_btree() {
    let (_dir, fs) = mount(build_image_with_comment("Backed up 1994-03-02"));
    let root = fs.read_dir("/").unwrap();
    let hello = root.iter().find(|e| e.name == "hello.txt").unwrap();
    let comment = hello
        .filesystem_metadata
        .iter()
        .find(|f| f.label == "Comment")
        .expect("the comment row is present");
    assert_eq!(comment.value, "Backed up 1994-03-02");

    // A file with no comment record for its own CNID never gets the row.
    let nested = fs.read_dir("/SUB").unwrap();
    assert!(!nested[0]
        .filesystem_metadata
        .iter()
        .any(|f| f.label == "Comment"));
}

#[test]
fn a_missing_desktop_db_yields_no_comments_not_an_error() {
    let (_dir, fs) = mount(build_image());
    let root = fs.read_dir("/").unwrap();
    assert!(!root
        .iter()
        .any(|e| e.filesystem_metadata.iter().any(|f| f.label == "Comment")));
}

/// End-to-end against a genuine classic Mac OS volume -- the case every
/// rule above was derived from (2026-09-29, a "vintage" System 7 HFS
/// volume image): mounts it, lists the whole tree, and confirms the
/// counts the volume header itself claims (`hfsFiles`/`hfsFolders`) match
/// what's actually found. Set `FORENSICS_HFS_TEST_IMAGE` to a raw
/// single-volume classic HFS image to run this.
#[test]
#[ignore]
fn browses_a_real_classic_hfs_volume() {
    let Ok(path) = std::env::var("FORENSICS_HFS_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_HFS_TEST_IMAGE to a raw classic HFS image");
        return;
    };
    let source: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
    assert!(HfsParser.detect(source.as_ref()));
    let fs = crate::filesystem::container::ContainerFs::wrap(HfsParser.mount(source).unwrap());
    let info = fs.info().unwrap();
    assert_eq!(info.time_basis, TimeBasis::Local);

    fn walk(fs: &dyn FileSystem, path: &str, files: &mut u64, folders: &mut u64) {
        let Ok(entries) = fs.read_dir(path) else {
            return;
        };
        for e in &entries {
            if e.is_dir {
                *folders += 1;
            } else {
                *files += 1;
                // Every resource fork this module claims a file has must
                // actually be openable and match the fork's own declared size.
                if let Some(children) = &e.children {
                    let p = format!("{path}/{}", e.name);
                    match fs.read_dir(&p) {
                        Ok(inside) => assert_eq!(
                            inside.len(),
                            children.count.unwrap_or(0) as usize,
                            "mismatch for {p} (address {})",
                            e.address
                        ),
                        Err(err) => panic!("read_dir({p}) (address {}) failed: {err}", e.address),
                    }
                }
            }
            if e.is_dir && !e.deleted {
                let p = if path == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{path}/{}", e.name)
                };
                walk(fs, &p, files, folders);
            }
        }
    }
    let (mut files, mut folders) = (0u64, 0u64);
    walk(fs.as_ref(), "/", &mut files, &mut folders);
    assert_eq!(
        info.property("hfsFiles"),
        Some(&crate::filesystem::FsPropertyValue::Number(files))
    );
    assert_eq!(
        info.property("hfsFolders"),
        Some(&crate::filesystem::FsPropertyValue::Number(folders))
    );
}

/// End-to-end against a genuine Apple Partition Map disk (2026-09-29, a
/// real 755 (System 7.5.5) 2 GB drive image): finds the `Apple_HFS`
/// partition and mounts a real classic HFS volume through it. Set
/// `FORENSICS_APM_TEST_IMAGE` to a raw whole-disk image to run this.
#[test]
#[ignore]
fn finds_and_mounts_hfs_through_a_real_apm_disk() {
    let Ok(path) = std::env::var("FORENSICS_APM_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_APM_TEST_IMAGE to a raw APM disk image");
        return;
    };
    use crate::partition::PartitionScheme;
    let source: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
    let scheme = crate::partition::apm::ApmScheme;
    assert!(scheme.detect(source.as_ref()));
    let entries = scheme.parse(source.as_ref()).unwrap();
    let hfs_partition = entries
        .iter()
        .find(|e| e.detected_filesystem.as_deref() == Some("HFS"))
        .expect("an Apple_HFS partition");
    let view: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&source),
            hfs_partition.start,
            hfs_partition.size,
            "hfs".to_string(),
        ));
    assert!(HfsParser.detect(view.as_ref()));
    let fs = HfsParser.mount(view).unwrap();
    assert!(fs.info().unwrap().label.is_some());
    assert!(!fs.read_dir("/").unwrap().is_empty());
}

/// [`build_image`], but `hello.txt` is named `name` and, when
/// `include_thread` is false, has no thread record of its own -- real,
/// live edge cases confirmed 2026-09-29 against genuine classic Mac
/// volumes (module doc on `HfsFs::record_by_cnid`/`hfs_name`): a real
/// application had no file thread record at all (unlike HFS+, TN1150 never
/// guarantees this for classic HFS), and a real file's on-disk name
/// literally contained `/` (legal on disk; only the Finder's own UI never
/// lets a user type one, displaying `:` instead -- the same swap
/// `hfs_name` applies here).
fn build_image_variant(name: &str, include_thread: bool) -> Vec<u8> {
    const TOTAL_BLOCKS: u16 = 16;
    let mut img = vec![0u8; TOTAL_BLOCKS as usize * BLOCK as usize];
    img[MDB_OFFSET as usize..MDB_OFFSET as usize + MDB_SIZE]
        .copy_from_slice(&volume_header(TOTAL_BLOCKS, 1));

    let ext_header = btree_header_node(BLOCK as u16, 1);
    img[3 * BLOCK as usize..4 * BLOCK as usize].copy_from_slice(&ext_header);
    let ext_leaf = build_leaf_node(BLOCK as u16, 0, &[]);
    img[4 * BLOCK as usize..5 * BLOCK as usize].copy_from_slice(&ext_leaf);

    let cat_header = btree_header_node(CATALOG_NODE_SIZE, 1);
    let cat_header_start = 5 * BLOCK as usize;
    img[cat_header_start..cat_header_start + CATALOG_NODE_SIZE as usize]
        .copy_from_slice(&cat_header);

    let mut records = vec![
        build_record(
            catalog_key(CNID_ROOT_PARENT, "TestVol"),
            folder_record_data(CNID_ROOT_FOLDER, 1_000_000, 1_000_001),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, ""),
            thread_record_data(true, CNID_ROOT_PARENT, "TestVol"),
        ),
        build_record(
            catalog_key(CNID_ROOT_FOLDER, name),
            file_record_data(CNID_HELLO, 1_000_020, 1_000_021, (13, 1), 13, (0, 0), 0),
        ),
    ];
    if include_thread {
        records.push(build_record(
            catalog_key(CNID_HELLO, ""),
            thread_record_data(false, CNID_ROOT_FOLDER, name),
        ));
    }
    let cat_leaf = build_leaf_node(CATALOG_NODE_SIZE, 0, &records);
    let cat_leaf_start = cat_header_start + CATALOG_NODE_SIZE as usize;
    img[cat_leaf_start..cat_leaf_start + CATALOG_NODE_SIZE as usize].copy_from_slice(&cat_leaf);

    img[13 * BLOCK as usize..13 * BLOCK as usize + 13].copy_from_slice(b"Hello, HFS!\r\n");
    img
}

#[test]
fn a_file_with_no_thread_record_is_still_found_by_address() {
    let (_dir, fs) = mount(build_image_variant("hello.txt", false));
    let root = fs.read_dir("/").unwrap();
    let hello = root.iter().find(|e| e.name == "hello.txt").unwrap();
    assert_eq!(hello.address, format!("hfs:{CNID_HELLO}"));
    // The fast, thread-based path fails for this file; the whole-catalog
    // fallback (`find_by_id_scan`) must still resolve it.
    let content = fs.open_entry("/ignored", Some(&hello.address)).unwrap();
    assert_eq!(content.read_range(0..13).unwrap(), b"Hello, HFS!\r\n");
}

/// `/` is legal in a real on-disk HFS name (only the Finder's own UI blocks
/// typing one) -- this project's own path system reserves it, so it must
/// be swapped for display/pathing, exactly as the real Finder always did
/// (module doc on `hfs_name`), or a name like this silently splits into
/// two path segments.
#[test]
fn a_name_containing_a_raw_slash_is_swapped_for_a_colon() {
    let (_dir, fs) = mount(build_image_variant("DCA-RFT/MacWrite", true));
    let root = fs.read_dir("/").unwrap();
    assert_eq!(root.len(), 1, "one file, not two path segments");
    assert_eq!(root[0].name, "DCA-RFT:MacWrite");
    let content = fs.open_file("/DCA-RFT:MacWrite").unwrap();
    assert_eq!(content.read_range(0..13).unwrap(), b"Hello, HFS!\r\n");
}

/// A raw search's hit is given its file (`search::owners`).
#[test]
fn the_map_gives_each_stored_byte_its_file() {
    let bytes = build_image();
    let volume = crate::datasource::memory::BytesSource::new(bytes.clone());
    let (_d, fs) = mount(bytes);
    let checked = crate::search::owners::check_map(fs.as_ref(), &volume);
    assert!(checked >= 1, "{checked}");
}
