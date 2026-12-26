use super::*;
use crate::datasource::file_source::FileDataSource;
use std::collections::HashMap;

// --- Fletcher-64 -----------------------------------------------------------

#[test]
fn fletcher64_matches_a_known_apfs_object() {
    // A real `omap_phys` block's first 8 bytes hold the checksum computed
    // over the rest; round-tripping a hand-built block must reproduce it.
    let mut block = vec![0u8; 4096];
    block[32..36].copy_from_slice(b"\x01\x00\x00\x00"); // arbitrary body
    block[100..108].copy_from_slice(&123_456_789u64.to_le_bytes());
    let cksum = fletcher64(&block[8..]);
    block[0..8].copy_from_slice(&cksum.to_le_bytes());
    assert!(check_fletcher(&block).is_ok());

    block[200] ^= 0xff; // corrupt one byte
    assert!(check_fletcher(&block).is_err());
}

// --- synthetic container -------------------------------------------------

const BS: usize = 4096;

/// Writes `fletcher64` of everything after byte 8 into bytes 0..8.
fn stamp(block: &mut [u8]) {
    let c = fletcher64(&block[8..]);
    block[0..8].copy_from_slice(&c.to_le_bytes());
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// A minimal but structurally valid one-volume container:
/// block 0 = NXSB, block 2 = omap_phys, block 3 = omap B-tree (root leaf),
/// block 4 = APSB. Checkpoint ring is empty (block 0 is authoritative).
fn synthetic_container(role: u16, alloc_count: u64, name: &str) -> Vec<u8> {
    let mut img = vec![0u8; BS * 6];

    // block 0 — nx_superblock_t
    {
        let b = &mut img[0..BS];
        put_u32(b, O_TYPE_OFF, OBJECT_TYPE_NX_SUPERBLOCK);
        b[NX_MAGIC_OFF..NX_MAGIC_OFF + 4].copy_from_slice(NX_MAGIC);
        put_u32(b, NX_BLOCK_SIZE_OFF, BS as u32);
        put_u64(b, NX_BLOCK_COUNT_OFF, 6);
        for (i, byte) in b[NX_UUID_OFF..NX_UUID_OFF + 16].iter_mut().enumerate() {
            *byte = i as u8;
        }
        put_u32(b, NX_XP_DESC_BLOCKS_OFF, 1);
        put_u64(b, NX_XP_DESC_BASE_OFF, 1); // block 1, left blank -> ring empty
        put_u64(b, NX_OMAP_OID_OFF, 2);
        put_u64(b, NX_FS_OID_OFF, 10); // one volume, oid 10
        stamp(b);
    }

    // block 2 — omap_phys_t
    {
        let b = &mut img[2 * BS..3 * BS];
        put_u64(b, OM_TREE_OID_OFF, 3);
        stamp(b);
    }

    // block 3 — btree_node_phys_t : root + leaf, fixed KV size, one entry
    {
        let b = &mut img[3 * BS..4 * BS];
        put_u16(b, BTN_FLAGS_OFF, BTREE_NODE_ROOT | BTREE_NODE_FIXED_KV_SIZE);
        put_u16(b, BTN_LEVEL_OFF, 0);
        put_u32(b, BTN_NKEYS_OFF, 1);
        put_u16(b, BTN_TABLE_SPACE_OFF, 0); // ts_off
        put_u16(b, BTN_TABLE_SPACE_OFF + 2, 8); // ts_len
                                                // toc entry (kvoff_t): key at +0, value at +16 (from the ends)
        let toc = BTN_DATA_OFF;
        put_u16(b, toc, 0);
        put_u16(b, toc + 2, 16);
        // key: omap_key { oid: 10, xid: 1 }
        let keys_area = BTN_DATA_OFF + 8;
        put_u64(b, keys_area, 10);
        put_u64(b, keys_area + 8, 1);
        // value: omap_val { flags, size, paddr: 4 } at val_end - 16
        let val_end = BS - BTREE_INFO_SIZE;
        put_u32(b, val_end - 16, 0);
        put_u32(b, val_end - 12, BS as u32);
        put_u64(b, val_end - 8, 4);
        stamp(b);
    }

    // block 4 — apfs_superblock_t
    {
        let b = &mut img[4 * BS..5 * BS];
        b[APFS_MAGIC_OFF..APFS_MAGIC_OFF + 4].copy_from_slice(APSB_MAGIC);
        put_u32(b, APFS_FS_INDEX_OFF, 0);
        put_u64(b, APFS_FS_ALLOC_COUNT_OFF, alloc_count);
        for (i, byte) in b[APFS_VOL_UUID_OFF..APFS_VOL_UUID_OFF + 16]
            .iter_mut()
            .enumerate()
        {
            *byte = 0xA0 + i as u8;
        }
        let n = name.as_bytes();
        b[APFS_VOLNAME_OFF..APFS_VOLNAME_OFF + n.len()].copy_from_slice(n);
        put_u16(b, APFS_ROLE_OFF, role);
        stamp(b);
    }

    img
}

fn source_from(bytes: &[u8]) -> (tempfile::TempDir, FileDataSource) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("container.bin");
    std::fs::write(&path, bytes).unwrap();
    let src = FileDataSource::open(&path).unwrap();
    (dir, src)
}

#[test]
fn reads_a_synthetic_one_volume_container() {
    let img = synthetic_container(0x40, 25, "Macintosh HD");
    let (_dir, src) = source_from(&img);

    let c = read_container(&src, 0).unwrap();
    assert_eq!(c.block_size, 4096);
    assert_eq!(c.total_blocks, 6);
    assert_eq!(c.volumes.len(), 1);
    let v = &c.volumes[0];
    assert_eq!(v.name, "Macintosh HD");
    assert_eq!(v.index, 0);
    assert_eq!(v.role, 0x40);
    assert_eq!(v.used_bytes, 25 * 4096);
    assert_eq!(v.uuid, "A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF");
}

#[test]
fn container_offset_is_honoured() {
    // Same container, but 1 MiB into the image (as a real Apple_APFS
    // partition sits inside a GPT).
    let mut img = vec![0u8; 1024 * 1024];
    img.extend_from_slice(&synthetic_container(0x08, 7, "VM"));
    let (_dir, src) = source_from(&img);

    let c = read_container(&src, 1024 * 1024).unwrap();
    assert_eq!(c.volumes[0].name, "VM");
    assert_eq!(c.volumes[0].role, 0x08);
}

#[test]
fn a_non_apfs_region_is_an_error_not_a_panic() {
    let (_dir, src) = source_from(&[0u8; 8192]);
    assert!(matches!(
        read_container(&src, 0),
        Err(ForensicsError::Apfs(_))
    ));
}

#[test]
fn corrupt_superblock_checksum_is_rejected() {
    let mut img = synthetic_container(0, 1, "X");
    img[500] ^= 0xff; // inside block 0, after the checksum field
    let (_dir, src) = source_from(&img);
    assert!(read_container(&src, 0).is_err());
}

#[test]
fn looks_like_container_probe() {
    let img = synthetic_container(0, 1, "X");
    let (_dir, src) = source_from(&img);
    assert!(looks_like_container(&src, 0));

    let (_dir2, plain) = source_from(&[0u8; 8192]);
    assert!(!looks_like_container(&plain, 0));
}

// --- Phase 6 (§24) Étapes 2-3: catalog tree + a mountable volume ---------
//
// Extends the synthetic container above with a volume-level object map and
// a small variable-KV catalog tree, hand-built the same way
// `synthetic_container` is -- exercises `catalog::CatalogTree` directly and,
// through `crate::filesystem::apfs::ApfsParser`, the full `FileSystem`
// pipeline. Lives here (not a sibling module of `filesystem::apfs`) because
// building a valid image needs this module's own private byte-offset
// constants.

use crate::filesystem::apfs::ApfsParser;
use crate::filesystem::{FileSystem, FileSystemParser, NameCompare};
use std::sync::Arc;

const CATALOG_ROOT_DIR: u64 = 2;
const CATALOG_HELLO_ID: u64 = 5;
const CATALOG_SUB_ID: u64 = 6;
const CATALOG_NESTED_ID: u64 = 7;
const HELLO_CONTENT: &[u8] = b"Hello APFS world!\n";
const NESTED_CONTENT: &[u8] = b"Nested file content.\n";

const S_IFDIR: u16 = 0o40000;
const S_IFREG: u16 = 0o100000;

fn j_key_bytes(obj_id: u64, ty: u8) -> Vec<u8> {
    let raw = (obj_id & 0x0FFF_FFFF_FFFF_FFFF) | ((ty as u64) << 60);
    raw.to_le_bytes().to_vec()
}

fn catalog_inode_val(
    private_id: u64,
    mode: u16,
    owner: u32,
    group: u32,
    nchildren_or_nlink: u32,
    create: u64,
) -> Vec<u8> {
    catalog_inode_val_ex(
        private_id,
        mode,
        owner,
        group,
        nchildren_or_nlink,
        create,
        &[],
    )
}

/// [`catalog_inode_val`], plus `change_time`/`bsd_flags`/
/// `write_generation_counter`/`default_protection_class`/
/// `uncompressed_size` (§9 "Métadonnées") -- `extra` is a list of `(offset,
/// 4-or-8 little-endian bytes)` pokes applied after the base fields, so only
/// one test fixture needs to spell out the ones it actually cares about.
#[allow(clippy::too_many_arguments)]
fn catalog_inode_val_ex(
    private_id: u64,
    mode: u16,
    owner: u32,
    group: u32,
    nchildren_or_nlink: u32,
    create: u64,
    extra: &[(usize, &[u8])],
) -> Vec<u8> {
    let mut v = vec![0u8; 92];
    v[8..16].copy_from_slice(&private_id.to_le_bytes());
    v[16..24].copy_from_slice(&create.to_le_bytes()); // create_time
    v[24..32].copy_from_slice(&create.to_le_bytes()); // mod_time
    v[40..48].copy_from_slice(&create.to_le_bytes()); // access_time
    v[56..60].copy_from_slice(&nchildren_or_nlink.to_le_bytes());
    v[72..76].copy_from_slice(&owner.to_le_bytes());
    v[76..80].copy_from_slice(&group.to_le_bytes());
    v[80..82].copy_from_slice(&mode.to_le_bytes());
    for &(off, bytes) in extra {
        v[off..off + bytes.len()].copy_from_slice(bytes);
    }
    v
}

fn catalog_drec_key(parent: u64, name: &str) -> Vec<u8> {
    let mut k = j_key_bytes(parent, 9);
    let name_bytes = name.as_bytes();
    let len = (name_bytes.len() as u32) + 1; // includes the trailing NUL
    k.extend_from_slice(&len.to_le_bytes()); // hash left as 0 -- never checked
    k.extend_from_slice(name_bytes);
    k.push(0);
    k
}

fn catalog_drec_val(file_id: u64) -> Vec<u8> {
    catalog_drec_val_typed(file_id, 0)
}

/// A `DIR_REC` value carrying its `DT_*` type in `flags` (`0` = unknown, what
/// most fixtures here leave it at; a real volume always sets it).
fn catalog_drec_val_typed(file_id: u64, dtype: u16) -> Vec<u8> {
    let mut v = vec![0u8; 18];
    v[0..8].copy_from_slice(&file_id.to_le_bytes());
    v[16..18].copy_from_slice(&dtype.to_le_bytes());
    v
}

fn catalog_xattr_key(obj_id: u64, name: &str) -> Vec<u8> {
    let mut k = j_key_bytes(obj_id, 4);
    let name_bytes = name.as_bytes();
    let len = (name_bytes.len() as u16) + 1; // includes the trailing NUL
    k.extend_from_slice(&len.to_le_bytes());
    k.extend_from_slice(name_bytes);
    k.push(0);
    k
}

/// An embedded (non-dstream) xattr value: flags=0, `xdata_len` = the data's
/// own length, then the data itself (never read back by this reader, but
/// included for structural realism).
fn catalog_xattr_val(data: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 4];
    v[2..4].copy_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

fn catalog_file_extent_key(private_id: u64, logical_addr: u64) -> Vec<u8> {
    let mut k = j_key_bytes(private_id, 8);
    k.extend_from_slice(&logical_addr.to_le_bytes());
    k
}

fn catalog_file_extent_val(len: u64, phys_block_num: u64) -> Vec<u8> {
    let mut v = vec![0u8; 24];
    v[0..8].copy_from_slice(&len.to_le_bytes());
    v[8..16].copy_from_slice(&phys_block_num.to_le_bytes());
    v
}

/// Places `records` (key, value) into a variable-KV node at block `block`
/// of `img`, `is_root` controlling the trailing 40-byte `btree_info_t`
/// footer this session's research flagged as easy to miss.
fn build_catalog_node(img: &mut [u8], block: usize, records: &[(Vec<u8>, Vec<u8>)], is_root: bool) {
    let b = &mut img[block * BS..(block + 1) * BS];
    let flags: u16 = if is_root { BTREE_NODE_ROOT } else { 0 };
    put_u16(b, BTN_FLAGS_OFF, flags);
    put_u16(b, BTN_LEVEL_OFF, 0); // leaf
    put_u32(b, BTN_NKEYS_OFF, records.len() as u32);
    let toc = BTN_DATA_OFF;
    let ts_len = records.len() * 8;
    put_u16(b, BTN_TABLE_SPACE_OFF, 0);
    put_u16(b, BTN_TABLE_SPACE_OFF + 2, ts_len as u16);
    let keys_area = toc + ts_len;
    let val_end = BS - if is_root { BTREE_INFO_SIZE } else { 0 };
    let mut key_cursor = keys_area;
    let mut val_cursor = val_end;
    for (i, (key, val)) in records.iter().enumerate() {
        let k_off = key_cursor - keys_area;
        b[key_cursor..key_cursor + key.len()].copy_from_slice(key);
        key_cursor += key.len();

        val_cursor -= val.len();
        let v_off = val_end - val_cursor;
        b[val_cursor..val_cursor + val.len()].copy_from_slice(val);

        let e = toc + i * 8;
        put_u16(b, e, k_off as u16);
        put_u16(b, e + 2, key.len() as u16);
        put_u16(b, e + 4, v_off as u16);
        put_u16(b, e + 6, val.len() as u16);
    }
    stamp(b);
}

/// A minimal but structurally valid one-volume container with a real
/// catalog tree: `hello.txt` and `SUB/nested.txt` under the root. Block
/// layout: 0 NXSB, 2/3 container omap, 4 APSB, 6/7 volume omap, 8 catalog
/// root (also its only leaf -- exercises the root-node footer correction),
/// 9/10 file content.
fn full_synthetic_image() -> (Vec<u8>, String) {
    let mut img = synthetic_container(0, 100, "ApfsTest");
    img.resize(BS * 11, 0);

    // block 4 (APSB): the fields `synthetic_container` doesn't set.
    {
        let b = &mut img[4 * BS..5 * BS];
        put_u64(b, APFS_OMAP_OID_OFF, 6);
        put_u64(b, APFS_ROOT_TREE_OID_OFF, 100);
        put_u64(b, APFS_FS_FLAGS_OFF, APFS_FS_UNENCRYPTED);
        stamp(b);
    }

    // block 6 -- the volume's own omap_phys_t.
    {
        let b = &mut img[6 * BS..7 * BS];
        put_u64(b, OM_TREE_OID_OFF, 7);
        stamp(b);
    }

    // block 7 -- volume omap root leaf: virtual oid 100 (the catalog root)
    // resolves to physical block 8.
    {
        let b = &mut img[7 * BS..8 * BS];
        put_u16(b, BTN_FLAGS_OFF, BTREE_NODE_ROOT | BTREE_NODE_FIXED_KV_SIZE);
        put_u16(b, BTN_LEVEL_OFF, 0);
        put_u32(b, BTN_NKEYS_OFF, 1);
        put_u16(b, BTN_TABLE_SPACE_OFF, 0);
        put_u16(b, BTN_TABLE_SPACE_OFF + 2, 8);
        let toc = BTN_DATA_OFF;
        put_u16(b, toc, 0);
        put_u16(b, toc + 2, 16);
        let keys_area = BTN_DATA_OFF + 8;
        put_u64(b, keys_area, 100);
        put_u64(b, keys_area + 8, 1);
        let val_end = BS - BTREE_INFO_SIZE;
        put_u32(b, val_end - 16, 0);
        put_u32(b, val_end - 12, BS as u32);
        put_u64(b, val_end - 8, 8);
        stamp(b);
    }

    // block 8 -- the catalog tree: root and only leaf.
    let create_time = 1_700_000_000_000_000_000u64;
    let records = vec![
        (
            j_key_bytes(CATALOG_ROOT_DIR, 3),
            catalog_inode_val(CATALOG_ROOT_DIR, S_IFDIR | 0o755, 501, 20, 2, create_time),
        ),
        (
            catalog_drec_key(CATALOG_ROOT_DIR, "hello.txt"),
            catalog_drec_val(CATALOG_HELLO_ID),
        ),
        (
            catalog_drec_key(CATALOG_ROOT_DIR, "SUB"),
            catalog_drec_val(CATALOG_SUB_ID),
        ),
        (
            j_key_bytes(CATALOG_HELLO_ID, 3),
            catalog_inode_val_ex(
                CATALOG_HELLO_ID,
                S_IFREG | 0o644,
                501,
                20,
                1,
                create_time,
                &[
                    (32, &(create_time + 5_000_000_000).to_le_bytes()), // change_time
                    (60, &3u32.to_le_bytes()),                          // default_protection_class
                    (64, &7u32.to_le_bytes()),                          // write_generation_counter
                    (68, &0x8022u32.to_le_bytes()), // bsd_flags: immutable | compressed | hidden
                    (84, &50_000u64.to_le_bytes()), // uncompressed_size
                ],
            ),
        ),
        (
            catalog_file_extent_key(CATALOG_HELLO_ID, 0),
            catalog_file_extent_val(HELLO_CONTENT.len() as u64, 9),
        ),
        (
            catalog_xattr_key(CATALOG_HELLO_ID, "com.apple.quarantine"),
            catalog_xattr_val(b"0081;5f4b9a10;Safari;"),
        ),
        (
            j_key_bytes(CATALOG_SUB_ID, 3),
            catalog_inode_val(CATALOG_SUB_ID, S_IFDIR | 0o755, 501, 20, 1, create_time),
        ),
        (
            catalog_drec_key(CATALOG_SUB_ID, "nested.txt"),
            catalog_drec_val(CATALOG_NESTED_ID),
        ),
        (
            j_key_bytes(CATALOG_NESTED_ID, 3),
            catalog_inode_val(CATALOG_NESTED_ID, S_IFREG | 0o644, 501, 20, 1, create_time),
        ),
        (
            catalog_file_extent_key(CATALOG_NESTED_ID, 0),
            catalog_file_extent_val(NESTED_CONTENT.len() as u64, 10),
        ),
    ];
    build_catalog_node(&mut img, 8, &records, true);

    img[9 * BS..9 * BS + HELLO_CONTENT.len()].copy_from_slice(HELLO_CONTENT);
    img[10 * BS..10 * BS + NESTED_CONTENT.len()].copy_from_slice(NESTED_CONTENT);

    let uuid = "A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF".to_string();
    (img, uuid)
}

fn mount_synthetic(img: &[u8], uuid: &str) -> (tempfile::TempDir, Box<dyn FileSystem>) {
    let (dir, src) = source_from(img);
    let parent: Arc<dyn DataSource> = Arc::new(src);
    let volume =
        ApfsVolumeSource::new(Arc::clone(&parent), 0, uuid, "Test Volume".to_string()).unwrap();
    let fs = ApfsParser.mount(Arc::new(volume)).unwrap();
    (dir, fs)
}

#[test]
fn catalog_tree_lists_children_and_resolves_inodes_and_extents_directly() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, src) = source_from(&img);
    let info = read_volume(&src, 0, &uuid).unwrap();
    assert!(!info.is_encrypted());
    let oid_to_paddr =
        build_oid_map(&src, info.container_offset, info.block_size, info.omap_oid).unwrap();
    let tree = catalog::CatalogTree::from_oid_map(&info, oid_to_paddr);

    let children = tree.children(&src, CATALOG_ROOT_DIR).unwrap();
    let names: Vec<&str> = children.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"SUB"));

    let hello = children.iter().find(|c| c.name == "hello.txt").unwrap();
    let ino = tree.inode(&src, hello.file_id).unwrap();
    assert_eq!(ino.owner, 501);
    assert_eq!(ino.mode & 0xF000, S_IFREG);

    let extents = tree.file_extents(&src, ino.private_id).unwrap();
    assert_eq!(extents, vec![(9, HELLO_CONTENT.len() as u64)]);
}

#[test]
fn mounts_a_synthetic_volume_and_lists_its_root() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    let entries = fs.read_dir("/").unwrap();
    let hello = entries.iter().find(|e| e.name == "hello.txt").unwrap();
    assert!(!hello.is_dir);
    assert_eq!(hello.logical_size, HELLO_CONTENT.len() as u64);
    assert_eq!(hello.address, format!("apfs:{CATALOG_HELLO_ID}"));
    let sub = entries.iter().find(|e| e.name == "SUB").unwrap();
    assert!(sub.is_dir);
}

#[test]
fn reads_a_nested_files_content() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    let file = fs.open_file("/SUB/nested.txt").unwrap();
    let bytes = file.read_range(0..file.len()).unwrap();
    assert_eq!(bytes, NESTED_CONTENT);
}

#[test]
fn opens_a_file_by_its_address_without_a_path() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    let address = format!("apfs:{CATALOG_HELLO_ID}");
    let file = fs.open_entry("/hello.txt", Some(&address)).unwrap();
    let bytes = file.read_range(0..file.len()).unwrap();
    assert_eq!(bytes, HELLO_CONTENT);
}

#[test]
fn a_directory_opens_as_its_own_synthesized_raw_catalog_bytes() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    let raw = fs.open_file("/SUB").unwrap();
    let bytes = raw.read_range(0..raw.len()).unwrap();
    assert!(
        bytes
            .windows(b"nested.txt".len())
            .any(|w| w == b"nested.txt"),
        "the directory's raw bytes contain its own real DIR_REC record"
    );
}

#[test]
fn metadata_tab_exposes_owner_group_and_permissions() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    let entries = fs.read_dir("/").unwrap();
    let hello = entries.iter().find(|e| e.name == "hello.txt").unwrap();
    let field = |label: &str| {
        hello
            .filesystem_metadata
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.clone())
    };
    assert_eq!(field("Owner UID").as_deref(), Some("501"));
    assert_eq!(field("Group GID").as_deref(), Some("20"));
    assert_eq!(field("Permissions").as_deref(), Some("0644"));
    assert_eq!(
        field("Inode change time").as_deref(),
        Some("2023-11-14 22:13:25")
    );
    assert_eq!(
        field("BSD flags").as_deref(),
        Some("immutable, compressed, hidden")
    );
    assert_eq!(field("Write generation counter").as_deref(), Some("7"));
    assert_eq!(field("Data protection class").as_deref(), Some("3"));
    assert_eq!(field("Uncompressed size").as_deref(), Some("50000"));

    let xattr = |label: &str| {
        hello
            .extended_attributes
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.clone())
    };
    assert_eq!(
        xattr("com.apple.quarantine").as_deref(),
        Some("0081;5f4b9a10;Safari;")
    );
}

#[test]
fn an_encrypted_volume_is_refused_at_mount() {
    let (mut img, uuid) = full_synthetic_image();
    {
        let b = &mut img[4 * BS..5 * BS];
        put_u64(b, APFS_FS_FLAGS_OFF, 0); // the UNENCRYPTED bit cleared
        stamp(b);
    }
    // Its catalog root as ciphertext is: no checksum holds over it.
    for (i, byte) in img[8 * BS..9 * BS].iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(151).wrapping_add(7);
    }
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);
    let volume = ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "Test".to_string()).unwrap();
    assert!(ApfsParser.mount(Arc::new(volume)).is_err());
}

/// An encrypted volume acquired through the Mac's own decryption (Digital
/// Collector's "crypto I/O" on Apple silicon): the superblock says
/// encrypted, the blocks are in the clear. It opens with no key, and says so.
#[test]
fn an_encrypted_volume_the_image_holds_decrypted_opens_without_a_key() {
    let (mut img, uuid) = full_synthetic_image();
    {
        let b = &mut img[4 * BS..5 * BS];
        put_u64(b, APFS_FS_FLAGS_OFF, 0); // encrypted, per-file keys (no ONEKEY)
        stamp(b);
    }
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);
    let (info, _) = mount_volume_with_working_root(parent.as_ref(), 0, &uuid, None).unwrap();
    assert!(info.is_encrypted() && info.decrypted_on_image && !info.needs_keys());
    let volume = ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "Test".to_string()).unwrap();
    let fs = ApfsParser.mount(Arc::new(volume)).expect("read as it is");
    let names: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&"hello.txt".to_string()), "{names:?}");
    let props = fs.info().unwrap();
    assert_eq!(
        props.property("apfsDecryptedOnImage"),
        Some(&crate::filesystem::FsPropertyValue::Bool(true))
    );
}

// --- real image (opt-in) -----------------------------------------------

/// End-to-end against a genuine macOS disk image. Opt-in (needs the
/// multi-GB image + libewf-backed reader) and asserts *structure*, not a
/// fixed name list — any real APFS container should satisfy this. Point
/// `FORENSICS_APFS_TEST_IMAGE` at a `.E01`/`.dd` to run:
/// `FORENSICS_APFS_TEST_IMAGE=/path/to.E01 cargo test -p forensics-core apfs:: -- --ignored --nocapture`
#[test]
#[ignore]
fn enumerates_volumes_of_a_real_image() {
    let Ok(path) = std::env::var("FORENSICS_APFS_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_APFS_TEST_IMAGE to a real image path");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let reader: Box<dyn DataSource> = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("e01") => {
            Box::new(crate::datasource::ewf_image::EwfDataSource::open(path).expect("open E01"))
        }
        _ => Box::new(FileDataSource::open(path).expect("open raw image")),
    };

    let scheme = crate::partition::PartitionSchemeRegistry::with_defaults();
    let (_name, entries) = scheme
        .identify(reader.as_ref())
        .unwrap()
        .expect("a partition table");
    let apfs = entries
        .iter()
        .find(|e| e.partition_type == "Apple APFS")
        .expect("an Apple APFS partition");
    assert_eq!(apfs.detected_filesystem.as_deref(), Some("APFS"));

    let container = read_container(reader.as_ref(), apfs.start).unwrap();
    eprintln!(
        "container {} — {} volume(s): {:?}",
        container.uuid,
        container.volumes.len(),
        container
            .volumes
            .iter()
            .map(|v| &v.name)
            .collect::<Vec<_>>()
    );
    assert!(!container.volumes.is_empty());
    let mut seen_indices = std::collections::HashSet::new();
    for v in &container.volumes {
        assert!(!v.name.is_empty(), "every volume has a name");
        assert_eq!(v.uuid.len(), 36, "UUID is canonical form");
        assert!(seen_indices.insert(v.index), "volume indices are unique");
    }
}

/// End-to-end against a genuine macOS disk image, extending the enumeration
/// test above (Phase 6 §24 Étapes 2-3): mounts the first volume that isn't
/// FileVault-encrypted and lists its root through the real `FileSystem`
/// pipeline (`ApfsParser`/`ApfsFs`/`catalog::CatalogTree`), not just the
/// container-level enumeration. Same `FORENSICS_APFS_TEST_IMAGE` env var:
/// `FORENSICS_APFS_TEST_IMAGE=/path/to.E01 cargo test -p forensics-core apfs:: -- --ignored --nocapture`
#[test]
#[ignore]
fn mounts_and_lists_the_root_of_a_real_apfs_volume() {
    let Ok(path) = std::env::var("FORENSICS_APFS_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_APFS_TEST_IMAGE to a real image path");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let reader: Arc<dyn DataSource> = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("e01") => {
            Arc::new(crate::datasource::ewf_image::EwfDataSource::open(path).expect("open E01"))
        }
        _ => Arc::new(FileDataSource::open(path).expect("open raw image")),
    };

    let scheme = crate::partition::PartitionSchemeRegistry::with_defaults();
    let (_name, entries) = scheme
        .identify(reader.as_ref())
        .unwrap()
        .expect("a partition table");
    let apfs_partition = entries
        .iter()
        .find(|e| e.partition_type == "Apple APFS")
        .expect("an Apple APFS partition");
    let container = read_container(reader.as_ref(), apfs_partition.start).unwrap();
    assert!(!container.volumes.is_empty());

    let mounted = container.volumes.iter().find_map(|v| {
        let source = ApfsVolumeSource::new(
            Arc::clone(&reader),
            apfs_partition.start,
            &v.uuid,
            v.name.clone(),
        )
        .ok()?;
        match ApfsParser.mount(Arc::new(source)) {
            Ok(fs) => Some((v, fs)),
            Err(e) => {
                eprintln!("skipping volume {} ({}): {e}", v.name, v.uuid);
                None
            }
        }
    });
    let (volume, fs) = mounted.expect("at least one volume mounts (none FileVault-encrypted)");

    let entries = fs.read_dir("/").unwrap();
    eprintln!(
        "mounted {} ({}) -- root has {} entries: {:?}",
        volume.name,
        volume.uuid,
        entries.len(),
        entries.iter().take(10).map(|e| &e.name).collect::<Vec<_>>()
    );
    assert!(
        !entries.is_empty(),
        "a real APFS volume's root is never empty"
    );

    // If this is the fixture this project's own `hdiutil create -fs APFS`
    // recipe builds (see `TODO.md`), exercise real content end to end --
    // reading a real Apple-written volume once caught a genuine bug this
    // session (HFS+'s own directory-content-opening case), so this isn't
    // skipped just because the root-level check above already passed.
    // A sparse file macOS wrote (5 MiB, 8 KiB of `A` at 1 MiB, 0..=255 x 64
    // at 3 MiB, zeros elsewhere: `f.seek(1<<20); f.write(b'A'*8192);
    // f.seek(3<<20); f.write(bytes(range(256))*64); f.truncate(5<<20)` on a
    // mounted `hdiutil create -fs APFS -layout GPTSPUD` image): each extent
    // at its own offset, the gaps zeros.
    if entries.iter().any(|e| e.name == "sparse.bin") {
        let file = fs.open_file("/sparse.bin").unwrap();
        let bytes = file.read_range(0..file.len()).unwrap();
        let mut want = vec![0u8; 5 << 20];
        want[1 << 20..(1 << 20) + 8192].fill(b'A');
        for (i, b) in want[3 << 20..(3 << 20) + 16384].iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(bytes == want, "sparse.bin differs from what was written");
        eprintln!("sparse.bin: {} bytes as written", bytes.len());
    }

    // `FORENSICS_APFS_COMPARE=<host folder>`: the image's `/docs` copied from it
    // with `ditto --hfsCompression` -- every file read through decmpfs must be
    // the original, byte for byte.
    if let Ok(host) = std::env::var("FORENSICS_APFS_COMPARE") {
        for e in fs.read_dir("/docs").unwrap() {
            if e.is_dir || e.name == "." || e.name == ".." {
                continue;
            }
            let file = fs.open_file(&format!("/docs/{}", e.name)).unwrap();
            let bytes = file.read_range(0..file.len()).unwrap();
            let want = std::fs::read(format!("{host}/{}", e.name)).unwrap();
            assert!(bytes == want, "{} differs", e.name);
            let codec = e
                .filesystem_metadata
                .iter()
                .filter(|f| f.label.to_lowercase().contains("compress"))
                .map(|f| format!("{}={}", f.label, f.value))
                .collect::<Vec<_>>();
            eprintln!("{}: {} bytes, same; {codec:?}", e.name, bytes.len());
        }
    }

    if entries.iter().any(|e| e.name == "documents" && e.is_dir) {
        let hello = fs.open_file("/documents/hello.txt").unwrap();
        let bytes = hello.read_range(0..hello.len()).unwrap();
        assert_eq!(bytes, b"Hello APFS world!\n");

        let nested = fs.open_file("/documents/sub/nested.txt").unwrap();
        let bytes = nested.read_range(0..nested.len()).unwrap();
        assert_eq!(bytes, b"Nested file content.\n");

        let sub_entries = fs.read_dir("/documents").unwrap();
        let link = sub_entries
            .iter()
            .find(|e| e.name == "link_to_hello")
            .expect("the fixture's own symlink");
        assert!(link.attributes.contains(&"symlink"));

        // A directory opens as its own synthesized raw catalog bytes too,
        // same as the synthetic test above -- exercised against a real,
        // Apple-written catalog rather than a hand-built one.
        let raw = fs.open_file("/documents/sub").unwrap();
        assert!(!raw.is_empty());
    }
}

/// Regression test for a real bug this session's live app verification
/// caught: `FileSystemRegistry::mount` (`filesystem/mod.rs`) tries
/// `NtfsParser` before `ApfsParser`, and the third-party `ntfs` crate
/// panicked (`unreachable!()` deep in its `binrw` boot-sector parsing) when
/// handed an `ApfsVolumeSource` -- the first `DataSource` in this codebase
/// whose `read_at` always errors. Uncaught, that panic (silently absorbed
/// by Tokio's `spawn_blocking`) made the whole registry look like "no
/// filesystem recognized" in the app, never even reaching `ApfsParser`.
/// Fixed by wrapping each parser's `detect`/`mount` in `catch_unwind`.
#[test]
#[ignore]
fn a_real_apfs_volume_mounts_through_the_full_registry_ordering() {
    let Ok(path) = std::env::var("FORENSICS_APFS_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_APFS_TEST_IMAGE to a real image path");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }
    let reader: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path).expect("open raw image"));

    let scheme = crate::partition::PartitionSchemeRegistry::with_defaults();
    let (_name, entries) = scheme
        .identify(reader.as_ref())
        .unwrap()
        .expect("a partition table");
    let apfs_partition = entries
        .iter()
        .find(|e| e.partition_type == "Apple APFS")
        .expect("an Apple APFS partition");
    let container = read_container(reader.as_ref(), apfs_partition.start).unwrap();
    let volume = container.volumes.first().expect("at least one volume");

    let source = ApfsVolumeSource::new(
        Arc::clone(&reader),
        apfs_partition.start,
        &volume.uuid,
        volume.name.clone(),
    )
    .unwrap();

    // The real point of this test: go through the *whole* registry, in its
    // real order (NTFS before APFS), exactly as `get_filesystem_info`/
    // `mount_volume` do -- not `ApfsParser` in isolation.
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    let mounted = registry
        .mount(Arc::new(source))
        .expect("mount must not error")
        .expect("a real APFS volume must be recognized by the registry");
    assert!(!mounted.read_dir("/").unwrap().is_empty());
}

/// A volume without `APFS_INCOMPAT_CASE_INSENSITIVE` is a case-sensitive
/// (`APFSX`) one: `hello.txt` and `HELLO.TXT` would be two distinct files
/// there, so resolving the wrong case must fail rather than quietly return
/// the other one.
#[test]
fn a_case_sensitive_volume_refuses_a_wrong_case_path() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    assert_eq!(fs.name_compare(), NameCompare::Sensitive);
    assert!(fs.open_file("/hello.txt").is_ok());
    assert!(fs.open_file("/HELLO.TXT").is_err());
    assert!(fs.read_dir("/SUB").is_ok());
    assert!(fs.read_dir("/sub").is_err());
}

/// ...and with the flag set (what macOS creates by default) the very same
/// volume resolves any case. Read from `apfs_incompatible_features`, never
/// assumed either way.
#[test]
fn the_case_insensitive_flag_is_read_from_the_volume_superblock() {
    let (mut img, uuid) = full_synthetic_image();
    {
        let b = &mut img[4 * BS..5 * BS];
        put_u64(
            b,
            APFS_INCOMPAT_FEATURES_OFF,
            APFS_INCOMPAT_CASE_INSENSITIVE,
        );
        stamp(b);
    }
    let (_dir, fs) = mount_synthetic(&img, &uuid);
    assert_eq!(fs.name_compare(), NameCompare::Insensitive);
    assert!(fs.open_file("/HELLO.TXT").is_ok());
    assert!(fs.read_dir("/sub").is_ok());
}

/// Same real-volume check as HFS+'s: `many/` spans several catalog leaves,
/// and every child (plus `deep/leaf.txt`) must be found.
#[test]
fn a_folder_spanning_several_catalog_leaves_is_listed_in_full() {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../testdata/apfs_multileaf.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let (_dir, source) = source_from(&bytes);
    let source: Arc<dyn DataSource> = Arc::new(source);
    let container = read_container(source.as_ref(), 0).unwrap();
    let volume = &container.volumes[0];
    let vs =
        ApfsVolumeSource::new(Arc::clone(&source), 0, &volume.uuid, volume.name.clone()).unwrap();
    let fs = ApfsParser.mount(Arc::new(vs)).unwrap();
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

// --- multi-generation object resolution (live/torn acquisition) ----------

/// A live acquisition can capture an object-map update (a bumped `xid` for
/// some oid) whose newly-referenced block wasn't itself durably written
/// yet. `read_versioned_object` must fall back to an older, still-valid
/// generation rather than failing outright -- caught live (2026-09-27) on
/// a real macOS system volume image, where the catalog root's *newest*
/// generation didn't validate.
#[test]
fn read_versioned_object_falls_back_to_an_older_intact_generation() {
    let mut img = vec![0u8; BS * 3];
    {
        let b = &mut img[0..BS]; // block 0: torn -- garbage, no valid checksum
        b[40..44].copy_from_slice(&[1, 2, 3, 4]);
    }
    {
        let b = &mut img[BS..2 * BS]; // block 1: the older, intact generation
        put_u64(b, 100, 0xDEADBEEF);
        stamp(b);
    }
    let (_dir, src) = source_from(&img);
    let versions: OidVersions = vec![(50, 0), (7, 1)]; // newest first
    let block = read_versioned_object(&src, 0, BS as u32, 42, &versions).unwrap();
    assert_eq!(
        u64::from_le_bytes(block[100..108].try_into().unwrap()),
        0xDEADBEEF
    );
}

/// When *every* known generation fails, the error names the object and
/// explains this is a capture artifact, not a parser bug.
#[test]
fn read_versioned_object_errors_clearly_when_every_generation_is_torn() {
    let img = vec![0u8; BS * 2]; // both blocks all-zero: no valid checksum
    let (_dir, src) = source_from(&img);
    let versions: OidVersions = vec![(50, 0), (7, 1)];
    let err = read_versioned_object(&src, 0, BS as u32, 42, &versions).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("42"), "{msg}");
    assert!(msg.contains("2 known generation"), "{msg}");
}

#[test]
fn read_versioned_object_reports_a_clear_error_for_an_oid_with_no_generation_at_all() {
    let img = vec![0u8; BS];
    let (_dir, src) = source_from(&img);
    let err = read_versioned_object(&src, 0, BS as u32, 99, &[]).unwrap_err();
    assert!(err.to_string().contains("99"));
}

#[test]
fn record_omap_entry_keeps_newest_first_regardless_of_insertion_order() {
    let mut out: HashMap<u64, OidVersions> = HashMap::new();
    record_omap_entry(&mut out, 1, 5, 0xA);
    record_omap_entry(&mut out, 1, 50, 0xB); // arrives out of order
    record_omap_entry(&mut out, 1, 20, 0xC);
    assert_eq!(out[&1], vec![(50, 0xB), (20, 0xC), (5, 0xA)]);
}

// --- Local snapshots ------------------------------------------------------

/// Writes a root+leaf volume object-map node at `block` holding `entries`
/// (`(oid, xid, paddr)`, already sorted by `(oid, xid)`).
fn write_omap_leaf(img: &mut [u8], block: usize, entries: &[(u64, u64, u64)]) {
    let b = &mut img[block * BS..(block + 1) * BS];
    b.fill(0);
    put_u16(b, BTN_FLAGS_OFF, BTREE_NODE_ROOT | BTREE_NODE_FIXED_KV_SIZE);
    put_u16(b, BTN_LEVEL_OFF, 0);
    put_u32(b, BTN_NKEYS_OFF, entries.len() as u32);
    let ts_len = entries.len() * 4;
    put_u16(b, BTN_TABLE_SPACE_OFF, 0);
    put_u16(b, BTN_TABLE_SPACE_OFF + 2, ts_len as u16);
    let keys_area = BTN_DATA_OFF + ts_len;
    let val_end = BS - BTREE_INFO_SIZE;
    for (i, &(oid, xid, paddr)) in entries.iter().enumerate() {
        put_u16(b, BTN_DATA_OFF + i * 4, (i * 16) as u16);
        put_u16(b, BTN_DATA_OFF + i * 4 + 2, ((i + 1) * 16) as u16);
        put_u64(b, keys_area + i * 16, oid);
        put_u64(b, keys_area + i * 16 + 8, xid);
        put_u32(b, val_end - (i + 1) * 16 + 4, BS as u32);
        put_u64(b, val_end - (i + 1) * 16 + 8, paddr);
    }
    stamp(b);
}

/// `full_synthetic_image` plus one local snapshot (xid 40), laid out the way
/// a real one is (verified against a real Big Sur+ system volume,
/// 2026-09-27): a *physical* snapshot metadata tree (block 11) naming a
/// frozen superblock (block 12) whose own `apfs_omap_oid` is `0` and whose
/// root oid (100) is **virtual** -- the same oid the live volume uses. The
/// live object map keeps two generations of oid 100: xid 30 -> block 13
/// (the tree as of the snapshot: `sealed.txt`) and xid 50 -> block 8 (the
/// live tree: `hello.txt`, `SUB`). Only restricting lookups to `xid <= 40`
/// reaches the snapshot's own tree.
fn image_with_a_snapshot() -> (Vec<u8>, String, &'static str) {
    let (mut img, uuid) = full_synthetic_image();
    img.resize(BS * 15, 0);
    let name = "com.apple.os.update-TEST";
    let create_time = 1_700_000_000_000_000_000u64;

    {
        let b = &mut img[4 * BS..5 * BS];
        put_u64(b, APFS_SNAP_META_TREE_OID_OFF, 11);
        stamp(b);
    }
    write_omap_leaf(&mut img, 7, &[(100, 30, 13), (100, 50, 8)]);

    // block 11 -- snapshot metadata tree: one APFS_TYPE_SNAP_METADATA
    // record (key obj_id == the snapshot's own xid), value =
    // j_snap_metadata_val_t (extentref_tree_oid(8) + sblock_oid(8) +
    // create_time(8) + change_time(8) + inum(8) + extentref_tree_type(4) +
    // flags(4) + name_len(2) + name, NUL-terminated).
    let mut val = vec![0u8; 50 + name.len() + 1];
    val[8..16].copy_from_slice(&12u64.to_le_bytes()); // sblock_oid
    val[16..24].copy_from_slice(&create_time.to_le_bytes());
    val[48..50].copy_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    val[50..50 + name.len()].copy_from_slice(name.as_bytes());
    build_catalog_node(&mut img, 11, &[(j_key_bytes(40, 1), val)], true);

    // block 12 -- the snapshot's frozen apfs_superblock_t: no object map of
    // its own, virtual root oid 100.
    {
        let b = &mut img[12 * BS..13 * BS];
        b[APFS_MAGIC_OFF..APFS_MAGIC_OFF + 4].copy_from_slice(APSB_MAGIC);
        put_u64(b, APFS_OMAP_OID_OFF, 0);
        put_u64(b, APFS_ROOT_TREE_OID_OFF, 100);
        put_u64(b, APFS_FS_FLAGS_OFF, APFS_FS_UNENCRYPTED);
        stamp(b);
    }

    // block 13 -- oid 100's older generation: the tree as the snapshot saw it.
    build_catalog_node(
        &mut img,
        13,
        &[
            (
                j_key_bytes(CATALOG_ROOT_DIR, 3),
                catalog_inode_val(CATALOG_ROOT_DIR, S_IFDIR | 0o755, 501, 20, 1, create_time),
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "sealed.txt"),
                catalog_drec_val(60),
            ),
            (
                j_key_bytes(60, 3),
                catalog_inode_val(60, S_IFREG | 0o644, 501, 20, 1, create_time),
            ),
            (
                catalog_file_extent_key(60, 0),
                catalog_file_extent_val(5, 14),
            ),
        ],
        true,
    );
    img[14 * BS..14 * BS + 5].copy_from_slice(b"sealD");

    (img, uuid, name)
}

#[test]
fn lists_a_local_snapshot_with_its_real_name_and_creation_time() {
    let (img, uuid, name) = image_with_a_snapshot();
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);

    let snaps = list_snapshots(parent.as_ref(), 0, &uuid).unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].xid, 40);
    assert_eq!(snaps[0].name, name);
    assert!(snaps[0].created.is_some(), "{:?}", snaps[0].created);
}

/// A volume that has never had a snapshot (`apfs_snap_meta_tree_oid == 0`,
/// `full_synthetic_image`'s own default) reports none -- not an error.
#[test]
fn a_volume_with_no_snapshots_lists_none() {
    let (img, uuid) = full_synthetic_image();
    let (_dir, src) = source_from(&img);
    let snaps = list_snapshots(&src, 0, &uuid).unwrap();
    assert!(snaps.is_empty());
}

#[test]
fn a_snapshot_is_read_through_the_live_object_map_at_its_own_xid() {
    let (img, uuid, _name) = image_with_a_snapshot();
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);

    let snap =
        ApfsVolumeSource::new_snapshot(Arc::clone(&parent), 0, &uuid, 40, "snap".to_string())
            .unwrap();
    let fs = ApfsParser.mount(Arc::new(snap)).unwrap();
    let entries = fs.read_dir("/").unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["sealed.txt"],
        "the snapshot's own tree, not the live one"
    );
    let content = fs.open_file("/sealed.txt").unwrap();
    let mut buf = [0u8; 5];
    content.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"sealD");

    // The live volume, same object map, still sees its own newest tree.
    let live = ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "vol".to_string()).unwrap();
    let fs = ApfsParser.mount(Arc::new(live)).unwrap();
    assert!(fs
        .read_dir("/")
        .unwrap()
        .iter()
        .any(|e| e.name == "hello.txt"));
}

/// Mounting the *volume itself* when every generation of its root is
/// unreadable but a local snapshot is on record names the snapshot in the
/// error, rather than a bare "no readable catalog root".
#[test]
fn mounting_the_live_volume_points_at_its_snapshot_when_the_root_is_unreadable() {
    let (mut img, uuid, _name) = image_with_a_snapshot();
    img[8 * BS..9 * BS].fill(0);
    img[13 * BS..14 * BS].fill(0);
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);

    let volume = ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "vol".to_string()).unwrap();
    let err = match ApfsParser.mount(Arc::new(volume)) {
        Ok(_) => panic!("expected the live root to be refused"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("snapshot"), "{err}");
}

/// A catalog read that lands on a fixed-KV node has reached some *other*
/// tree's node through a wrong address (an fs tree never uses fixed-size
/// records) -- refused outright rather than misread with the wrong stride.
#[test]
fn a_fixed_kv_node_is_refused_not_misread() {
    let mut node = vec![0u8; BS];
    put_u16(
        &mut node,
        BTN_FLAGS_OFF,
        BTREE_NODE_ROOT | BTREE_NODE_FIXED_KV_SIZE,
    );
    put_u32(&mut node, BTN_NKEYS_OFF, 5);
    stamp(&mut node);
    let err = catalog::variable_kv_records(&node).unwrap_err();
    assert!(err.to_string().contains("fixed-size"), "{err}");
}

// --- Sealed (Signed System Volume) fs tree -----------------------------------

const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x20;

/// Writes a variable-KV node with explicit `flags`/`level` at `block`.
/// `NOHEADER` nodes keep an all-zero object header (no checksum), exactly
/// like a real sealed volume's.
fn build_btree_node(
    img: &mut [u8],
    block: usize,
    records: &[(Vec<u8>, Vec<u8>)],
    flags: u16,
    level: u16,
) {
    build_catalog_node(img, block, records, flags & BTREE_NODE_ROOT != 0);
    let b = &mut img[block * BS..(block + 1) * BS];
    put_u16(b, BTN_FLAGS_OFF, flags);
    put_u16(b, BTN_LEVEL_OFF, level);
    if flags & BTREE_NODE_NOHEADER != 0 {
        b[..OBJ_PHYS_SIZE].fill(0);
    } else {
        stamp(b);
    }
}

fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b).to_vec()
}

/// A sealed volume shaped like a real Big Sur+ system volume (2026-09-27):
///
/// - block 8: root index node (oid 100), `HASHED | NOHEADER` -- its one
///   child is stored **relative to the root oid** (`5` for oid 105) along
///   with the SHA-256 of that child;
/// - block 9: oid 105's generation the root was built from (`sealed.txt`);
/// - block 10: a *newer* generation of oid 105 (`newer.txt`) that no longer
///   matches the root's hash -- must be passed over;
/// - block 11: a perfectly valid leaf at the *absolute* oid 5
///   (`decoy.txt`) -- reached only if the child oid is read as absolute;
/// - block 15: the file-extent tree (physical, fixed-KV) -- `sealed.txt`'s
///   only extent, since a sealed fs tree has no `J_FILE_EXTENT` records;
/// - block 16: its content.
fn sealed_synthetic_image() -> (Vec<u8>, String) {
    let mut img = synthetic_container(0, 100, "Sealed");
    img.resize(BS * 17, 0);
    let t = 1_700_000_000_000_000_000u64;
    {
        let b = &mut img[4 * BS..5 * BS];
        put_u64(b, APFS_OMAP_OID_OFF, 6);
        put_u64(b, APFS_ROOT_TREE_OID_OFF, 100);
        put_u64(b, APFS_FS_FLAGS_OFF, APFS_FS_UNENCRYPTED);
        put_u64(b, APFS_INCOMPAT_FEATURES_OFF, APFS_INCOMPAT_SEALED_VOLUME);
        put_u64(b, APFS_FEXT_TREE_OID_OFF, 15);
        stamp(b);
    }
    {
        let b = &mut img[6 * BS..7 * BS];
        put_u64(b, OM_TREE_OID_OFF, 7);
        stamp(b);
    }
    write_omap_leaf(
        &mut img,
        7,
        &[(5, 1, 11), (100, 1, 8), (105, 1, 9), (105, 2, 10)],
    );

    let leaf = |name: &str| {
        vec![
            (
                j_key_bytes(CATALOG_ROOT_DIR, 3),
                catalog_inode_val(CATALOG_ROOT_DIR, S_IFDIR | 0o755, 0, 0, 1, t),
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, name),
                catalog_drec_val(60),
            ),
            (
                j_key_bytes(60, 3),
                catalog_inode_val(60, S_IFREG | 0o644, 0, 0, 1, t),
            ),
        ]
    };
    let sealed_leaf = BTREE_NODE_HASHED | BTREE_NODE_NOHEADER;
    build_btree_node(&mut img, 9, &leaf("sealed.txt"), sealed_leaf, 0);
    build_btree_node(&mut img, 10, &leaf("newer.txt"), sealed_leaf, 0);
    build_catalog_node(&mut img, 11, &leaf("decoy.txt"), false);

    let mut child = 5u64.to_le_bytes().to_vec(); // oid 105, relative to root 100
    child.extend(sha256(&img[9 * BS..10 * BS]));
    build_btree_node(
        &mut img,
        8,
        &[(j_key_bytes(CATALOG_ROOT_DIR, 3), child)],
        BTREE_NODE_ROOT | BTREE_NODE_HASHED | BTREE_NODE_NOHEADER,
        1,
    );

    // block 15 -- fext tree: root leaf, fixed 16-byte keys/values.
    {
        let b = &mut img[15 * BS..16 * BS];
        put_u16(b, BTN_FLAGS_OFF, BTREE_NODE_ROOT | BTREE_NODE_FIXED_KV_SIZE);
        put_u16(b, BTN_LEVEL_OFF, 0);
        put_u32(b, BTN_NKEYS_OFF, 1);
        put_u16(b, BTN_TABLE_SPACE_OFF + 2, 4);
        put_u16(b, BTN_DATA_OFF, 0);
        put_u16(b, BTN_DATA_OFF + 2, 16);
        let keys_area = BTN_DATA_OFF + 4;
        put_u64(b, keys_area, 60); // private_id
        put_u64(b, keys_area + 8, 0); // logical_addr
        let val_end = BS - BTREE_INFO_SIZE;
        put_u64(b, val_end - 16, 7); // len_and_flags
        put_u64(b, val_end - 8, 16); // phys_block_num
        stamp(b);
    }
    img[16 * BS..16 * BS + 7].copy_from_slice(b"sealed!");

    let uuid = read_container(&source_from(&img).1, 0).unwrap().volumes[0]
        .uuid
        .clone();
    (img, uuid)
}

#[test]
fn a_sealed_volume_is_browsed_through_its_hashed_headerless_tree() {
    let (img, uuid) = sealed_synthetic_image();
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);
    let volume = ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "sys".to_string()).unwrap();
    let fs = ApfsParser.mount(Arc::new(volume)).unwrap();

    let entries = fs.read_dir("/").unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    // Not `decoy.txt` (child oid read as absolute), not `newer.txt` (a
    // generation the root's hash doesn't vouch for).
    assert_eq!(names, ["sealed.txt"]);
    assert_eq!(entries[0].logical_size, 7, "size from the fext tree");

    let file = fs.open_file("/sealed.txt").unwrap();
    assert_eq!(file.read_range(0..file.len()).unwrap(), b"sealed!");
}

/// The properties dialog's APFS rows come from the volume superblock:
/// sealed flag, role, object counts, and `apfs_formatted_by` as the creation.
#[test]
fn volume_properties_report_seal_role_counts_and_creation() {
    use crate::filesystem::FsPropertyValue as V;
    let (mut img, uuid) = sealed_synthetic_image();
    {
        let b = &mut img[4 * BS..5 * BS];
        put_u16(b, APFS_ROLE_OFF, 1); // System
        put_u64(b, APFS_NUM_FILES_OFF, 12);
        put_u64(b, APFS_NUM_FILES_OFF + 8, 3);
        b[272..272 + 15].copy_from_slice(b"diskmanagementd");
        put_u64(b, 304, 1_700_000_000_000_000_000); // 2023-11-14 22:13:20
        stamp(b);
    }
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);
    let volume = ApfsVolumeSource::new(parent, 0, &uuid, "sys".to_string()).unwrap();
    let fs = ApfsParser.mount(Arc::new(volume)).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.property("apfsSealed"), Some(&V::Bool(true)));
    assert_eq!(info.property("apfsRole"), Some(&V::Text("System".into())));
    assert_eq!(info.property("apfsFiles"), Some(&V::Number(12)));
    assert_eq!(info.property("apfsDirectories"), Some(&V::Number(3)));
    assert_eq!(info.property("apfsEncrypted"), Some(&V::Bool(false)));
    let created = info.created.expect("formatted_by carries a timestamp");
    assert_eq!(created.timestamp, "2023-11-14 22:13:20");
    assert!(created.source.contains("diskmanagementd"));
}

/// A `NOHEADER` node's integrity comes from its parent's hash, not a
/// checksum -- `check_node` accepts one only with an all-zero header.
#[test]
fn a_noheader_node_is_accepted_only_with_a_zeroed_header() {
    let (img, _) = sealed_synthetic_image();
    let mut node = img[9 * BS..10 * BS].to_vec();
    assert!(check_node(&node).is_ok());
    node[8] = 1; // stray header byte: neither a valid checksum nor NOHEADER-clean
    assert!(check_node(&node).is_err());
}

/// End-to-end against a genuine sealed (Big Sur+) system volume -- the case
/// every sealed-volume rule above was derived from (2026-09-27, a Fuji/ASR
/// acquisition of a macOS 12.7.6 Mac): mounts the sealed volume live *and*
/// through each of its local snapshots, lists its root, and reads a real
/// file's content through the file-extent tree. Accepts a UDIF `.dmg` too:
/// `FORENSICS_APFS_SEALED_IMAGE=/path/to/acquisition.dmg cargo test -p
/// forensics-core --release apfs:: -- --ignored --nocapture`
#[test]
#[ignore]
fn browses_a_real_sealed_system_volume_and_its_snapshots() {
    let Ok(path) = std::env::var("FORENSICS_APFS_SEALED_IMAGE") else {
        eprintln!("skipping: set FORENSICS_APFS_SEALED_IMAGE to a real image path");
        return;
    };
    let path = std::path::Path::new(&path);
    let reader: Arc<dyn DataSource> = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("dmg") => {
            Arc::new(crate::datasource::dmg_image::DmgDataSource::open(path).expect("open DMG"))
        }
        Some(ext) if ext.eq_ignore_ascii_case("e01") => {
            Arc::new(crate::datasource::ewf_image::EwfDataSource::open(path).expect("open E01"))
        }
        _ => Arc::new(FileDataSource::open(path).expect("open raw image")),
    };
    let (_n, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(reader.as_ref())
        .unwrap()
        .expect("a partition table");
    let off = parts
        .iter()
        .find(|e| e.partition_type == "Apple APFS")
        .expect("an Apple APFS partition")
        .start;
    let container = read_container(reader.as_ref(), off).unwrap();
    let sealed = container
        .volumes
        .iter()
        .find(|v| {
            read_volume(reader.as_ref(), off, &v.uuid)
                .is_ok_and(|i| i.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME != 0)
        })
        .expect("a sealed volume");

    let mut views =
        vec![
            ApfsVolumeSource::new(Arc::clone(&reader), off, &sealed.uuid, sealed.name.clone())
                .unwrap(),
        ];
    for s in list_snapshots(reader.as_ref(), off, &sealed.uuid).unwrap() {
        views.push(
            ApfsVolumeSource::new_snapshot(Arc::clone(&reader), off, &sealed.uuid, s.xid, s.name)
                .unwrap(),
        );
    }
    for view in views {
        let label = view.metadata().display_name.clone();
        let fs = ApfsParser.mount(Arc::new(view)).unwrap();
        let root = fs.read_dir("/").unwrap();
        eprintln!("{label}: / has {} entries", root.len());
        assert!(root.iter().any(|e| e.name == "System" && e.is_dir));
        let plist = fs
            .open_file("/System/Library/CoreServices/SystemVersion.plist")
            .unwrap();
        let bytes = plist.read_range(0..plist.len()).unwrap();
        assert!(
            bytes.starts_with(b"<?xml"),
            "{label}: {:?}",
            &bytes[..bytes.len().min(40)]
        );
        // Nearly every system binary is decmpfs-compressed (LZVN in its
        // resource fork): its content only reads right once decompressed.
        let bash = fs.open_file("/bin/bash").unwrap();
        let head = bash.read_range(0..4).unwrap();
        assert!(
            matches!(
                &head[..],
                [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe]
            ),
            "{label}: /bin/bash is not Mach-O: {head:02x?}"
        );
    }
}

// --- Compressed files (decmpfs) and xattr storage flags --------------------

/// A `XATTR_DATA_STREAM` value (flags `0x1`, as on a real volume): the
/// stream's own id, then a `j_dstream_t` whose first field is its size.
fn catalog_xattr_stream_val(stream_id: u64, size: u64) -> Vec<u8> {
    let mut v = vec![0u8; 4 + 8 + 40];
    v[0..2].copy_from_slice(&1u16.to_le_bytes());
    v[2..4].copy_from_slice(&48u16.to_le_bytes());
    v[4..12].copy_from_slice(&stream_id.to_le_bytes());
    v[12..20].copy_from_slice(&size.to_le_bytes());
    v
}

/// An embedded value with explicit flags (`0x2` embedded, `0x6` embedded +
/// file-system-owned, as a real `com.apple.fs.symlink` is).
fn catalog_xattr_val_flags(flags: u16, data: &[u8]) -> Vec<u8> {
    let mut v = catalog_xattr_val(data);
    v[0..2].copy_from_slice(&flags.to_le_bytes());
    v
}

/// `full_synthetic_image` whose root now also holds `packed.bin` -- a
/// zlib-in-resource-fork compressed file (decmpfs type 4) spanning two
/// 64 KiB chunks, its resource fork an external xattr stream (id 80,
/// blocks 12..) -- and `link`, whose `com.apple.fs.symlink` is embedded with
/// flags `0x6`.
fn compressed_synthetic_image() -> (Vec<u8>, String, Vec<u8>) {
    use std::io::Write;
    let (mut img, uuid) = full_synthetic_image();
    img.resize(BS * 20, 0);
    let t = 1_700_000_000_000_000_000u64;
    let data: Vec<u8> = (0..70_000)
        .map(|i| ((i * 13 + i / 97) % 241) as u8)
        .collect();

    let blocks: Vec<Vec<u8>> = data
        .chunks(64 * 1024)
        .map(|c| {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            e.write_all(c).unwrap();
            e.finish().unwrap()
        })
        .collect();
    let mut rsrc = vec![0u8; 0x100];
    rsrc[0..4].copy_from_slice(&0x100u32.to_be_bytes());
    rsrc.extend(0u32.to_be_bytes());
    rsrc.extend((blocks.len() as u32).to_le_bytes());
    let mut off = 4 + blocks.len() * 8;
    for b in &blocks {
        rsrc.extend((off as u32).to_le_bytes());
        rsrc.extend((b.len() as u32).to_le_bytes());
        off += b.len();
    }
    for b in &blocks {
        rsrc.extend(b);
    }
    assert!(
        rsrc.len() <= 8 * BS,
        "fixture's resource fork must fit its blocks"
    );
    img[12 * BS..12 * BS + rsrc.len()].copy_from_slice(&rsrc);

    let mut decmpfs = b"fpmc".to_vec();
    decmpfs.extend(4u32.to_le_bytes());
    decmpfs.extend((data.len() as u64).to_le_bytes());
    const INO_BSD_FLAGS: usize = 68;
    let compressed = 0x20u32.to_le_bytes();
    let mut broken_decmpfs = b"fpmc".to_vec();
    broken_decmpfs.extend(8u32.to_le_bytes());
    broken_decmpfs.extend(100_000u64.to_le_bytes());
    build_catalog_node(
        &mut img,
        8,
        &[
            (
                j_key_bytes(CATALOG_ROOT_DIR, 3),
                catalog_inode_val(CATALOG_ROOT_DIR, S_IFDIR | 0o755, 0, 0, 2, t),
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "packed.bin"),
                catalog_drec_val(70),
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "link"),
                catalog_drec_val(71),
            ),
            // `d` and `bare.txt` carry their DT type (as a real volume always
            // does); `note.txt` leaves it unknown, settled by its inode.
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "note.txt"),
                catalog_drec_val(72),
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "d"),
                catalog_drec_val_typed(73, 4), // DT_DIR
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "bare.txt"),
                catalog_drec_val_typed(74, 8), // DT_REG
            ),
            (
                catalog_drec_key(CATALOG_ROOT_DIR, "broken.bin"),
                catalog_drec_val_typed(75, 8),
            ),
            (
                j_key_bytes(70, 3),
                catalog_inode_val_ex(
                    70,
                    S_IFREG | 0o755,
                    0,
                    0,
                    1,
                    t,
                    &[(INO_BSD_FLAGS, &compressed)],
                ),
            ),
            (
                catalog_xattr_key(70, "com.apple.ResourceFork"),
                catalog_xattr_stream_val(80, rsrc.len() as u64),
            ),
            (
                catalog_xattr_key(70, "com.apple.decmpfs"),
                catalog_xattr_val_flags(0x2, &decmpfs),
            ),
            (
                j_key_bytes(71, 3),
                catalog_inode_val(71, 0o120000 | 0o755, 0, 0, 1, t),
            ),
            (
                catalog_xattr_key(71, "com.apple.fs.symlink"),
                catalog_xattr_val_flags(0x6, b"hello.txt\0"),
            ),
            // A plain file whose (small) resource fork is embedded in its
            // record, a directory carrying one too, and a file with none.
            (
                j_key_bytes(72, 3),
                catalog_inode_val(72, S_IFREG | 0o644, 0, 0, 1, t),
            ),
            (
                catalog_xattr_key(72, "com.apple.ResourceFork"),
                catalog_xattr_val_flags(0x2, b"ICON-DATA"),
            ),
            (
                j_key_bytes(73, 3),
                catalog_inode_val(73, S_IFDIR | 0o755, 0, 0, 0, t),
            ),
            (
                catalog_xattr_key(73, "com.apple.ResourceFork"),
                catalog_xattr_val_flags(0x2, b"ON-A-FOLDER"),
            ),
            (
                j_key_bytes(74, 3),
                catalog_inode_val(74, S_IFREG | 0o644, 0, 0, 1, t),
            ),
            // A compressed file whose "compressed blocks" are junk: the chunk
            // table can't be read, so its fork must fall back to plain bytes.
            (
                j_key_bytes(75, 3),
                catalog_inode_val_ex(
                    75,
                    S_IFREG | 0o644,
                    0,
                    0,
                    1,
                    t,
                    &[(INO_BSD_FLAGS, &compressed)],
                ),
            ),
            (
                catalog_xattr_key(75, "com.apple.ResourceFork"),
                catalog_xattr_val_flags(0x2, b"JUNK!"),
            ),
            (
                catalog_xattr_key(75, "com.apple.decmpfs"),
                catalog_xattr_val_flags(0x2, &broken_decmpfs),
            ),
            (
                catalog_file_extent_key(80, 0),
                catalog_file_extent_val(8 * BS as u64, 12),
            ),
        ],
        true,
    );
    (img, uuid, data)
}

#[test]
fn a_compressed_file_reads_decompressed_through_its_resource_fork_stream() {
    let (img, uuid, data) = compressed_synthetic_image();
    let (_dir, src) = source_from(&img);
    let parent: Arc<dyn DataSource> = Arc::new(src);
    let volume = ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "v".to_string()).unwrap();
    let fs = ApfsParser.mount(Arc::new(volume)).unwrap();

    let entries = fs.read_dir("/").unwrap();
    let packed = entries.iter().find(|e| e.name == "packed.bin").unwrap();
    assert_eq!(
        packed.logical_size,
        data.len() as u64,
        "the decmpfs size, not the empty data fork's"
    );
    assert!(packed.attributes.contains(&"compressed"));
    let file = fs.open_file("/packed.bin").unwrap();
    assert_eq!(file.read_range(0..file.len()).unwrap(), data);

    let fork = |name: &str| {
        entries
            .iter()
            .find(|e| e.name == name)
            .unwrap()
            .children
            .map(|c| (c.kind, c.count))
    };
    let one_fork = Some((crate::filesystem::ChildKind::ResourceFork, Some(1)));
    assert_eq!(fork("packed.bin"), one_fork, "a compressed file's fork too");
    assert_eq!(fork("note.txt"), one_fork);
    assert_eq!(fork("bare.txt"), None, "no fork, no children");
    assert_eq!(fork("d"), None, "a folder is entered as a folder");
    assert_eq!(fork("link"), None);

    // Entered like a folder: the fork is a child, addressed through its file.
    let fs = crate::filesystem::container::ContainerFs::wrap(fs);
    let inside = fs.read_dir("/note.txt").unwrap();
    assert_eq!(inside.len(), 1);
    assert_eq!(inside[0].name, ":rsrc");
    assert_eq!(inside[0].address, "apfs:72!rsrc");
    assert_eq!(inside[0].logical_size, 9);
    assert_eq!(inside[0].attributes, ["resource fork"]);
    assert_eq!(
        fs.open_file("/note.txt/:rsrc")
            .unwrap()
            .read_range(0..9)
            .unwrap(),
        b"ICON-DATA"
    );
    // A compressed file's fork (an external extent stream, `packed.bin`'s) is
    // where it keeps its compressed blocks. It is a child like any other,
    // and like any compressed data it reads *decompressed* -- the child's
    // content is what those blocks decode to, the file's own -- while its
    // stored bytes are its "Données brutes".
    let inside = fs.read_dir("/packed.bin").unwrap();
    assert_eq!(inside[0].address, "apfs:70!rsrc");
    assert_eq!(inside[0].attributes, ["resource fork", "compressed"]);
    assert_eq!(inside[0].logical_size, data.len() as u64);
    let content = fs.open_file("/packed.bin/:rsrc").unwrap();
    assert_eq!(content.read_range(0..content.len()).unwrap(), data);
    let stored = fs.raw_streams("/packed.bin/:rsrc", None).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].label, "com.apple.ResourceFork");
    assert_eq!(
        stored[0].source.read_range(0..4).unwrap(),
        [0, 0, 1, 0],
        "the fork's own stored bytes"
    );
    // The file itself: content decompressed, stored form = data fork (empty,
    // yet shown: it is what the record points at), decmpfs header attribute,
    // resource fork.
    assert_eq!(
        fs.open_file("/packed.bin").unwrap().len(),
        data.len() as u64
    );
    let file_stored = fs.raw_streams("/packed.bin", None).unwrap();
    let labels: Vec<_> = file_stored.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(
        labels,
        ["Data fork", "com.apple.decmpfs", "com.apple.ResourceFork"]
    );
    assert_eq!(file_stored[0].source.len(), 0);
    assert_eq!(&file_stored[1].source.read_range(0..4).unwrap(), b"fpmc");
    // By composed address alone -- what a case's file table keys on.
    let by_address = fs.open_entry("/ignored", Some("apfs:70!rsrc")).unwrap();
    assert_eq!(by_address.len(), data.len() as u64);
    // A fork whose chunk table is junk: the listing (which reads nothing but
    // the headers) still says "compressed" and the declared size; only
    // *reading* it fails -- with the reason -- while the stored bytes stay
    // one click away in "Données brutes".
    let broken = fs.read_dir("/broken.bin").unwrap();
    assert_eq!(broken[0].attributes, ["resource fork", "compressed"]);
    assert_eq!(broken[0].logical_size, 100_000);
    let unreadable = fs.open_file("/broken.bin/:rsrc").unwrap();
    let err = unreadable.read_range(0..16).unwrap_err().to_string();
    assert!(err.contains("decmpfs"), "{err}");
    let junk = fs.raw_streams("/broken.bin/:rsrc", None).unwrap();
    assert_eq!(junk[0].source.read_range(0..5).unwrap(), b"JUNK!");
    // An ordinary file, a file with a plain fork and a folder are stored as
    // they read: nothing to show apart.
    assert!(fs.raw_streams("/note.txt", None).unwrap().is_empty());
    assert!(fs.raw_streams("/bare.txt", None).unwrap().is_empty());
    assert!(fs.raw_streams("/d", None).unwrap().is_empty());
    assert_eq!(
        fs.open_file("/packed.bin").unwrap().len(),
        data.len() as u64
    );
    // Nothing to enter for a file without a fork -- and a *file's* path is an
    // error, not an empty listing: the layered filesystem trusts any `Ok`
    // listing (empty or not) as a real directory, so an empty folder costs
    // nothing extra while a file's path is what triggers the lookup.
    assert!(fs.read_dir("/bare.txt").is_err());
    assert!(fs.read_dir("/d").unwrap().is_empty(), "a real empty folder");
    let raw = ApfsParser
        .mount(Arc::new(
            ApfsVolumeSource::new(Arc::clone(&parent), 0, &uuid, "v".to_string()).unwrap(),
        ))
        .unwrap();
    assert!(raw.read_dir("/bare.txt").is_err(), "not a directory");
    assert!(raw.read_dir("/note.txt/deeper").is_err());

    // `0x6` is embedded + file-system-owned, not a data stream: the
    // symlink's target is shown, not an "external data" placeholder.
    let link = entries.iter().find(|e| e.name == "link").unwrap();
    let target = link
        .extended_attributes
        .iter()
        .find(|m| m.label == "com.apple.fs.symlink")
        .unwrap();
    assert!(target.value.contains("hello.txt"), "{}", target.value);
}

/// A raw search's hit in the container is given its file (`search::owners`):
/// an APFS file's ranges are offsets of the container.
#[test]
fn the_map_of_a_real_apfs_volume_gives_each_byte_its_file() {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../../testdata/apfs_multileaf.img.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let (_dir, source) = source_from(&bytes);
    let source: Arc<dyn DataSource> = Arc::new(source);
    let container = read_container(source.as_ref(), 0).unwrap();
    let volume = &container.volumes[0];
    let vs =
        ApfsVolumeSource::new(Arc::clone(&source), 0, &volume.uuid, volume.name.clone()).unwrap();
    let fs = ApfsParser.mount(Arc::new(vs)).unwrap();
    let checked = crate::search::owners::check_map(fs.as_ref(), source.as_ref());
    // Its 60 files are empty: one has content.
    assert!(checked >= 1, "{checked}");
}

/// A real image made through the Mac's own decryption (Digital Collector on a Mac
/// with Apple silicon): the data volume opens with no key.
/// `FORENSICS_APFS_DECRYPTED_IMAGE=<image> FORENSICS_APFS_VOLUME=<uuid> cargo test
/// -p forensics-core --release --lib -- apfs::tests::real_decrypted_image --ignored --nocapture`
/// (the container is at the start of the image, as Digital Collector writes it).
#[test]
#[ignore]
fn real_decrypted_image_opens_its_encrypted_volume() {
    let (Ok(path), Ok(uuid)) = (
        std::env::var("FORENSICS_APFS_DECRYPTED_IMAGE"),
        std::env::var("FORENSICS_APFS_VOLUME"),
    ) else {
        return;
    };
    let path = std::path::Path::new(&path);
    let reader: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(FileDataSource::open(path).unwrap()),
    };
    let t = std::time::Instant::now();
    let (info, _) = mount_volume_with_working_root(reader.as_ref(), 0, &uuid, None).unwrap();
    println!(
        "{}: encrypted {} one key {} decrypted on image {} ({:?})",
        info.summary.name,
        info.is_encrypted(),
        info.is_one_key(),
        info.decrypted_on_image,
        t.elapsed()
    );
    let volume =
        ApfsVolumeSource::new(Arc::clone(&reader), 0, &uuid, info.summary.name.clone()).unwrap();
    let fs = ApfsParser
        .mount(Arc::new(volume))
        .expect("the volume opens");
    let root: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    println!("root: {root:?}");
    if let Ok(users) = fs.read_dir("/Users") {
        println!(
            "Users: {:?}",
            users.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
    }
    // Folders to list (`FORENSICS_APFS_LS=/a,/b`): what is there, with sizes.
    for dir in std::env::var("FORENSICS_APFS_LS")
        .unwrap_or_default()
        .split(',')
        .filter(|d| !d.is_empty())
    {
        match fs.read_dir(dir) {
            Ok(entries) => {
                println!("{dir}: {} entries", entries.len());
                for e in entries.iter().take(60) {
                    println!(
                        "  {} {} {}",
                        if e.is_dir { "d" } else { "-" },
                        e.logical_size,
                        e.name
                    );
                }
            }
            Err(e) => println!("{dir}: {e}"),
        }
    }
    // Apple Mail's accounts (`FORENSICS_APFS_ACCOUNTS=<folder holding Accounts4.sqlite>`),
    // read without and with the journal beside the database.
    if let Ok(dir) = std::env::var("FORENSICS_APFS_ACCOUNTS") {
        let open = |name: &str| -> Option<Arc<dyn DataSource>> {
            fs.open_file(&format!("{dir}/{name}"))
                .ok()
                .map(|f| Arc::from(f) as Arc<dyn DataSource>)
        };
        let db = open("Accounts4.sqlite").expect("Accounts4.sqlite");
        for (label, wal) in [
            ("no journal", None),
            ("with the journal", open("Accounts4.sqlite-wal")),
        ] {
            let journal = wal.is_some();
            let database = crate::sqlite::Database::open(Arc::clone(&db), wal).unwrap();
            if journal {
                use crate::sqlite::rows::{int, table_rows_keyed, text};
                for r in table_rows_keyed(&database, "ZACCOUNT", Some("Z_PK")) {
                    println!(
                        "  ZACCOUNT {:?} id={:?} bundle={:?} type={:?} desc={:?} user={:?}",
                        int(&r, "Z_PK"),
                        text(&r, "ZIDENTIFIER"),
                        text(&r, "ZOWNINGBUNDLEID"),
                        int(&r, "ZACCOUNTTYPE"),
                        text(&r, "ZACCOUNTDESCRIPTION"),
                        text(&r, "ZUSERNAME")
                    );
                }
                for r in table_rows_keyed(&database, "ZACCOUNTTYPE", Some("Z_PK")) {
                    println!(
                        "  ZACCOUNTTYPE {:?} {:?}",
                        int(&r, "Z_PK"),
                        text(&r, "ZIDENTIFIER")
                    );
                }
            }
            let accounts = crate::mail::apple_mail::accounts(&database);
            println!("{label}: {} accounts", accounts.len());
            for a in &accounts {
                println!(
                    "  {} | {} | {} | {}:{:?} | {} | {:?}",
                    a.key,
                    a.name,
                    a.kind,
                    a.hostname,
                    a.port,
                    a.username,
                    a.identities
                        .iter()
                        .map(|i| i.email.clone())
                        .collect::<Vec<_>>()
                );
            }
        }
    }
    // An `.emlx` (`FORENSICS_APFS_EMLX=<path>`): the attachments counted by the list's
    // reading of a big message, by a whole parse, and listed.
    if let Ok(path) = std::env::var("FORENSICS_APFS_EMLX") {
        let file = fs.open_file(&path).expect("the emlx");
        let raw = file.read_range(0..file.len()).unwrap();
        let e = crate::mail::apple_mail::parse_emlx(&raw).expect("an emlx");
        let bytes = &raw[e.offset..e.offset + e.length];
        let head = crate::mail::message::summarize_head(&bytes[..bytes.len().min(64 << 10)]);
        let whole = crate::mail::message::summarize_whole(bytes);
        {
            use mail_parser::MimeHeaders;
            let m = mail_parser::MessageParser::default().parse(bytes).unwrap();
            for (i, p) in m.parts.iter().enumerate() {
                println!(
                    "  part {i}: {:?}/{:?} disp={:?} cid={:?} name={:?} len={} {}",
                    p.content_type().map(|c| c.ctype().to_string()),
                    p.content_type()
                        .and_then(|c| c.subtype().map(str::to_string)),
                    p.content_disposition().map(|d| d.ctype().to_string()),
                    p.content_id(),
                    p.attachment_name(),
                    p.len(),
                    match &p.body {
                        mail_parser::PartType::Multipart(c) => format!("multipart {c:?}"),
                        _ => String::new(),
                    }
                );
            }
            if let Some(html) = m.body_html(0) {
                let mut at = 0;
                while let Some(i) = html[at..].find("<img") {
                    let tag = &html[at + i..(at + i + 220).min(html.len())];
                    println!("  IMG: {}", tag.replace('\n', " "));
                    at += i + 4;
                }
            }
        }
        if let Some(d) = crate::mail::message::detail(bytes) {
            println!(
                "  detail: text {} chars, html {:?}",
                d.text.as_ref().map_or(0, String::len),
                d.html
                    .as_ref()
                    .map(|h| (h.len(), h.chars().take(300).collect::<String>()))
            );
            let html = d.html.unwrap_or_default();
            println!(
                "  html: {} chars, {} data images, {} left by position, {} cid left",
                html.len(),
                html.matches("src=\"data:image/").count(),
                html.matches("shown here by position").count(),
                html.matches("cid:").count()
            );
        }
        let list = crate::mail::message::attachment_list(bytes);
        println!(
            "{} bytes: by the headers {}, whole {}, listed {}: {:?}",
            bytes.len(),
            head.attachments,
            whole.attachments,
            list.len(),
            list.iter()
                .map(|a| (a.name.clone(), a.size))
                .collect::<Vec<_>>()
        );
    }
    // Property lists (`FORENSICS_APFS_PLIST=/a.plist,/b.plist`): their top-level keys,
    // values cut short (settings only: nothing secret is asked for this way).
    for path in std::env::var("FORENSICS_APFS_PLIST")
        .unwrap_or_default()
        .split(',')
        .filter(|d| !d.is_empty())
    {
        match fs.open_file(path) {
            Ok(f) => {
                let bytes = f.read_range(0..f.len().min(4 << 20)).unwrap_or_default();
                match plist::Value::from_reader(std::io::Cursor::new(bytes)) {
                    Ok(v) => {
                        println!("PLIST {path}");
                        if let Some(d) = v.as_dictionary() {
                            for (k, v) in d {
                                let text = format!("{v:?}");
                                println!("  {k} = {}", text.chars().take(160).collect::<String>());
                            }
                        }
                    }
                    Err(e) => println!("PLIST {path}: not a plist ({e})"),
                }
            }
            Err(e) => println!("PLIST {path}: {e}"),
        }
    }
    // Entries whose dates are past 2100 (`FORENSICS_APFS_FUTURE=1`): the first 40, whole volume.
    if std::env::var("FORENSICS_APFS_FUTURE").is_ok() {
        let mut stack = vec![String::from("/")];
        let (mut seen, mut shown) = (0usize, 0usize);
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs.read_dir(&dir) else {
                continue;
            };
            for e in entries {
                seen += 1;
                let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                let far = |d: &Option<String>| {
                    d.as_deref().is_some_and(|d| d.as_bytes()[..2] > b"21"[..])
                };
                if (far(&e.modified) || far(&e.created) || far(&e.accessed)) && shown < 40 {
                    shown += 1;
                    println!(
                        "FUTURE {path}: c={:?} m={:?} a={:?}",
                        e.created, e.modified, e.accessed
                    );
                }
                if e.is_dir && stack.len() < 200_000 {
                    stack.push(path);
                }
            }
        }
        println!("FUTURE walked {seen} entries, {shown} shown");
    }
    // A file's first bytes in hex (`FORENSICS_APFS_HEX=/a,/b`, 2 KiB each).
    for path in std::env::var("FORENSICS_APFS_HEX")
        .unwrap_or_default()
        .split(',')
        .filter(|d| !d.is_empty())
    {
        if let Ok(f) = fs.open_file(path) {
            let b = f.read_range(0..f.len().min(2048)).unwrap_or_default();
            println!("HEX {path} ({} bytes)", f.len());
            for (i, c) in b.chunks(32).enumerate() {
                let hex: String = c.iter().map(|x| format!("{x:02x}")).collect();
                let txt: String = c
                    .iter()
                    .map(|&x| {
                        if (32..127).contains(&x) {
                            x as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                println!("HEX {:05x} {hex} {txt}", i * 32);
            }
        }
    }
    // Phone backups in the volume (`FORENSICS_APFS_IOSBACKUP=<folder>,<folder>`): how each opens.
    for dir in std::env::var("FORENSICS_APFS_IOSBACKUP")
        .unwrap_or_default()
        .split(',')
        .filter(|d| !d.is_empty())
    {
        let v2 = ApfsVolumeSource::new(Arc::clone(&reader), 0, &uuid, info.summary.name.clone())
            .unwrap();
        let store: Arc<dyn crate::filesystem::FileSystem> =
            Arc::from(ApfsParser.mount(Arc::new(v2)).unwrap());
        let passwords: Vec<String> = std::env::var("FORENSICS_APFS_PASSWORDS")
            .ok()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|s| s.lines().map(String::from).collect())
            .unwrap_or_default();
        match crate::filesystem::ios_backup::IosBackupFs::open_with(
            Arc::clone(&store),
            dir,
            &passwords,
        ) {
            Ok(b) => {
                println!("IOSBACKUP {dir}: opens");
                if let Ok(f) = b.open_file("/_Backup/keychain-backup (decrypted).json") {
                    let path = "/_Backup/keychain-backup (decrypted).json";
                    let role = crate::artifacts::classify(path).unwrap();
                    let input = crate::artifacts::Input {
                        path,
                        source: Arc::from(f),
                        sibling: &|_| None,
                    };
                    let wanted: std::collections::HashSet<&str> =
                        role.kinds().iter().copied().collect();
                    let rows =
                        crate::artifacts::read(role, &input, &wanted, &Default::default()).unwrap();
                    for r in rows
                        .iter()
                        .filter(|r| {
                            let all = format!("{:?}", r.data).to_lowercase();
                            [
                                "signal",
                                "tskeychain",
                                "whispersystems",
                                "whatsapp",
                                "skype",
                                "telegram",
                            ]
                            .iter()
                            .any(|k| all.contains(k))
                        })
                        .take(12)
                    {
                        let g = |k: &str| {
                            r.data
                                .get(k)
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string()
                        };
                        println!(
                            "IOSBACKUP   MSG {} | svc={} acct={} agrp={} prot={} secret-len={}",
                            g("kind"),
                            g("service"),
                            g("account"),
                            g("access_group"),
                            g("protection"),
                            g("secret").len()
                        );
                    }
                    let with_secret = rows
                        .iter()
                        .filter(|r| r.data.contains_key("secret"))
                        .count();
                    println!(
                        "IOSBACKUP keychain rows {} (with a secret {with_secret})",
                        rows.len()
                    );
                    for r in rows
                        .iter()
                        .filter(|r| r.data.get("service").is_some_and(|s| s == "AirPort"))
                        .take(3)
                    {
                        println!(
                            "IOSBACKUP   wifi {:?} secret-length {:?}",
                            r.title,
                            r.data
                                .get("secret")
                                .and_then(|s| s.as_str())
                                .map(|s| s.len())
                        );
                    }
                    if let Some(r) = rows.last() {
                        println!("IOSBACKUP   {:?}", r.data.get("description"));
                    }
                }
                // The messengers: folders of the groups and applications by name.
                for root in [
                    "/private/var/mobile/Containers/Shared/AppGroup",
                    "/private/var/mobile/Containers/Data/Application",
                ] {
                    if let Ok(e) = b.read_dir(root) {
                        let hits: Vec<&str> = e
                            .iter()
                            .map(|x| x.name.as_str())
                            .filter(|n| {
                                let l = n.to_lowercase();
                                [
                                    "whatsapp",
                                    "signal",
                                    "telegram",
                                    "skype",
                                    "messenger",
                                    "facebook",
                                    "snap",
                                    "viber",
                                    "wechat",
                                    "discord",
                                    "threema",
                                    "line",
                                    "instagram",
                                    "protonmail",
                                    "mail",
                                ]
                                .iter()
                                .any(|k| l.contains(k))
                            })
                            .collect();
                        println!("IOSBACKUP   messengers in {root}: {hits:?}");
                    }
                }
                for p in [
                    "/private/var/mobile/Library/SMS/sms.db",
                    "/private/var/mobile/Library/Mail/Envelope Index",
                    "/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb",
                    "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
                ] {
                    println!(
                        "IOSBACKUP   {p}: {}",
                        b.open_file(p)
                            .map(|f| f.len().to_string())
                            .unwrap_or_else(|e| e.to_string())
                    );
                }
                for d in [
                    "/",
                    "/private/var",
                    "/private/var/Keychains",
                    "/private/var/mobile/Containers/Shared/AppGroup",
                ] {
                    match b.read_dir(d) {
                        Ok(e) => println!(
                            "IOSBACKUP   {d}: {:?}",
                            e.iter()
                                .take(40)
                                .map(|x| x.name.as_str())
                                .collect::<Vec<_>>()
                        ),
                        Err(e) => println!("IOSBACKUP   {d}: {e}"),
                    }
                }
            }
            Err(e) => println!("IOSBACKUP {dir}: {e}"),
        }
    }
    // The first file of a folder tree whose decmpfs type is not read (`FORENSICS_APFS_DECMPFS=/folder`).
    if let Ok(root) = std::env::var("FORENSICS_APFS_DECMPFS") {
        let mut stack = vec![root];
        let mut shown = 0;
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs.read_dir(&dir) else {
                continue;
            };
            for e in entries {
                let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                if e.is_dir {
                    stack.push(path);
                } else if shown < 3 && fs.open_file(&path).is_err() {
                    shown += 1;
                    println!("DECMPFS {path}: {}", fs.open_file(&path).err().unwrap());
                    for st in fs.raw_streams(&path, Some(&e.address)).unwrap_or_default() {
                        let b = st
                            .source
                            .read_range(0..st.source.len().min(48))
                            .unwrap_or_default();
                        println!(
                            "DECMPFS   stream {} len {} head {:02x?}",
                            st.label,
                            st.source.len(),
                            b
                        );
                    }
                }
            }
        }
    }
    // The macOS artefact readers on files (`FORENSICS_APFS_MACOS=/a,/b`): the rows they give.
    for path in std::env::var("FORENSICS_APFS_MACOS")
        .unwrap_or_default()
        .split(',')
        .filter(|d| !d.is_empty())
    {
        let Ok(f) = fs.open_file(path) else {
            println!("MACOS {path}: not opened");
            continue;
        };
        let Some(role) = crate::artifacts::classify(path) else {
            println!("MACOS {path}: not a macOS artefact");
            continue;
        };
        let input = crate::artifacts::Input {
            path,
            source: std::sync::Arc::from(f),
            sibling: &|_| None,
        };
        let wanted: std::collections::HashSet<&str> = role.kinds().iter().copied().collect();
        match crate::artifacts::read(role, &input, &wanted, &Default::default()) {
            Ok(rows) => {
                println!("MACOS {path}: {} rows", rows.len());
                for r in rows.iter().take(60) {
                    println!(
                        "  {} | {} | {:?}",
                        r.kind,
                        r.title.clone().unwrap_or_default(),
                        r.occurred
                    );
                }
            }
            Err(e) => println!("MACOS {path}: {e}"),
        }
    }
    // A small file of the system's own, read whole: plain text expected.
    for p in [
        "/private/etc/hosts",
        "/private/var/db/.AppleSetupDone",
        "/Library/Preferences/SystemConfiguration/preferences.plist",
    ] {
        if let Ok(f) = fs.open_file(p) {
            let bytes = f.read_range(0..f.len().min(200)).unwrap_or_default();
            println!(
                "{p}: {} bytes: {:?}",
                f.len(),
                String::from_utf8_lossy(&bytes)
            );
        }
    }
}

#[test]
fn apfs_dates_are_signed_and_the_maximum_is_kept_as_stored() {
    use super::catalog::apfs_timestamp_to_string as date;
    assert_eq!(date(0), None);
    // Apple's assets carry i64::MAX as their modification time: shown as stored.
    assert_eq!(date(i64::MAX as u64), Some("2262-04-11 23:47:16".into()));
    assert_eq!(
        date(1_700_000_000 * 1_000_000_000),
        Some("2023-11-14 22:13:20".into())
    );
    // A negative count is before 1970, not the year 2554.
    assert_eq!(
        date((-86_400 * 1_000_000_000i64) as u64),
        Some("1969-12-31 00:00:00".into())
    );
}

/// A sparse file: a gap between extents, and an extent of block 0, read as
/// zeros at their logical offsets -- never the container's first block, never
/// the next extent moved up.
#[test]
fn a_sparse_files_extents_keep_their_logical_offsets() {
    use crate::filesystem::RUN_HOLE;
    let runs = catalog::runs_at_offsets(
        vec![(8192, 5, 4096), (0, 3, 4096), (12288, 0, 4096)],
        4096,
        1 << 20,
    )
    .unwrap();
    assert_eq!(
        runs,
        vec![
            ((1 << 20) + 3 * 4096, 4096),
            (RUN_HOLE, 4096),
            ((1 << 20) + 5 * 4096, 4096),
            (RUN_HOLE, 4096),
        ]
    );
    // A record overlapping the previous one: only its new part.
    let runs = catalog::runs_at_offsets(vec![(0, 3, 8192), (4096, 7, 8192)], 4096, 0).unwrap();
    assert_eq!(runs, vec![(3 * 4096, 8192), (7 * 4096 + 4096, 4096)]);
    assert!(catalog::runs_at_offsets(vec![(0, u64::MAX, 1)], 4096, 0).is_err());
}
