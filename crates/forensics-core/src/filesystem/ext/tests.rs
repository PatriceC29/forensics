use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;

// A tiny, hand-built single-block-group ext2/3/4 image: 19 blocks of 1024
// bytes (0=boot, 1=superblock, 2=GDT, 3=block bitmap, 4=inode bitmap,
// 5-8=inode table [32 inodes], 9=root dir, 10=subdir dir, 11=file.txt,
// 12=indirect_file's single-indirect block, 13-14=its two data blocks,
// 15=extent_file's data block, 16=an "intact" deleted inode's data,
// 17=an "overwritten" deleted inode's data, 18=spare/free). See the
// doc comments below each write for the exact inode numbering.
const BLOCK: usize = 1024;
const BLOCKS_COUNT: u32 = 19;
const INODES_PER_GROUP: u32 = 32;
const INODE_SIZE: u16 = 128;
const INODE_TABLE_START: usize = 5 * BLOCK;

fn w16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn inode_off(n: u32) -> usize {
    INODE_TABLE_START + (n as usize - 1) * INODE_SIZE as usize
}

#[allow(clippy::too_many_arguments)]
fn write_inode(
    bytes: &mut [u8],
    n: u32,
    mode: u16,
    size: u32,
    links_count: u16,
    flags: u32,
    dtime: u32,
    block_area: &[u8],
) {
    let off = inode_off(n);
    w16(bytes, off + IN_MODE, mode);
    w32(bytes, off + IN_SIZE_LO, size);
    w32(bytes, off + IN_DTIME, dtime);
    w16(bytes, off + IN_LINKS_COUNT, links_count);
    w32(bytes, off + IN_BLOCKS_LO, size.div_ceil(512));
    w32(bytes, off + IN_FLAGS, flags);
    bytes[off + IN_BLOCK..off + IN_BLOCK + block_area.len().min(IN_BLOCK_LEN)]
        .copy_from_slice(&block_area[..block_area.len().min(IN_BLOCK_LEN)]);
}

/// Pokes `i_uid`/`i_gid` (low + osd2 high halves) into an already-written
/// inode -- a separate helper rather than more `write_inode` parameters,
/// since only one test fixture inode needs a non-default owner/group.
fn set_uid_gid(bytes: &mut [u8], n: u32, uid: u32, gid: u32) {
    let off = inode_off(n);
    w16(bytes, off + IN_UID_LOW, uid as u16);
    w16(bytes, off + IN_UID_HIGH, (uid >> 16) as u16);
    w16(bytes, off + IN_GID_LOW, gid as u16);
    w16(bytes, off + IN_GID_HIGH, (gid >> 16) as u16);
}

/// Pokes `i_ctime`/`i_generation`/`i_file_acl_lo` into an already-written
/// inode -- same rationale as `set_uid_gid`, only one fixture inode needs
/// non-default values for these.
fn set_ctime_generation_and_acl(
    bytes: &mut [u8],
    n: u32,
    ctime: u32,
    generation: u32,
    file_acl: u32,
) {
    let off = inode_off(n);
    w32(bytes, off + IN_CTIME, ctime);
    w32(bytes, off + IN_GENERATION, generation);
    w32(bytes, off + IN_FILE_ACL, file_acl);
    w16(bytes, off + IN_CHECKSUM_LO, 0xABCD);
}

fn set_bit(bitmap_block: &mut [u8], bit: u64, used: bool) {
    let i = (bit / 8) as usize;
    let m = 1u8 << (bit % 8);
    if used {
        bitmap_block[i] |= m;
    } else {
        bitmap_block[i] &= !m;
    }
}

/// Writes a chain of `ext4_dir_entry_2` records into `block`, the last one
/// stretching its `rec_len` to the end of the block (standard ext
/// convention, and what lets a reader stop cleanly at the block boundary).
fn write_dirents(block: &mut [u8], entries: &[(u32, &str)]) {
    let mut pos = 0usize;
    for (i, &(inode, name)) in entries.iter().enumerate() {
        let minimal = (DE_NAME + name.len()).div_ceil(4) * 4;
        let rec_len = if i == entries.len() - 1 {
            block.len() - pos
        } else {
            minimal
        };
        w32(block, pos + DE_INODE, inode);
        w16(block, pos + DE_REC_LEN, rec_len as u16);
        block[pos + DE_NAME_LEN] = name.len() as u8;
        block[pos + DE_NAME_LEN + 1] = 0; // file_type -- unused by this module's own parser
        block[pos + DE_NAME..pos + DE_NAME + name.len()].copy_from_slice(name.as_bytes());
        pos += rec_len;
    }
}

fn build_image(use_extents: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; BLOCKS_COUNT as usize * BLOCK];

    // --- Superblock (offset 1024) ---
    let sb = 1024usize;
    w32(&mut bytes, sb + SO_INODES_COUNT, INODES_PER_GROUP);
    w32(&mut bytes, sb + SO_BLOCKS_COUNT_LO, BLOCKS_COUNT);
    w32(&mut bytes, sb + SO_FREE_BLOCKS_COUNT_LO, 2);
    w32(&mut bytes, sb + 0x10, 3); // s_free_inodes_count -- not read by this module (bitmap is authoritative)
    w32(&mut bytes, sb + SO_FIRST_DATA_BLOCK, 1);
    w32(&mut bytes, sb + SO_LOG_BLOCK_SIZE, 0); // 1024 << 0
    w32(&mut bytes, sb + SO_BLOCKS_PER_GROUP, 8192);
    w32(&mut bytes, sb + SO_INODES_PER_GROUP, INODES_PER_GROUP);
    w32(&mut bytes, sb + SO_REV_LEVEL, 1); // dynamic rev -- s_first_ino/s_inode_size are real
    w32(&mut bytes, sb + SO_FIRST_INO, 11);
    w16(&mut bytes, sb + SO_INODE_SIZE, INODE_SIZE);
    w32(&mut bytes, sb + SO_FEATURE_COMPAT, 0); // no journal -- ext2
    let feature_incompat: u32 = 0x0002
        | if use_extents {
            FEATURE_INCOMPAT_EXTENTS
        } else {
            0
        };
    w32(&mut bytes, sb + SO_FEATURE_INCOMPAT, feature_incompat);
    w16(&mut bytes, sb + SB_MAGIC_OFF, SB_MAGIC);
    bytes[sb + SO_VOLUME_NAME..sb + SO_VOLUME_NAME + 8].copy_from_slice(b"TESTVOL\0");

    // --- Group descriptor (block 2) ---
    let gd = 2 * BLOCK;
    w32(&mut bytes, gd + GD_BLOCK_BITMAP_LO, 3);
    w32(&mut bytes, gd + GD_INODE_BITMAP_LO, 4);
    w32(&mut bytes, gd + GD_INODE_TABLE_LO, 5);

    // --- Block bitmap (block 3): default all-used, free only 16 and 18 ---
    {
        let start = 3 * BLOCK;
        bytes[start..start + BLOCK].fill(0xFF);
        let bm = &mut bytes[start..start + BLOCK];
        set_bit(bm, 16 - 1, false); // block 16: the "intact" deleted file's data
        set_bit(bm, 18 - 1, false); // block 18: spare/free
    }

    // --- Inode bitmap (block 4): default all-used, free 11 (never allocated), 16, 17 ---
    {
        let start = 4 * BLOCK;
        bytes[start..start + BLOCK].fill(0xFF);
        let bm = &mut bytes[start..start + BLOCK];
        set_bit(bm, 11 - 1, false);
        set_bit(bm, 16 - 1, false);
        set_bit(bm, 17 - 1, false);
    }

    // --- Root directory (inode 2, block 9) ---
    write_dirents(
        &mut bytes[9 * BLOCK..10 * BLOCK],
        &[
            (2, "."),
            (2, ".."),
            (12, "file.txt"),
            (13, "indirect_file"),
            (14, "extent_file"),
            (15, "subdir"),
            (18, "link.txt"),
        ],
    );
    write_inode(
        &mut bytes,
        2,
        S_IFDIR | 0o755,
        BLOCK as u32,
        3,
        0,
        0,
        &9u32.to_le_bytes(),
    );

    // --- subdir (inode 15, block 10) ---
    write_dirents(&mut bytes[10 * BLOCK..11 * BLOCK], &[(15, "."), (2, "..")]);
    write_inode(
        &mut bytes,
        15,
        S_IFDIR | 0o755,
        BLOCK as u32,
        2,
        0,
        0,
        &10u32.to_le_bytes(),
    );

    // --- file.txt (inode 12, block 11): a small contiguous file ---
    let content = b"hello ext2/3/4 forensics tool";
    bytes[11 * BLOCK..11 * BLOCK + content.len()].copy_from_slice(content);
    write_inode(
        &mut bytes,
        12,
        0x8000 | 0o644,
        content.len() as u32,
        1,
        INODE_FLAG_NOATIME,
        0,
        &11u32.to_le_bytes(),
    );
    set_uid_gid(&mut bytes, 12, 1000, 1000);

    // --- indirect_file (inode 13): 12 direct holes + 2 real blocks (13, 14)
    // reached through a single-indirect block (12) -- exercises both the
    // classic block-mapping scheme and the sparse-hole zero-fill together.
    {
        let size = 14 * BLOCK as u32;
        let mut block_area = [0u8; IN_BLOCK_LEN];
        w32(&mut block_area, 48, 12); // single indirect pointer
        write_inode(&mut bytes, 13, 0x8000 | 0o644, size, 1, 0, 0, &block_area);
        let mut indirect = [0u8; BLOCK];
        w32(&mut indirect, 0, 13);
        w32(&mut indirect, 4, 14);
        bytes[12 * BLOCK..13 * BLOCK].copy_from_slice(&indirect);
        bytes[13 * BLOCK..14 * BLOCK].fill(b'A');
        bytes[14 * BLOCK..15 * BLOCK].fill(b'B');
    }

    // --- extent_file (inode 14, block 15): a one-extent ext4 leaf ---
    {
        let mut block_area = [0u8; IN_BLOCK_LEN];
        w16(&mut block_area, 0, EXTENT_MAGIC);
        w16(&mut block_area, 2, 1); // eh_entries
        w16(&mut block_area, 4, 4); // eh_max
        w16(&mut block_area, 6, 0); // eh_depth: leaf
        w32(&mut block_area, 12, 0); // ee_block
        w16(&mut block_area, 16, 1); // ee_len
        w16(&mut block_area, 18, 0); // ee_start_hi
        w32(&mut block_area, 20, 15); // ee_start_lo -> block 15
        write_inode(
            &mut bytes,
            14,
            0x8000 | 0o644,
            BLOCK as u32,
            1,
            INODE_FLAG_EXTENTS,
            0,
            &block_area,
        );
        bytes[15 * BLOCK..16 * BLOCK].fill(b'E');
    }

    // --- link.txt (inode 18): a fast symlink, target inline in i_block ---
    {
        let target = b"file.txt";
        let mut block_area = [0u8; IN_BLOCK_LEN];
        block_area[..target.len()].copy_from_slice(target);
        write_inode(
            &mut bytes,
            18,
            S_IFLNK | 0o777,
            target.len() as u32,
            1,
            0,
            0,
            &block_area,
        );
        // A fast symlink's target lives inline in `i_block` -- no real data
        // block is ever allocated for it, so `i_blocks` is genuinely 0
        // (unlike `write_inode`'s default `size.div_ceil(512)`, correct for
        // every other inode here).
        w32(&mut bytes, inode_off(18) + IN_BLOCKS_LO, 0);
    }

    // --- Two deleted-but-not-yet-reused inodes, findable only by scanning
    // the inode table (not referenced by any live directory entry) ---
    bytes[16 * BLOCK..16 * BLOCK + 19].copy_from_slice(b"INTACT DELETED DATA");
    write_inode(
        &mut bytes,
        16,
        0x8000 | 0o644,
        19,
        0,
        0,
        1_700_000_000,
        &16u32.to_le_bytes(),
    );
    bytes[17 * BLOCK..17 * BLOCK + 23].copy_from_slice(b"OVERWRITTEN DELETED DAT");
    write_inode(
        &mut bytes,
        17,
        0x8000 | 0o644,
        23,
        0,
        0,
        1_700_000_001,
        &17u32.to_le_bytes(),
    );

    bytes
}

fn mount(bytes: Vec<u8>) -> (tempfile::TempDir, ExtFs) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ext.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let sb = Superblock::parse(source.as_ref()).unwrap();
    let groups = read_group_descs(source.as_ref(), &sb).unwrap();
    (dir, ExtFs { source, sb, groups })
}

#[test]
fn detects_a_real_ext_superblock_and_rejects_garbage() {
    let bytes = build_image(false);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ext.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(ExtParser.detect(source.as_ref()));

    let garbage = vec![0u8; 4096];
    let path2 = dir.path().join("garbage.img");
    std::fs::write(&path2, &garbage).unwrap();
    let source2: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path2).unwrap());
    assert!(!ExtParser.detect(source2.as_ref()));
}

#[test]
fn lists_root_with_real_entries_and_trailing_virtual_files() {
    let (_dir, fs) = mount(build_image(true));
    let entries = fs.read_dir("/").unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"file.txt"));
    assert!(names.contains(&"indirect_file"));
    assert!(names.contains(&"extent_file"));
    assert!(names.contains(&"subdir"));
    assert!(names.contains(&"link.txt"));
    assert!(names.contains(&"Free space"));

    let subdir = entries.iter().find(|e| e.name == "subdir").unwrap();
    assert!(subdir.is_dir);
    let link = entries.iter().find(|e| e.name == "link.txt").unwrap();
    assert!(link.attributes.contains(&"symlink"));

    // Virtual files always sort last, regardless of name.
    let first_virtual = entries.iter().position(|e| e.virtual_file).unwrap();
    assert!(entries[first_virtual..].iter().all(|e| e.virtual_file));
}

#[test]
fn dot_and_dotdot_are_real_entries_addressing_the_designated_directory() {
    let (_dir, fs) = mount(build_image(false));
    let entries = fs.read_dir("/subdir").unwrap();
    let dot = entries.iter().find(|e| e.name == ".").unwrap();
    let dotdot = entries.iter().find(|e| e.name == "..").unwrap();
    assert_eq!(dot.address, "ext:inode:15");
    assert_eq!(dotdot.address, "ext:inode:2");
}

#[test]
fn reads_a_small_contiguous_file() {
    let (_dir, fs) = mount(build_image(false));
    let src = fs.open_file("/file.txt").unwrap();
    let mut buf = vec![0u8; 29];
    src.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"hello ext2/3/4 forensics tool");
}

#[test]
fn metadata_tab_exposes_owner_group_permissions_and_flags() {
    let mut bytes = build_image(false);
    // file.txt is inode 12 (see the module doc comment's block map).
    set_ctime_generation_and_acl(&mut bytes, 12, 1_600_000_500, 7, 42);
    let (_dir, fs) = mount(bytes);
    let entries = fs.read_dir("/").unwrap();
    let file = entries.iter().find(|e| e.name == "file.txt").unwrap();
    let field = |label: &str| {
        file.filesystem_metadata
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.as_str())
    };
    assert_eq!(field("Owner UID"), Some("1000"));
    assert_eq!(field("Group GID"), Some("1000"));
    assert_eq!(field("Permissions"), Some("0644"));
    assert_eq!(field("Link count"), Some("1"));
    assert_eq!(field("Flags"), Some("no-atime"));
    assert_eq!(
        field("Inode change time (ctime)"),
        Some("2020-09-13 12:35:00")
    );
    assert!(field("Allocated size (512-byte blocks)").is_some());
    assert_eq!(field("File version (i_generation)"), Some("7"));
    assert_eq!(field("Extended attributes block"), Some("42"));
    assert_eq!(field("Inode checksum (metadata_csum)"), Some("0xABCD"));
}

#[test]
fn reads_a_fragmented_file_through_a_single_indirect_block_with_leading_holes() {
    let (_dir, fs) = mount(build_image(false));
    let src = fs.open_file("/indirect_file").unwrap();
    assert_eq!(src.len(), 14 * 1024);
    let mut head = vec![0u8; 4];
    src.read_at(0, &mut head).unwrap();
    assert_eq!(
        head,
        vec![0, 0, 0, 0],
        "the 12 direct-pointer holes must read as zero"
    );
    let mut a = vec![0u8; 4];
    src.read_at(12 * 1024, &mut a).unwrap();
    assert_eq!(a, vec![b'A'; 4]);
    let mut b = vec![0u8; 4];
    src.read_at(13 * 1024, &mut b).unwrap();
    assert_eq!(b, vec![b'B'; 4]);
}

#[test]
fn reads_a_file_stored_as_an_ext4_extent() {
    let (_dir, fs) = mount(build_image(true));
    let src = fs.open_file("/extent_file").unwrap();
    let mut buf = vec![0u8; 8];
    src.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, vec![b'E'; 8]);
}

#[test]
fn symlink_target_is_read_as_the_entrys_own_content() {
    let (_dir, fs) = mount(build_image(false));
    let src = fs.open_file("/link.txt").unwrap();
    let mut buf = vec![0u8; 8];
    src.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"file.txt");
}

#[test]
fn free_space_comes_from_the_block_bitmap_not_the_superblock_counter_alone() {
    let (_dir, fs) = mount(build_image(false));
    let info = fs.info().unwrap();
    assert_eq!(info.free_bytes, 2 * 1024);
    assert_eq!(info.fs_type, "ext2");
}

#[test]
fn ext4_feature_flags_are_reported_as_the_fs_type() {
    let (_dir, fs) = mount(build_image(true));
    assert_eq!(fs.info().unwrap().fs_type, "ext4");
}

/// A file's bytes are no directory: listing one is an `Err`, not an empty
/// (or garbled) `Ok` -- the container layer enters the file by its children.
#[test]
fn read_dir_on_a_file_is_an_error() {
    let (_dir, fs) = mount(build_image(false));
    assert!(fs.read_dir("/file.txt").is_err());
    let file = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "file.txt")
        .unwrap();
    assert!(fs.read_dir_raw("/file.txt", Some(&file.address)).is_err());
}

#[test]
fn read_dir_raw_matches_read_dir_for_a_plain_directory() {
    let (_dir, fs) = mount(build_image(false));
    let curated = fs.read_dir("/subdir").unwrap();
    let raw = fs.read_dir_raw("/subdir", None).unwrap();
    let mut curated_names: Vec<&str> = curated.iter().map(|e| e.name.as_str()).collect();
    let mut raw_names: Vec<&str> = raw.iter().map(|e| e.name.as_str()).collect();
    curated_names.sort_unstable();
    raw_names.sort_unstable();
    assert_eq!(curated_names, raw_names);
}

#[test]
fn scan_unreachable_finds_an_intact_and_an_overwritten_deleted_inode() {
    let (_dir, fs) = mount(build_image(false));
    let mut found = Vec::new();
    fs.scan_unreachable(&mut |u| {
        found.push(u);
        true
    });
    assert_eq!(
        found.len(),
        2,
        "only the two deleted-but-not-reused inodes, never a live one"
    );
    let intact = found.iter().find(|u| u.entry.node_id == 16).unwrap();
    assert!(intact.entry.deleted);
    assert_eq!(intact.entry.recovery_status, Some(RecoveryStatus::Intact));
    assert_eq!(intact.parent_address, None);
    let overwritten = found.iter().find(|u| u.entry.node_id == 17).unwrap();
    assert_eq!(
        overwritten.entry.recovery_status,
        Some(RecoveryStatus::Overwritten)
    );
}

/// Real ext4, verified against a genuine `mkfs.ext4` volume rather than
/// only a hand-built fixture -- a fragmented file, a hard link, a symlink
/// and a deleted-but-recoverable file, none of which prove anything about
/// real-world byte layout when only asserted against this module's own
/// synthetic image above.
///
/// Set `FORENSICS_EXT_TEST_IMAGE` to a raw ext2/3/4 volume (no partition
/// table -- just the filesystem itself) to run this. One was built and
/// verified during development (2026-09-16) in the project's Ubuntu VM
/// (`project_linux_vm`): a 32 MiB loopback file, `mkfs.ext4 -O extent -b
/// 1024`, mounted and populated (`documents/hello.txt`, a hard link to it,
/// a symlink to it, a 20000-byte `big_fragmented.bin`, and
/// `documents/subdir/deleted_me.txt` created then `rm`'d before unmounting)
/// -- not committed here (32 MiB, and reproducible from the recipe above),
/// same convention as `FORENSICS_NTFS_FEATURES_TEST_IMAGE`.
#[test]
#[ignore]
fn a_real_ext4_volume_with_a_hard_link_a_symlink_and_a_deleted_file() {
    let Ok(path) = std::env::var("FORENSICS_EXT_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_EXT_TEST_IMAGE to a raw ext2/3/4 image");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    // Built directly (not through `ExtParser::mount`'s `Box<dyn FileSystem>`)
    // so this test can also reach `read_inode` below, a private detail no
    // real caller needs -- every method that matters for actual use
    // (`info`/`read_dir`/`open_file`/`scan_unreachable`) is still exercised
    // through the exact same trait `FileSystem` implements.
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path).unwrap());
    let sb = Superblock::parse(source.as_ref()).unwrap();
    let groups = read_group_descs(source.as_ref(), &sb).unwrap();
    let fs = ExtFs { source, sb, groups };
    assert_eq!(fs.info().unwrap().fs_type, "ext4");

    let docs = fs.read_dir("/documents").unwrap();
    let names: Vec<&str> = docs.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"hello_hardlink.txt"));
    assert!(names.contains(&"hello_link"));
    assert!(names.contains(&"big_fragmented.bin"));

    let hello = fs.open_file("/documents/hello.txt").unwrap();
    let mut buf = vec![0u8; hello.len() as usize];
    hello.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"hello from a real ext4 volume");

    // A hard link shares its target's own inode -- same content, same
    // node_id as the original.
    let hardlink = docs
        .iter()
        .find(|e| e.name == "hello_hardlink.txt")
        .unwrap();
    let original = docs.iter().find(|e| e.name == "hello.txt").unwrap();
    assert_eq!(hardlink.node_id, original.node_id);
    assert!(hardlink.attributes.contains(&"hard link"));
    assert!(original.attributes.contains(&"hard link"));

    // A real symlink, resolved through the block-mapped (not inline) path
    // -- its target name is short enough that a real ext4 might still store
    // it inline, but either way it must read back correctly.
    let link = fs.open_file("/documents/hello_link").unwrap();
    let mut linkbuf = vec![0u8; link.len() as usize];
    link.read_at(0, &mut linkbuf).unwrap();
    assert_eq!(linkbuf, b"hello.txt");

    // A large-enough file to require more than the 12 direct block
    // pointers on a 1024-byte-block volume (20000 bytes / 1024 = ~20
    // blocks) -- real ext4 output, not a hand-crafted single-indirect
    // block.
    let big = fs.open_file("/documents/big_fragmented.bin").unwrap();
    assert_eq!(big.len(), 20000);
    let mut bigbuf = vec![0u8; 20000];
    big.read_at(0, &mut bigbuf).unwrap();
    assert!(bigbuf.iter().all(|&b| b == b'X'));

    // The live listing shows the deleted file gone...
    let subdir = fs.read_dir("/documents/subdir").unwrap();
    assert!(!subdir.iter().any(|e| e.name == "deleted_me.txt"));

    // ...and a whole-volume scan still finds its inode -- but, confirmed
    // here rather than assumed, a real `rm` on a live Linux system
    // *truncates* the inode as part of eviction (zeroing size and every
    // block/extent pointer) before this scan ever sees it, so its *content*
    // is gone even though the inode record itself survives with a real
    // deletion time. See the module doc comment's "Real-world content
    // recovery" note -- this is ext's own behavior, not a gap in the scan.
    let mut found = Vec::new();
    fs.scan_unreachable(&mut |u| {
        found.push(u);
        true
    });
    assert_eq!(
        found.len(),
        1,
        "exactly the one inode behind deleted_me.txt"
    );
    let recovered = &found[0];
    assert!(recovered.entry.deleted);
    assert_eq!(
        recovered.entry.logical_size, 0,
        "truncated to 0 by the kernel on eviction"
    );
    assert_eq!(
        recovered.entry.recovery_status,
        Some(RecoveryStatus::Intact)
    );
    // The extent tree header survives (still real `EXTENTS_FL` content) even
    // though truncation zeroed its entry count -- confirms this is reading a
    // genuinely truncated ext4 inode, not silently misparsing one.
    let raw = fs.read_inode(recovered.entry.node_id as u32).unwrap();
    assert_eq!(
        raw.mode & S_IFMT,
        0x8000,
        "still recognizable as a regular file"
    );
    assert_ne!(
        raw.dtime, 0,
        "the deletion time itself is still real evidence"
    );
}

/// ext2/3/4 are case-sensitive: `file.txt` and `FILE.TXT` are two distinct
/// names, and resolving one must never reach the other. This used to
/// silently succeed (every module compared names with
/// `eq_ignore_ascii_case`), which on a real Linux volume holding both would
/// have opened whichever one came first in the directory -- the wrong
/// evidence, with no error to show for it.
#[test]
fn paths_resolve_case_sensitively() {
    let (_dir, fs) = mount(build_image(false));
    assert_eq!(fs.name_compare(), NameCompare::Sensitive);
    assert!(fs.open_file("/file.txt").is_ok());
    assert!(fs.open_file("/FILE.TXT").is_err());
    assert!(fs.read_dir("/subdir").is_ok());
    assert!(fs.read_dir("/SubDir").is_err());
}

#[test]
fn properties_come_from_the_superblock_and_mkfs_time_is_the_creation_date() {
    use crate::filesystem::FsPropertyValue as V;
    let mut img = build_image(true);
    let sb = 1024usize;
    img[sb + 0x68..sb + 0x78].copy_from_slice(&[
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ]);
    w16(&mut img, sb + 0x3A, 0x1); // VALID_FS: cleanly unmounted
    w32(&mut img, sb + 0x30, 1_700_000_000); // s_wtime
    w32(&mut img, sb + 0x108, 1_600_000_000); // s_mkfs_time
    let (_dir, fs) = mount(img);
    let info = fs.info().unwrap();
    assert_eq!(
        info.property("volumeUuid"),
        Some(&V::Text("12345678-9abc-def0-1122-334455667788".into()))
    );
    assert_eq!(info.property("extCleanUnmount"), Some(&V::Bool(true)));
    assert_eq!(info.property("extHasErrors"), Some(&V::Bool(false)));
    assert_eq!(
        info.property("extLastWrite"),
        Some(&V::Timestamp("2023-11-14 22:13:20".into()))
    );
    assert_eq!(
        info.property("extLastMount"),
        None,
        "a zero date is left out, not shown as 1970"
    );
    let Some(V::Text(features)) = info.property("extFeatures") else {
        panic!("extFeatures is text")
    };
    assert!(features.contains("filetype") && features.contains("extent"));
    let created = info.created.expect("s_mkfs_time is set");
    assert_eq!(created.timestamp, "2020-09-13 12:26:40");
    assert!(created.source.contains("s_mkfs_time"));
}

/// A superblock claiming billions of block groups is refused from the
/// descriptors actually there -- never by reserving room for its claim (an
/// allocation that size aborts the process on Windows and Linux).
#[test]
fn a_crafted_group_count_is_bounded_by_the_table() {
    let mut bytes = build_image(false);
    w32(&mut bytes, 1024 + 0x04, 0xFFFF_FFFF); // blocks
    w32(&mut bytes, 1024 + 0x20, 1); // blocks per group
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ext.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let sb = Superblock::parse(source.as_ref()).unwrap();
    assert_eq!(sb.group_count(), 0xFFFF_FFFF);
    assert!(read_group_descs(source.as_ref(), &sb).is_err());
}

/// A raw search's hit is given its file (`search::owners`), through block
/// pointers and through extents.
#[test]
fn the_map_gives_each_stored_byte_its_file() {
    for extents in [false, true] {
        let (_d, fs) = mount(build_image(extents));
        let checked = crate::search::owners::check_map(&fs, fs.source.as_ref());
        assert!(checked >= 2, "{checked}");
    }
}
