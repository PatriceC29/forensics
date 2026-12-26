use super::*;
use std::io::Write;

const NODE: usize = 4096;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn key(b: &mut [u8], at: usize, k: Key) {
    put64(b, at, k.0);
    b[at + 8] = k.1;
    put64(b, at + 9, k.2);
}

/// A leaf at logical address `logical` holding `items` (sorted by key).
fn leaf(logical: u64, items: &[(Key, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0u8; NODE];
    put64(&mut b, 48, logical);
    put32(&mut b, 96, items.len() as u32);
    let mut end = NODE;
    for (i, (k, data)) in items.iter().enumerate() {
        end -= data.len();
        b[end..end + data.len()].copy_from_slice(data);
        let it = HEADER + i * 25;
        key(&mut b, it, *k);
        put32(&mut b, it + 17, (end - HEADER) as u32);
        put32(&mut b, it + 21, data.len() as u32);
    }
    b
}

fn inode_item(mode: u32, size: u64, nlink: u32) -> Vec<u8> {
    let mut d = vec![0u8; 160];
    put64(&mut d, 16, size);
    put64(&mut d, 24, size.div_ceil(4096) * 4096);
    put32(&mut d, 40, nlink);
    put32(&mut d, 52, mode);
    put64(&mut d, 136, 1_700_000_000);
    put64(&mut d, 148, 1_600_000_000);
    d
}

fn dir_index(loc: Key, name: &str, kind: u8) -> Vec<u8> {
    let mut d = vec![0u8; 30 + name.len()];
    key(&mut d, 0, loc);
    put16(&mut d, 27, name.len() as u16);
    d[29] = kind;
    d[30..].copy_from_slice(name.as_bytes());
    d
}

fn extent_inline(compression: u8, ram: u64, data: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 21 + data.len()];
    put64(&mut d, 8, ram);
    d[16] = compression;
    d[20] = 0;
    d[21..].copy_from_slice(data);
    d
}

fn extent_regular(
    compression: u8,
    ram: u64,
    disk: u64,
    disk_len: u64,
    off: u64,
    n: u64,
) -> Vec<u8> {
    let mut d = vec![0u8; 53];
    put64(&mut d, 8, ram);
    d[16] = compression;
    d[20] = 1;
    put64(&mut d, 21, disk);
    put64(&mut d, 29, disk_len);
    put64(&mut d, 37, off);
    put64(&mut d, 45, n);
    d
}

fn root_item(bytenr: u64) -> Vec<u8> {
    let mut d = vec![0u8; 439];
    put64(&mut d, 168, 256);
    put64(&mut d, 176, bytenr);
    d
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn pattern(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + seed) % 251) as u8).collect()
}

/// One chunk (logical = physical), a chunk tree, a root tree with the
/// top-level subvolume (5) and a second one (256), and files of each shape.
fn volume() -> Vec<u8> {
    let mut img = vec![0u8; 0x40000];
    let mut chunk = vec![0u8; 48 + 32];
    put64(&mut chunk, 0, 0x40000);
    put64(&mut chunk, 24, 1);
    put16(&mut chunk, 44, 1);
    put64(&mut chunk, 48 + 8, 0); // stripe offset: identity mapping
    let sb = SB_OFFSET as usize;
    img[sb + 64..sb + 72].copy_from_slice(MAGIC);
    put64(&mut img, sb + 72, 7);
    put64(&mut img, sb + 80, 0x21000);
    put64(&mut img, sb + 88, 0x20000);
    put64(&mut img, sb + 112, 0x40000);
    put64(&mut img, sb + 120, 0x10000);
    put64(&mut img, sb + 128, 6);
    put64(&mut img, sb + 136, 1);
    put32(&mut img, sb + 144, 4096);
    put32(&mut img, sb + 148, NODE as u32);
    put32(&mut img, sb + 160, 17 + chunk.len() as u32);
    img[sb + 299..sb + 305].copy_from_slice(b"EVIDEN");
    let mut sys = vec![0u8; 17];
    key(&mut sys, 0, (256, T_CHUNK_ITEM, 0));
    sys.extend_from_slice(&chunk);
    img[sb + 811..sb + 811 + sys.len()].copy_from_slice(&sys);

    let put = |img: &mut Vec<u8>, at: usize, b: Vec<u8>| img[at..at + b.len()].copy_from_slice(&b);
    put(
        &mut img,
        0x20000,
        leaf(0x20000, &[((256, T_CHUNK_ITEM, 0), chunk.clone())]),
    );
    put(
        &mut img,
        0x21000,
        leaf(
            0x21000,
            &[
                ((5, T_ROOT_ITEM, 0), root_item(0x22000)),
                ((256, T_ROOT_ITEM, 0), root_item(0x23000)),
            ],
        ),
    );

    let big = pattern(20000, 3);
    let packed = zlib(&big);
    put(
        &mut img,
        0x22000,
        leaf(
            0x22000,
            &[
                ((256, T_INODE_ITEM, 0), inode_item(0o040755, 0, 1)),
                (
                    (256, T_DIR_INDEX, 2),
                    dir_index((257, T_INODE_ITEM, 0), "a.txt", 1),
                ),
                (
                    (256, T_DIR_INDEX, 3),
                    dir_index((256, T_ROOT_ITEM, 0), "sub", 2),
                ),
                (
                    (256, T_DIR_INDEX, 4),
                    dir_index((258, T_INODE_ITEM, 0), "ln", 7),
                ),
                (
                    (256, T_DIR_INDEX, 5),
                    dir_index((259, T_INODE_ITEM, 0), "small.z", 1),
                ),
                (
                    (256, T_DIR_INDEX, 6),
                    dir_index((260, T_INODE_ITEM, 0), "big.z", 1),
                ),
                ((257, T_INODE_ITEM, 0), inode_item(0o100644, 9000, 1)),
                (
                    (257, T_EXTENT_DATA, 0),
                    extent_regular(0, 4096, 0x30000, 4096, 0, 4096),
                ),
                (
                    (257, T_EXTENT_DATA, 8192),
                    extent_regular(0, 4096, 0x31000, 4096, 100, 808),
                ),
                ((258, T_INODE_ITEM, 0), inode_item(0o120777, 5, 1)),
                ((258, T_EXTENT_DATA, 0), extent_inline(0, 5, b"a.txt")),
                ((259, T_INODE_ITEM, 0), inode_item(0o100644, 300, 1)),
                (
                    (259, T_EXTENT_DATA, 0),
                    extent_inline(1, 300, &zlib(&pattern(300, 9))),
                ),
                ((260, T_INODE_ITEM, 0), inode_item(0o100644, 5000, 1)),
                (
                    (260, T_EXTENT_DATA, 0),
                    extent_regular(1, 20000, 0x32000, packed.len() as u64, 100, 5000),
                ),
            ],
        ),
    );
    put(&mut img, 0x30000, pattern(4096, 1));
    put(&mut img, 0x31000, pattern(4096, 2));
    put(&mut img, 0x32000, packed);
    put(
        &mut img,
        0x23000,
        leaf(
            0x23000,
            &[
                ((256, T_INODE_ITEM, 0), inode_item(0o040755, 0, 1)),
                (
                    (256, T_DIR_INDEX, 2),
                    dir_index((257, T_INODE_ITEM, 0), "in_sub.txt", 1),
                ),
                ((257, T_INODE_ITEM, 0), inode_item(0o100600, 7, 1)),
                ((257, T_EXTENT_DATA, 0), extent_inline(0, 7, b"subdata")),
            ],
        ),
    );
    img
}

fn mount(img: Vec<u8>) -> Box<dyn FileSystem> {
    BtrfsParser.mount(Arc::new(BytesSource::new(img))).unwrap()
}

fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
    let s = fs.open_file(path).unwrap();
    s.read_range(0..s.len()).unwrap()
}

#[test]
fn a_volume_is_recognised_and_its_subvolume_is_a_folder() {
    let src = BytesSource::new(volume());
    assert!(BtrfsParser.detect(&src));
    let fs = mount(volume());
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "Btrfs");
    assert_eq!(info.label.as_deref(), Some("EVIDEN"));
    assert_eq!(info.created.unwrap().timestamp, "2020-09-13 12:26:40");
    let names: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, [".", "sub", "a.txt", "big.z", "ln", "small.z"]);
    assert_eq!(read_all(fs.as_ref(), "/sub/in_sub.txt"), b"subdata");
    assert_eq!(fs.root_address(), "btrfs:5:256");
}

#[test]
fn contents_follow_extents_holes_inline_data_and_compression() {
    let fs = mount(volume());
    let a = read_all(fs.as_ref(), "/a.txt");
    assert_eq!(a.len(), 9000);
    assert_eq!(&a[..4096], pattern(4096, 1).as_slice());
    assert!(a[4096..8192].iter().all(|&b| b == 0), "hole");
    assert_eq!(&a[8192..], &pattern(4096, 2)[100..908]);
    assert_eq!(read_all(fs.as_ref(), "/ln"), b"a.txt");
    assert_eq!(read_all(fs.as_ref(), "/small.z"), pattern(300, 9));
    assert_eq!(
        read_all(fs.as_ref(), "/big.z"),
        pattern(20000, 3)[100..5100]
    );
    // A read from the middle of a file.
    let s = fs.open_file("/a.txt").unwrap();
    assert_eq!(s.read_range(8190..8200).unwrap().len(), 10);
    let s = fs.open_entry("/x", Some("btrfs:256:257")).unwrap();
    assert_eq!(s.read_range(0..7).unwrap(), b"subdata");
    assert!(fs.read_dir("/a.txt").is_err());
}

#[test]
fn damaged_btrfs_never_panic() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..300 {
        let mut img = volume();
        for _ in 0..1 + round % 24 {
            let at = 0x10000 + (next() % 0x24000) as usize;
            img[at] = next() as u8;
        }
        if round % 9 == 0 {
            img.truncate((next() % img.len() as u64) as usize);
        }
        let Ok(fs) = BtrfsParser.mount(Arc::new(BytesSource::new(img))) else {
            continue;
        };
        let _ = fs.info();
        for dir in ["/", "/sub"] {
            let _ = fs.read_dir(dir);
            let _ = fs.read_dir_raw(dir, None);
        }
        for file in [
            "/a.txt",
            "/ln",
            "/small.z",
            "/big.z",
            "/sub/in_sub.txt",
            "/sub",
        ] {
            if let Ok(s) = fs.open_file(file) {
                let _ = s.read_range(0..s.len().min(1 << 20));
            }
        }
    }
}

/// An image cut short inside a file's extent: the file is not read as zeros
/// past the cut, its read fails (what is not there is not zeros).
#[test]
fn an_extent_past_the_end_of_the_image_is_an_error_not_zeros() {
    let mut img = volume();
    img.truncate(0x31000 + 50);
    let fs = mount(img);
    let s = fs.open_file("/a.txt").unwrap();
    assert_eq!(s.read_range(0..4096).unwrap(), pattern(4096, 1));
    assert!(s.read_range(8192..9000).is_err());
}
