use super::*;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn extent(block: u32, len: u8, off: u32) -> [u8; 8] {
    let mut e = [0u8; 8];
    e[1..4].copy_from_slice(&block.to_be_bytes()[1..]);
    e[4] = len;
    e[5..8].copy_from_slice(&off.to_be_bytes()[1..]);
    e
}

/// Inode `n` (group 0: inode blocks 2..6, four per block).
fn inode(img: &mut [u8], n: usize, mode: u16, size: u32, numextents: u16, union: &[u8]) {
    let at = 2 * 512 + n * 128;
    put16(img, at, mode);
    put16(img, at + 2, 1);
    put32(img, at + 8, size);
    put32(img, at + 16, 1_700_000_000);
    put16(img, at + 28, numextents);
    img[at + 32..at + 32 + union.len()].copy_from_slice(union);
}

fn dir_block(entries: &[(u32, &str)]) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    put16(&mut b, 0, 0xBEEF);
    b[3] = entries.len() as u8;
    let mut top = 512usize;
    for (i, (ino, name)) in entries.iter().enumerate() {
        let need = (5 + name.len()).next_multiple_of(2);
        top -= need;
        put32(&mut b, top, *ino);
        b[top + 4] = name.len() as u8;
        b[top + 5..top + 5 + name.len()].copy_from_slice(name.as_bytes());
        b[4 + i] = (top >> 1) as u8;
    }
    b[2] = (top >> 1) as u8;
    b
}

/// A small EFS: a root with a file in direct extents (one hole), a file
/// reached through an indirect extent (20 one-block extents, backwards in
/// the volume), a symlink and a subdirectory.
fn volume() -> Vec<u8> {
    let mut img = vec![0u8; 200 * 512];
    put32(&mut img, 512, 200);
    put32(&mut img, 512 + 4, 2);
    put32(&mut img, 512 + 8, 190);
    put16(&mut img, 512 + 12, 4);
    put16(&mut img, 512 + 18, 1);
    put32(&mut img, 512 + 24, 1_700_000_000);
    put32(&mut img, 512 + 28, MAGIC_OLD);
    img[512 + 32..512 + 38].copy_from_slice(b"EVIDEN");
    put32(&mut img, 512 + 48, 100);
    put32(&mut img, 512 + 52, 10);

    // root (inode 2): block 20.
    inode(&mut img, 2, 0o040755, 512, 1, &extent(20, 1, 0));
    let root = dir_block(&[
        (2, "."),
        (2, ".."),
        (3, "a.txt"),
        (4, "big"),
        (5, "ln"),
        (6, "sub"),
    ]);
    img[20 * 512..21 * 512].copy_from_slice(&root);

    // a.txt: blocks 30-31, a hole, block 40 (1500 + 512 + ... bytes).
    let mut u = extent(30, 2, 0).to_vec();
    u.extend_from_slice(&extent(40, 1, 3));
    inode(&mut img, 3, 0o100644, 4 * 512, 2, &u);
    for i in 0..1024 {
        img[30 * 512 + i] = (i % 241) as u8;
    }
    img[40 * 512..41 * 512].fill(b'T');

    // big: 20 extents of one block, in an indirect block (60), stored
    // backwards: file block k is at volume block 150 - k.
    let mut ind = vec![0u8; 512];
    for k in 0..20u32 {
        ind[k as usize * 8..k as usize * 8 + 8].copy_from_slice(&extent(150 - k, 1, k));
        img[(150 - k as usize) * 512..(151 - k as usize) * 512].fill(b'a' + k as u8);
    }
    img[60 * 512..61 * 512].copy_from_slice(&ind);
    // the first (and only) indirect extent: block 60, 1 block; the count of
    // indirect extents (1) is in the offset field.
    inode(&mut img, 4, 0o100644, 20 * 512, 20, &extent(60, 1, 1));

    // ln -> a.txt
    inode(&mut img, 5, 0o120777, 5, 1, &extent(50, 1, 0));
    img[50 * 512..50 * 512 + 5].copy_from_slice(b"a.txt");

    // sub/inner
    inode(&mut img, 6, 0o040755, 512, 1, &extent(70, 1, 0));
    img[70 * 512..71 * 512].copy_from_slice(&dir_block(&[(6, "."), (2, ".."), (7, "inner")]));
    inode(&mut img, 7, 0o100600, 5, 1, &extent(80, 1, 0));
    img[80 * 512..80 * 512 + 5].copy_from_slice(b"hello");
    img
}

fn mount(img: Vec<u8>) -> Box<dyn FileSystem> {
    EfsParser.mount(Arc::new(BytesSource::new(img))).unwrap()
}

fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
    let s = fs.open_file(path).unwrap();
    s.read_range(0..s.len()).unwrap()
}

#[test]
fn a_volume_is_recognised_and_listed() {
    let src = BytesSource::new(volume());
    assert!(EfsParser.detect(&src));
    assert!(probe_signature(&src, 0));
    let fs = mount(volume());
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "EFS");
    assert_eq!(info.label.as_deref(), Some("EVIDEN"));
    let names: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, [".", "..", "sub", "a.txt", "big", "ln"]);
    assert_eq!(fs.root_address(), "efs:inode:2");
}

#[test]
fn contents_follow_direct_and_indirect_extents_and_holes() {
    let fs = mount(volume());
    let a = read_all(fs.as_ref(), "/a.txt");
    assert_eq!(a.len(), 4 * 512);
    assert!(a[..1024]
        .iter()
        .enumerate()
        .all(|(i, &b)| b == (i % 241) as u8));
    assert!(a[1024..1536].iter().all(|&b| b == 0), "hole");
    assert!(a[1536..].iter().all(|&b| b == b'T'));
    let big = read_all(fs.as_ref(), "/big");
    assert_eq!(big.len(), 20 * 512);
    for k in 0..20 {
        assert!(big[k * 512..(k + 1) * 512]
            .iter()
            .all(|&b| b == b'a' + k as u8));
    }
    assert_eq!(read_all(fs.as_ref(), "/ln"), b"a.txt");
    assert_eq!(read_all(fs.as_ref(), "/sub/inner"), b"hello");
    let s = fs.open_entry("/x", Some("efs:inode:7")).unwrap();
    assert_eq!(s.read_range(0..5).unwrap(), b"hello");
    assert!(fs.read_dir("/a.txt").is_err());
}

#[test]
fn damaged_efs_never_panic() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..400 {
        let mut img = volume();
        for _ in 0..1 + round % 24 {
            let at = (next() % (90 * 512)) as usize;
            img[at] = next() as u8;
        }
        if round % 7 == 0 {
            img.truncate((next() % img.len() as u64) as usize);
        }
        let Ok(fs) = EfsParser.mount(Arc::new(BytesSource::new(img))) else {
            continue;
        };
        let _ = fs.info();
        for dir in ["/", "/sub"] {
            let _ = fs.read_dir(dir);
            let _ = fs.read_dir_raw(dir, None);
        }
        for file in ["/a.txt", "/big", "/ln", "/sub/inner", "/sub"] {
            if let Ok(s) = fs.open_file(file) {
                let _ = s.read_range(0..s.len().min(1 << 20));
            }
        }
    }
}
