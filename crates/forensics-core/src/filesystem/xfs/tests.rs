use super::*;

const BS: usize = 4096;
const FILE_A: u64 = 129;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

fn extent(off: u64, start: u64, len: u64, unwritten: bool) -> [u8; 16] {
    let l0 = (u64::from(unwritten) << 63) | (off << 9) | (start >> 43);
    let l1 = ((start & ((1 << 43) - 1)) << 21) | len;
    let mut r = [0u8; 16];
    r[..8].copy_from_slice(&l0.to_be_bytes());
    r[8..].copy_from_slice(&l1.to_be_bytes());
    r
}

/// Writes inode `n` (1 AG of 64 blocks, the inode chunk at block 8).
fn inode(img: &mut [u8], n: u64, mode: u16, format: u8, size: u64, nextents: u32, fork: &[u8]) {
    let at = 8 * BS + (n as usize - 128) * 256;
    img[at] = b'I';
    img[at + 1] = b'N';
    put16(img, at + 2, mode);
    img[at + 4] = 2;
    img[at + 5] = format;
    put32(img, at + 16, 1);
    put64(img, at + 56, size);
    put64(img, at + 64, size.div_ceil(BS as u64));
    put32(img, at + 76, nextents);
    put32(img, at + 40, 1_700_000_000);
    img[at + 100..at + 100 + fork.len()].copy_from_slice(fork);
}

fn shortform(parent: u32, entries: &[(&str, u32, u8)]) -> Vec<u8> {
    let mut f = vec![entries.len() as u8, 0];
    f.extend_from_slice(&parent.to_be_bytes());
    for (i, (name, ino, ft)) in entries.iter().enumerate() {
        f.push(name.len() as u8);
        f.extend_from_slice(&(0x30 + i as u16 * 0x10).to_be_bytes());
        f.extend_from_slice(name.as_bytes());
        f.push(*ft);
        f.extend_from_slice(&ino.to_be_bytes());
    }
    f
}

fn fill(img: &mut [u8], block: usize, byte: u8) {
    img[block * BS..(block + 1) * BS].fill(byte);
}

/// A small XFS v4 volume, built by hand: a short-form root, a file of two
/// blocks, a block directory, a local symlink, a B-tree-mapped file whose
/// blocks are out of order, and a file with a hole and an unwritten extent.
fn volume() -> Vec<u8> {
    let mut img = vec![0u8; 64 * BS];
    img[..4].copy_from_slice(b"XFSB");
    put32(&mut img, 4, BS as u32);
    put64(&mut img, 8, 64);
    img[32..48].copy_from_slice(&[0xab; 16]);
    put64(&mut img, 56, 128);
    put32(&mut img, 84, 64);
    put32(&mut img, 88, 1);
    put16(&mut img, 100, 0xA004);
    put16(&mut img, 102, 512);
    put16(&mut img, 104, 256);
    put16(&mut img, 106, 16);
    img[108..114].copy_from_slice(b"EVIDEN");
    img[120] = 12;
    img[121] = 9;
    img[122] = 8;
    img[123] = 4;
    img[124] = 6;
    put64(&mut img, 128, 64);
    put64(&mut img, 136, 58);
    put64(&mut img, 144, 20);
    put32(&mut img, 200, 0x200);
    img[512..516].copy_from_slice(b"XAGF");
    put32(&mut img, 512 + 52, 20);
    img[1024..1028].copy_from_slice(b"XAGI");
    put32(&mut img, 1024 + 16, 64);
    put32(&mut img, 1024 + 28, 58);

    let root = shortform(
        128,
        &[
            ("a.txt", 129, 1),
            ("sub", 130, 2),
            ("ln", 131, 7),
            ("big", 132, 1),
            ("hole", 133, 1),
        ],
    );
    inode(&mut img, 128, 0o040755, 1, root.len() as u64, 0, &root);

    // a.txt: blocks 10-11, 5000 bytes of a pattern.
    inode(
        &mut img,
        129,
        0o100644,
        2,
        5000,
        1,
        &extent(0, 10, 2, false),
    );
    for i in 0..2 * BS {
        img[10 * BS + i] = (i % 251) as u8;
    }

    // sub: one directory block (12).
    inode(
        &mut img,
        130,
        0o040755,
        2,
        BS as u64,
        1,
        &extent(0, 12, 1, false),
    );
    let b = 12 * BS;
    put32(&mut img, b, MAGIC_BLOCK_V4);
    let mut pos = b + 16;
    for (ino, name, ft) in [(130u64, ".", 2u8), (128, "..", 2), (134, "inner.txt", 1)] {
        put64(&mut img, pos, ino);
        img[pos + 8] = name.len() as u8;
        img[pos + 9..pos + 9 + name.len()].copy_from_slice(name.as_bytes());
        img[pos + 9 + name.len()] = ft;
        let need = (8 + 1 + name.len() + 1 + 2).next_multiple_of(8);
        put16(&mut img, pos + need - 2, (pos - b) as u16);
        pos += need;
    }
    let end = b + BS - 8;
    put16(&mut img, pos, 0xFFFF);
    put16(&mut img, pos + 2, (end - pos) as u16);
    // (the tail: no leaf entries)

    // ln -> a.txt
    inode(&mut img, 131, 0o120777, 1, 5, 0, b"a.txt");

    // big: three blocks mapped by a B-tree whose leaf is block 13.
    let mut root_fork = vec![0u8; 156];
    put16(&mut root_fork, 0, 1);
    put16(&mut root_fork, 2, 1);
    put64(&mut root_fork, 4, 0);
    put64(&mut root_fork, 4 + 9 * 8, 13);
    inode(&mut img, 132, 0o100644, 3, 3 * BS as u64, 3, &root_fork);
    let l = 13 * BS;
    put32(&mut img, l, MAGIC_BMAP_V4);
    put16(&mut img, l + 4, 0);
    put16(&mut img, l + 6, 3);
    for (i, (off, start)) in [(0u64, 20u64), (1, 22), (2, 21)].iter().enumerate() {
        img[l + 24 + i * 16..l + 40 + i * 16].copy_from_slice(&extent(*off, *start, 1, false));
    }
    fill(&mut img, 20, b'A');
    fill(&mut img, 22, b'B');
    fill(&mut img, 21, b'C');

    // hole: data, a gap, an unwritten extent, data.
    let mut f = Vec::new();
    f.extend_from_slice(&extent(0, 30, 1, false));
    f.extend_from_slice(&extent(2, 31, 1, true));
    f.extend_from_slice(&extent(3, 32, 1, false));
    inode(&mut img, 133, 0o100644, 2, 4 * BS as u64, 3, &f);
    fill(&mut img, 30, b'H');
    fill(&mut img, 31, b'X');
    fill(&mut img, 32, b'T');

    // sub/inner.txt
    inode(&mut img, 134, 0o100600, 2, 11, 1, &extent(0, 14, 1, false));
    img[14 * BS..14 * BS + 11].copy_from_slice(b"hello inner");
    img
}

fn mount(img: Vec<u8>) -> Box<dyn FileSystem> {
    XfsParser.mount(Arc::new(BytesSource::new(img))).unwrap()
}

fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
    let s = fs.open_file(path).unwrap();
    s.read_range(0..s.len()).unwrap()
}

#[test]
fn a_volume_is_recognised_and_described() {
    let src = BytesSource::new(volume());
    assert!(XfsParser.detect(&src));
    let fs = mount(volume());
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "XFS (v4)");
    assert_eq!(info.label.as_deref(), Some("EVIDEN"));
    assert_eq!(info.total_bytes, 64 * BS as u64);
    assert_eq!(info.free_bytes, 20 * BS as u64);
    assert_eq!(fs.root_address(), "xfs:inode:128");
}

#[test]
fn a_short_form_root_lists_its_entries() {
    let fs = mount(volume());
    let names: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, [".", "..", "sub", "a.txt", "big", "hole", "ln"]);
    let a = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "a.txt")
        .unwrap();
    assert_eq!(a.logical_size, 5000);
    assert_eq!(a.address, format!("xfs:inode:{FILE_A}"));
    assert_eq!(a.modified.as_deref(), Some("2023-11-14 22:13:20"));
}

#[test]
fn file_contents_follow_extents_btrees_holes_and_unwritten_extents() {
    let fs = mount(volume());
    let a = read_all(fs.as_ref(), "/a.txt");
    assert_eq!(a.len(), 5000);
    assert!(a.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
    let big = read_all(fs.as_ref(), "/big");
    assert_eq!(big.len(), 3 * BS);
    assert!(big[..BS].iter().all(|&b| b == b'A'));
    assert!(big[BS..2 * BS].iter().all(|&b| b == b'B'));
    assert!(big[2 * BS..].iter().all(|&b| b == b'C'));
    let hole = read_all(fs.as_ref(), "/hole");
    assert!(hole[..BS].iter().all(|&b| b == b'H'));
    assert!(
        hole[BS..3 * BS].iter().all(|&b| b == 0),
        "hole and unwritten"
    );
    assert!(hole[3 * BS..].iter().all(|&b| b == b'T'));
    assert_eq!(read_all(fs.as_ref(), "/ln"), b"a.txt");
}

#[test]
fn a_block_directory_lists_its_entries_and_opens_by_address() {
    let fs = mount(volume());
    let names: Vec<String> = fs
        .read_dir("/sub")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, [".", "..", "inner.txt"]);
    assert_eq!(read_all(fs.as_ref(), "/sub/inner.txt"), b"hello inner");
    let s = fs.open_entry("/anything", Some("xfs:inode:134")).unwrap();
    assert_eq!(s.read_range(0..5).unwrap(), b"hello");
    assert!(fs.read_dir("/a.txt").is_err(), "a file is not a directory");
    assert!(fs.open_file("/nope").is_err());
}

#[test]
fn an_extent_outside_the_volume_is_an_error_not_a_panic() {
    let mut img = volume();
    // a.txt's extent now starts at block 63 of AG 3: no such group.
    let bad = extent(0, (3 << 6) | 5, 2, false);
    img[8 * BS + 256 + 100..8 * BS + 256 + 116].copy_from_slice(&bad);
    let fs = mount(img);
    assert!(fs.open_file("/a.txt").is_err());
}

#[test]
fn damaged_xfs_never_panic() {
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
            let at = (next() % (34 * BS as u64)) as usize;
            img[at] = next() as u8;
        }
        if round % 7 == 0 {
            img.truncate((next() % img.len() as u64) as usize);
        }
        let Ok(fs) = XfsParser.mount(Arc::new(BytesSource::new(img))) else {
            continue;
        };
        let _ = fs.info();
        for dir in ["/", "/sub"] {
            let _ = fs.read_dir(dir);
            let _ = fs.read_dir_raw(dir, None);
        }
        for file in ["/a.txt", "/big", "/hole", "/ln", "/sub/inner.txt", "/sub"] {
            if let Ok(s) = fs.open_file(file) {
                let _ = s.read_range(0..s.len().min(1 << 20));
            }
        }
    }
}

/// Walks a real XFS volume (`FORENSICS_XFS_IMG`: a bare volume, an E01 or any
/// virtual disk -- its biggest XFS partition), reading every file, and writes
/// `sha256  size  path` lines to `FORENSICS_XFS_MANIFEST` to compare with a
/// Linux mount (`find . -type f -print0 | xargs -0 sha256sum`).
#[test]
#[ignore]
fn real_xfs_volume() {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let Ok(path) = std::env::var("FORENSICS_XFS_IMG") else {
        return;
    };
    let p = std::path::Path::new(&path);
    let image: Arc<dyn DataSource> = if path.to_lowercase().ends_with(".e01") {
        Arc::new(crate::datasource::ewf_image::EwfDataSource::open(p).unwrap())
    } else {
        match crate::datasource::vdisk::open(p).unwrap() {
            Some(v) => Arc::from(v),
            None => Arc::new(crate::datasource::file_source::FileDataSource::open(p).unwrap()),
        }
    };
    let volume: Arc<dyn DataSource> =
        match crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .ok()
            .flatten()
        {
            Some((scheme, parts)) => {
                // The filesystem to look for (`FORENSICS_XFS_FS`: XFS, EFS, Btrfs...).
                let want = std::env::var("FORENSICS_XFS_FS").unwrap_or_else(|_| "XFS".into());
                println!("scheme {scheme}");
                let best = parts
                    .iter()
                    .filter(|p| p.detected_filesystem.as_deref() == Some(want.as_str()))
                    .max_by_key(|p| p.size)
                    .expect("no XFS partition");
                println!("partition at {} ({} bytes)", best.start, best.size);
                Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                    Arc::clone(&image),
                    best.start,
                    best.size,
                    "xfs".into(),
                ))
            }
            None => image,
        };
    // A LUKS volume (`FORENSICS_LUKS_PASS`) is opened first.
    let volume: Arc<dyn DataSource> = match std::env::var("FORENSICS_LUKS_PASS") {
        Ok(pass) => crate::crypto::luks::unlock(volume, &pass)
            .unwrap()
            .expect("the pass phrase opens no key slot"),
        Err(_) => volume,
    };
    // Any filesystem the registry knows: also the harness for EFS volumes.
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(volume)
        .unwrap()
        .unwrap();
    let info = fs.info().unwrap();
    println!(
        "{} label {:?} total {} free {}",
        info.fs_type, info.label, info.total_bytes, info.free_bytes
    );
    for p in &info.properties {
        println!("  {} = {:?}", p.key, p.value);
    }
    // Files whose beginning is shown (`FORENSICS_XFS_CAT=/etc/passwd:/etc/motd`).
    for f in std::env::var("FORENSICS_XFS_CAT")
        .unwrap_or_default()
        .split(':')
    {
        if let Ok(s) = fs.open_file(f) {
            let b = s.read_range(0..s.len().min(300)).unwrap();
            println!(
                "--- {f} ({} bytes)\n{}",
                s.len(),
                String::from_utf8_lossy(&b)
            );
        }
    }
    let mut out = std::env::var("FORENSICS_XFS_MANIFEST")
        .ok()
        .map(|m| std::fs::File::create(m).unwrap());
    let (mut dirs, mut files, mut links, mut errors, mut bytes) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut stack = vec![String::new()];
    while let Some(dir) = stack.pop() {
        let path = if dir.is_empty() { "/" } else { &dir };
        let entries = match fs.read_dir(path) {
            Ok(e) => e,
            Err(e) => {
                println!("read_dir {path}: {e}");
                errors += 1;
                continue;
            }
        };
        dirs += 1;
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let full = format!("{dir}/{}", e.name);
            if e.is_dir {
                stack.push(full);
            } else if e.attributes.contains(&"symlink") {
                links += 1;
                if let Some(o) = out.as_mut() {
                    let t = fs
                        .open_entry(&full, Some(&e.address))
                        .map(|s| s.read_range(0..s.len()).unwrap_or_default())
                        .unwrap_or_default();
                    writeln!(o, "link  {}  .{full}", String::from_utf8_lossy(&t)).unwrap();
                }
            } else {
                let mut h = Sha256::new();
                let mut got = 0u64;
                match fs.open_entry(&full, Some(&e.address)) {
                    Ok(s) => {
                        let mut buf = vec![0u8; 1 << 20];
                        let mut off = 0u64;
                        loop {
                            let n = s.read_at(off, &mut buf).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            h.update(&buf[..n]);
                            off += n as u64;
                        }
                        got = off;
                        if got != e.logical_size {
                            println!("short read {full}: {got} of {}", e.logical_size);
                            errors += 1;
                        }
                    }
                    Err(err) => {
                        println!("open {full}: {err}");
                        errors += 1;
                    }
                }
                files += 1;
                bytes += got;
                if let Some(o) = out.as_mut() {
                    let d: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    writeln!(o, "{d}  {got}  .{full}").unwrap();
                }
            }
        }
    }
    println!(
        "{dirs} directories, {files} files ({bytes} bytes), {links} symlinks, {errors} errors"
    );
    assert_eq!(errors, 0);
}
