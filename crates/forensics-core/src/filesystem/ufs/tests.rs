use super::*;

// A tiny hand-built volume of one cylinder group: 1024 fragments of 1 KiB (a
// 4 KiB block is 4 of them), 64 inodes, the inode table at fragment 128, the
// data from fragment 160. Built in every flavour the reader knows: UFS1 and
// UFS2, little- and big-endian, 4.4BSD and old directory/inode layout.
const BSIZE: usize = 4096;
const FSIZE: usize = 1024;
const FRAG: usize = 4;
const IBLKNO: usize = 128;
const DBLKNO: usize = 160;
const IPG: u32 = 64;
const TOTAL_FRAGS: usize = 1024;

#[derive(Clone, Copy)]
struct Flavour {
    ufs2: bool,
    big: bool,
    /// 4.4BSD layout (type byte in directory records, 32-bit ids in the inode).
    new_format: bool,
}

const FLAVOURS: [Flavour; 6] = [
    Flavour {
        ufs2: false,
        big: false,
        new_format: true,
    },
    Flavour {
        ufs2: true,
        big: false,
        new_format: true,
    },
    Flavour {
        ufs2: false,
        big: true,
        new_format: true,
    },
    Flavour {
        ufs2: true,
        big: true,
        new_format: true,
    },
    // SunOS / Solaris: big-endian, old layout.
    Flavour {
        ufs2: false,
        big: true,
        new_format: false,
    },
    // 4.3BSD on a VAX or an x86 clone.
    Flavour {
        ufs2: false,
        big: false,
        new_format: false,
    },
];

struct Img {
    f: Flavour,
    bytes: Vec<u8>,
    /// Next free fragment for data.
    next: usize,
}

#[derive(Default)]
struct Spec<'a> {
    mode: u16,
    nlink: u16,
    size: u64,
    uid: u32,
    gid: u32,
    mtime: i64,
    direct: &'a [i64],
    indirect: [i64; 3],
    inline: &'a [u8],
}

fn pattern(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i + seed) % 251) as u8).collect()
}

impl Img {
    fn new(f: Flavour) -> Self {
        let mut img = Self {
            f,
            bytes: vec![0u8; TOTAL_FRAGS * FSIZE],
            next: DBLKNO,
        };
        img.write_superblock();
        img
    }

    fn w16(&mut self, at: usize, v: u16) {
        let b = if self.f.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.bytes[at..at + 2].copy_from_slice(&b);
    }

    fn w32(&mut self, at: usize, v: u32) {
        let b = if self.f.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.bytes[at..at + 4].copy_from_slice(&b);
    }

    fn w64(&mut self, at: usize, v: u64) {
        let b = if self.f.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.bytes[at..at + 8].copy_from_slice(&b);
    }

    fn sb_at(&self) -> usize {
        if self.f.ufs2 {
            65536
        } else {
            8192
        }
    }

    fn write_superblock(&mut self) {
        let sb = self.sb_at();
        let w = |img: &mut Self, off: usize, v: u32| img.w32(sb + off, v);
        w(self, 16, IBLKNO as u32);
        w(self, 20, DBLKNO as u32);
        w(self, 28, u32::MAX); // old cgmask: ~0, no stagger
        w(self, 44, 1);
        w(self, 48, BSIZE as u32);
        w(self, 52, FSIZE as u32);
        w(self, 56, FRAG as u32);
        w(self, 72, !(BSIZE as u32 - 1));
        let (isize, psize) = if self.f.ufs2 { (256, 8) } else { (128, 4) };
        w(self, 116, (BSIZE / psize) as u32);
        w(self, 120, (BSIZE / isize) as u32);
        w(self, 184, IPG);
        w(self, 188, TOTAL_FRAGS as u32);
        self.bytes[sb + 209] = 1; // clean
        self.bytes[sb + 212..sb + 217].copy_from_slice(b"/mnt1");
        // Solaris leaves it 0: a link is short when it holds no block.
        let maxsym = match (self.f.ufs2, self.f.new_format) {
            (true, _) => 120,
            (false, true) => 60,
            (false, false) => 0,
        };
        w(self, 1320, maxsym);
        // FS_44INODEFMT, FS_42INODEFMT; 0 on UFS2 as a PS4 writes it (FreeBSD
        // writes 2): UFS2's directories are always the 4.4BSD layout.
        let inodefmt = match (self.f.ufs2, self.f.new_format) {
            (true, _) => 0,
            (false, true) => 2,
            (false, false) => u32::MAX,
        };
        w(self, 1324, inodefmt);
        if self.f.ufs2 {
            self.bytes[sb + 680..sb + 688].copy_from_slice(b"TESTVOL\0");
            self.w64(sb + 1072, 1_700_000_000);
            self.w64(sb + 1080, TOTAL_FRAGS as u64);
            self.w64(sb + 1016, 100); // free blocks
            self.w64(sb + 1024, 50); // free inodes
            self.w32(sb + 1372, UFS2_MAGIC);
        } else {
            w(self, 32, 1_700_000_000);
            w(self, 36, TOTAL_FRAGS as u32);
            w(self, 196, 100);
            w(self, 200, 50);
            w(self, 1372, UFS1_MAGIC);
        }
    }

    /// `n` consecutive blocks of data space, the fragment of the first.
    fn alloc(&mut self, n: usize) -> i64 {
        let at = self.next;
        self.next += n * FRAG;
        assert!(self.next <= TOTAL_FRAGS);
        at as i64
    }

    fn put(&mut self, frag: i64, data: &[u8]) {
        let at = frag as usize * FSIZE;
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }

    fn inode(&mut self, n: u32, s: &Spec) {
        let isize = if self.f.ufs2 { 256 } else { 128 };
        let at = IBLKNO * FSIZE + n as usize * isize;
        self.w16(at, s.mode);
        self.w16(at + 2, s.nlink);
        if self.f.ufs2 {
            self.w32(at + 4, s.uid);
            self.w32(at + 8, s.gid);
            self.w64(at + 16, s.size);
            self.w64(at + 24, s.size.div_ceil(512));
            self.w64(at + 32, s.mtime as u64);
            self.w64(at + 40, s.mtime as u64);
            self.w64(at + 48, s.mtime as u64);
            self.w64(at + 56, 1_600_000_000);
            for (i, &p) in s.direct.iter().enumerate() {
                self.w64(at + 112 + i * 8, p as u64);
            }
            for (i, &p) in s.indirect.iter().enumerate() {
                self.w64(at + 208 + i * 8, p as u64);
            }
            self.bytes[at + 112..at + 112 + s.inline.len()].copy_from_slice(s.inline);
        } else {
            if self.f.new_format {
                self.w32(at + 112, s.uid);
                self.w32(at + 116, s.gid);
            } else {
                self.w16(at + 4, s.uid as u16);
                self.w16(at + 6, s.gid as u16);
            }
            self.w64(at + 8, s.size);
            self.w32(at + 16, s.mtime as u32);
            self.w32(at + 24, s.mtime as u32);
            self.w32(at + 32, s.mtime as u32);
            self.w32(at + 104, if s.inline.is_empty() { 8 } else { 0 });
            for (i, &p) in s.direct.iter().enumerate() {
                self.w32(at + 40 + i * 4, p as u32);
            }
            for (i, &p) in s.indirect.iter().enumerate() {
                self.w32(at + 88 + i * 4, p as u32);
            }
            self.bytes[at + 40..at + 40 + s.inline.len()].copy_from_slice(s.inline);
        }
    }

    /// One 512-byte directory chunk: each record sized to its name, the last one
    /// stretched to the end. Returns the chunk and where each record starts.
    fn chunk(&self, entries: &[(u32, &str)]) -> (Vec<u8>, Vec<usize>) {
        let mut chunk = vec![0u8; DIRBLKSIZ];
        let mut starts = Vec::new();
        let mut at = 0;
        for (i, (ino, name)) in entries.iter().enumerate() {
            let own = record_size(name.len());
            let reclen = if i + 1 == entries.len() {
                DIRBLKSIZ - at
            } else {
                own
            };
            let (head_ino, head_len) = if self.f.big {
                (ino.to_be_bytes(), (reclen as u16).to_be_bytes())
            } else {
                (ino.to_le_bytes(), (reclen as u16).to_le_bytes())
            };
            chunk[at..at + 4].copy_from_slice(&head_ino);
            chunk[at + 4..at + 6].copy_from_slice(&head_len);
            let namlen = name.len() as u8;
            if self.f.new_format {
                // 4.4BSD: a type byte, then the name length.
                let dir = *name == "." || *name == ".." || *name == "sub";
                chunk[at + 6] = if dir { 4 } else { 8 };
                chunk[at + 7] = namlen;
            } else if self.f.big {
                // Old layout, a 16-bit name length: big-endian.
                chunk[at + 6] = 0;
                chunk[at + 7] = namlen;
            } else {
                // Old layout, a 16-bit name length: little-endian.
                chunk[at + 6] = namlen;
                chunk[at + 7] = 0;
            }
            chunk[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
            starts.push(at);
            at += own;
        }
        (chunk, starts)
    }

    /// Deletes record `i` the way UFS does: the record before it grows to cover
    /// it, the record itself is left as it was.
    fn unlink(&self, chunk: &mut [u8], starts: &[usize], i: usize) {
        let prev = starts[i - 1];
        let len_at = prev + 4;
        let old = if self.f.big {
            u16::from_be_bytes([chunk[len_at], chunk[len_at + 1]])
        } else {
            u16::from_le_bytes([chunk[len_at], chunk[len_at + 1]])
        };
        // The removed record's length *now*: it may already hold older deletions.
        let at = starts[i] + 4;
        let gone = if self.f.big {
            u16::from_be_bytes([chunk[at], chunk[at + 1]])
        } else {
            u16::from_le_bytes([chunk[at], chunk[at + 1]])
        };
        let new = old + gone;
        let b = if self.f.big {
            new.to_be_bytes()
        } else {
            new.to_le_bytes()
        };
        chunk[len_at..len_at + 2].copy_from_slice(&b);
    }

    fn dir(&mut self, ino: u32, chunk: &[u8], nlink: u16) {
        let frag = self.alloc(1);
        self.put(frag, chunk);
        self.inode(
            ino,
            &Spec {
                mode: S_IFDIR | 0o755,
                nlink,
                size: DIRBLKSIZ as u64,
                uid: 7,
                gid: 8,
                mtime: 1_700_000_100,
                direct: &[frag],
                ..Spec::default()
            },
        );
    }

    fn file(&mut self, ino: u32, data: &[u8]) {
        let frag = self.alloc(1);
        self.put(frag, data);
        self.inode(
            ino,
            &Spec {
                mode: S_IFREG | 0o644,
                nlink: 1,
                size: data.len() as u64,
                uid: 1001,
                gid: 1002,
                mtime: 1_700_000_200,
                direct: &[frag],
                ..Spec::default()
            },
        );
    }
}

const HELLO: &[u8] = b"Hello, UFS!\n";
/// 14 logical blocks (12 direct, 2 behind the single indirect one), the last short.
const BIG_SIZE: usize = 13 * BSIZE + 100;

fn build(f: Flavour) -> Img {
    let mut img = Img::new(f);
    img.file(3, HELLO);

    // big.bin: 12 direct blocks, a single indirect block holding two more.
    let big = pattern(BIG_SIZE, 3);
    let mut direct = Vec::new();
    for b in 0..12 {
        let frag = img.alloc(1);
        img.put(frag, &big[b * BSIZE..(b + 1) * BSIZE]);
        direct.push(frag);
    }
    let ind = img.alloc(1);
    let (a, b) = (img.alloc(1), img.alloc(1));
    img.put(a, &big[12 * BSIZE..13 * BSIZE]);
    img.put(b, &big[13 * BSIZE..]);
    let psize = if f.ufs2 { 8 } else { 4 };
    for (i, p) in [a, b].iter().enumerate() {
        let at = ind as usize * FSIZE + i * psize;
        if f.ufs2 {
            img.w64(at, *p as u64);
        } else {
            img.w32(at, *p as u32);
        }
    }
    img.inode(
        4,
        &Spec {
            mode: S_IFREG | 0o600,
            nlink: 2,
            size: BIG_SIZE as u64,
            uid: 5,
            gid: 6,
            mtime: 1_700_000_300,
            direct: &direct,
            indirect: [ind, 0, 0],
            ..Spec::default()
        },
    );

    // sparse.bin: block 0 and 2 present, block 1 a hole.
    let (s0, s2) = (img.alloc(1), img.alloc(1));
    img.put(s0, &pattern(BSIZE, 9));
    img.put(s2, &pattern(BSIZE, 77));
    img.inode(
        5,
        &Spec {
            mode: S_IFREG | 0o644,
            nlink: 1,
            size: 3 * BSIZE as u64,
            direct: &[s0, 0, s2],
            ..Spec::default()
        },
    );

    // link -> hello.txt, a short symbolic link kept in the pointer area.
    img.inode(
        6,
        &Spec {
            mode: S_IFLNK | 0o777,
            nlink: 1,
            size: 9,
            inline: b"hello.txt",
            ..Spec::default()
        },
    );

    // sub/inner.txt
    let (chunk, _) = img.chunk(&[(7, "."), (2, ".."), (9, "inner.txt")]);
    img.dir(7, &chunk, 2);
    img.file(9, b"inside\n");

    // kept.txt: deleted, its inode still intact (mode kept, no link left).
    let kept = pattern(300, 1);
    img.file(10, &kept);
    let at = IBLKNO * FSIZE + 10 * if f.ufs2 { 256 } else { 128 };
    img.w16(at + 2, 0);

    // The root: gone.txt (inode cleared) and kept.txt unlinked from the chunk.
    let names = [
        (2, "."),
        (2, ".."),
        (3, "hello.txt"),
        (4, "big.bin"),
        (5, "sparse.bin"),
        (6, "link"),
        (7, "sub"),
        (8, "gone.txt"),
        (10, "kept.txt"),
        (3, "last.txt"),
    ];
    let (mut chunk, starts) = img.chunk(&names);
    img.unlink(&mut chunk, &starts, 8);
    img.unlink(&mut chunk, &starts, 7);
    img.dir(2, &chunk, 4);
    img
}

fn mount(img: &Img) -> Box<dyn FileSystem> {
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::named(img.bytes.clone(), "ufs".into()));
    UfsParser.mount(source).unwrap()
}

fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
    let f = fs.open_file(path).unwrap();
    f.read_range(0..f.len()).unwrap()
}

#[test]
fn a_volume_is_told_by_its_magic_in_either_byte_order() {
    for f in FLAVOURS {
        let img = build(f);
        let source = BytesSource::named(img.bytes.clone(), "ufs".into());
        assert!(UfsParser.detect(&source));
        let want = if f.ufs2 { "UFS2" } else { "UFS1" };
        assert_eq!(probe_signature(&source, 0).map(|p| p.version), Some(want));
    }
    let blank = BytesSource::named(vec![0u8; 1 << 20], "blank".into());
    assert!(!UfsParser.detect(&blank));
}

#[test]
fn every_flavour_lists_the_root_and_reads_its_files() {
    for f in FLAVOURS {
        let img = build(f);
        let fs = mount(&img);
        let live: Vec<String> = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .filter(|e| !e.deleted)
            .map(|e| e.name)
            .collect();
        for want in [
            ".",
            "..",
            "hello.txt",
            "big.bin",
            "sparse.bin",
            "link",
            "last.txt",
        ] {
            assert!(live.iter().any(|n| n == want), "{want} missing: {live:?}");
        }
        assert_eq!(read_all(fs.as_ref(), "/hello.txt"), HELLO);
        assert_eq!(read_all(fs.as_ref(), "/big.bin"), pattern(BIG_SIZE, 3));
    }
}

#[test]
fn a_hole_reads_as_zeros_between_its_blocks() {
    for f in FLAVOURS {
        let fs = mount(&build(f));
        let data = read_all(fs.as_ref(), "/sparse.bin");
        assert_eq!(data.len(), 3 * BSIZE);
        assert_eq!(data[..BSIZE], pattern(BSIZE, 9)[..]);
        assert!(data[BSIZE..2 * BSIZE].iter().all(|&b| b == 0));
        assert_eq!(data[2 * BSIZE..], pattern(BSIZE, 77)[..]);
    }
}

#[test]
fn a_short_symbolic_link_reads_its_target_from_the_inode() {
    for f in FLAVOURS {
        let fs = mount(&build(f));
        assert_eq!(read_all(fs.as_ref(), "/link"), b"hello.txt");
        let link = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "link")
            .unwrap();
        assert!(link.attributes.contains(&"symlink"));
    }
}

#[test]
fn a_subdirectory_is_entered_and_its_dates_and_owners_read() {
    for f in FLAVOURS {
        let fs = mount(&build(f));
        let sub: Vec<String> = fs
            .read_dir("/sub")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(sub, [".", "..", "inner.txt"]);
        assert_eq!(read_all(fs.as_ref(), "/sub/inner.txt"), b"inside\n");
        let hello = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "hello.txt")
            .unwrap();
        assert_eq!(hello.logical_size, HELLO.len() as u64);
        assert_eq!(hello.modified.as_deref(), Some("2023-11-14 22:16:40"));
        let owner = |k: &str| {
            hello
                .filesystem_metadata
                .iter()
                .find(|m| m.label == k)
                .map(|m| m.value.clone())
        };
        assert_eq!(owner("Owner UID").as_deref(), Some("1001"));
        assert_eq!(owner("Group GID").as_deref(), Some("1002"));
        assert_eq!(owner("Permissions").as_deref(), Some("0644"));
        // Birth time exists only in UFS2.
        assert_eq!(hello.created.is_some(), f.ufs2);
    }
}

#[test]
fn a_hard_linked_file_is_marked() {
    let fs = mount(&build(FLAVOURS[0]));
    let big = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "big.bin")
        .unwrap();
    assert!(big.attributes.contains(&"hard link"));
}

#[test]
fn a_deleted_name_survives_in_the_slack_of_the_record_before_it() {
    for f in FLAVOURS {
        let fs = mount(&build(f));
        let entries = fs.read_dir("/").unwrap();
        let gone = entries.iter().find(|e| e.name == "gone.txt").unwrap();
        assert!(gone.deleted);
        // Its inode was cleared: the name and the number it had, nothing more.
        assert_eq!(gone.logical_size, 0);
        assert_eq!(gone.node_id, 8);
        let kept = entries.iter().find(|e| e.name == "kept.txt").unwrap();
        assert!(kept.deleted);
        // Its inode still holds the file: content back.
        assert_eq!(kept.logical_size, 300);
        let addr = kept.address.clone();
        let s = fs.open_entry("/kept.txt", Some(&addr)).unwrap();
        assert_eq!(s.read_range(0..s.len()).unwrap(), pattern(300, 1));
        // The deleted entries never answer a lookup by name.
        assert!(fs.open_file("/gone.txt").is_err());
        // Their addresses are their own (the file table keys on them): none is a
        // live entry's, as a reused inode number would be.
        let live: Vec<_> = entries
            .iter()
            .filter(|e| !e.deleted)
            .map(|e| &e.address)
            .collect();
        let mut gone_addrs: Vec<_> = entries
            .iter()
            .filter(|e| e.deleted)
            .map(|e| &e.address)
            .collect();
        assert_eq!(gone_addrs.len(), 2);
        assert!(gone_addrs.iter().all(|a| !live.contains(a)));
        gone_addrs.dedup();
        assert_eq!(gone_addrs.len(), 2);
    }
}

#[test]
fn the_volume_properties_come_from_the_superblock() {
    for f in FLAVOURS {
        let fs = mount(&build(f));
        let info = fs.info().unwrap();
        assert_eq!(info.fs_type, if f.ufs2 { "UFS2" } else { "UFS1" });
        assert_eq!(info.total_bytes, (TOTAL_FRAGS * FSIZE) as u64);
        assert_eq!(info.free_bytes, 100 * BSIZE as u64);
        assert_eq!(info.label.is_some(), f.ufs2);
        let prop = |k: &str| info.properties.iter().find(|p| p.key == k);
        let order = prop("ufsByteOrder").unwrap();
        assert!(format!("{:?}", order.value).contains(if f.big { "big" } else { "little" }));
        assert!(prop("extLastMountedAt").is_some());
    }
}

#[test]
fn a_pointer_outside_the_volume_fails_that_file_only() {
    let mut img = build(FLAVOURS[1]);
    img.inode(
        11,
        &Spec {
            mode: S_IFREG | 0o644,
            nlink: 1,
            size: 100,
            direct: &[1 << 40],
            ..Spec::default()
        },
    );
    let fs = mount(&img);
    assert!(fs.open_file("/hello.txt").is_ok());
    assert!(fs.open_entry("/x", Some("ufs:inode:11")).is_err());
    assert!(fs.read_dir("/").is_ok());
}

#[test]
fn an_absurd_size_is_a_hole_not_an_allocation() {
    let mut img = build(FLAVOURS[0]);
    img.inode(
        12,
        &Spec {
            mode: S_IFREG | 0o644,
            nlink: 1,
            size: u64::MAX / 2,
            ..Spec::default()
        },
    );
    let fs = mount(&img);
    let s = fs.open_entry("/x", Some("ufs:inode:12")).unwrap();
    assert_eq!(s.len(), u64::MAX / 2);
    let mut buf = [0xFFu8; 16];
    assert_eq!(s.read_at(1 << 40, &mut buf).unwrap(), 16);
    assert_eq!(buf, [0u8; 16]);
}

#[test]
fn an_inconsistent_geometry_is_not_a_superblock() {
    let mut img = build(FLAVOURS[0]);
    // A block size that is not a power of two.
    let at = img.sb_at() + 48;
    img.w32(at, 3000);
    let source = BytesSource::named(img.bytes, "bad".into());
    assert!(!UfsParser.detect(&source));
}

/// Walks the whole tree through every entry point, reading each file, so a
/// damaged image shows any panic.
fn exercise(fs: &dyn FileSystem, path: &str, depth: u32) {
    let _ = fs.info();
    let _ = fs.read_dir_raw(path, None);
    let Ok(entries) = fs.read_dir(path) else {
        return;
    };
    for e in entries {
        let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
        if let Ok(s) = fs.open_entry(&child, Some(&e.address)) {
            let _ = s.read_range(0..s.len().min(1 << 16));
        }
        if e.is_dir && e.name != "." && e.name != ".." && depth < 5 {
            exercise(fs, &child, depth + 1);
        }
    }
}

#[test]
fn damaged_ufs_never_panic() {
    for f in FLAVOURS {
        let good = build(f);
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..200 {
            let mut bytes = good.bytes.clone();
            // The metadata: superblock, inode table, directories and indirect blocks.
            let hot = [good.sb_at(), IBLKNO * FSIZE, DBLKNO * FSIZE];
            for _ in 0..(1 + round % 12) {
                let base = hot[(next() % 3) as usize];
                let span = if base == hot[1] { 16 * 1024 } else { 1400 };
                let at = (base + (next() as usize % span)).min(bytes.len() - 1);
                bytes[at] = next() as u8;
            }
            if round % 7 == 0 {
                bytes.truncate((next() as usize % bytes.len()).max(1));
            }
            let source: Arc<dyn DataSource> = Arc::new(BytesSource::named(bytes, "dmg".into()));
            if let Ok(fs) = UfsParser.mount(source) {
                exercise(fs.as_ref(), "/", 0);
            }
        }
    }
}

#[test]
fn the_partition_layer_names_a_ufs_volume_and_sizes_it() {
    for f in FLAVOURS {
        let source = BytesSource::named(build(f).bytes, "v".into());
        let info = crate::partition::detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, if f.ufs2 { "UFS2" } else { "UFS1" });
        assert_eq!(info.volume_label.is_some(), f.ufs2);
        let found = crate::partition::recovery::probe(&source, 0).unwrap();
        assert_eq!(found.size, Some((TOTAL_FRAGS * FSIZE) as u64));
    }
}

#[test]
fn the_deep_scan_finds_a_ufs_volume_by_its_superblock() {
    for f in FLAVOURS {
        // The volume starts a mebibyte into a disk whose table is gone.
        let mut disk = vec![0u8; 3 << 20];
        disk[1 << 20..(1 << 20) + TOTAL_FRAGS * FSIZE].copy_from_slice(&build(f).bytes);
        let source = BytesSource::named(disk, "disk".into());
        let found =
            crate::partition::recovery::deep_scan(&source, &|| false, &mut |_, _| {}, &mut |_| {})
                .unwrap();
        assert_eq!(found.len(), 1, "{:?}", found.len());
        assert_eq!(found[0].start, 1 << 20);
        assert_eq!(found[0].filesystem, if f.ufs2 { "UFS2" } else { "UFS1" });
    }
}

/// A small UFS2 volume (the little-endian 4.4BSD flavour) for other modules' tests.
pub(crate) fn ufs2_volume() -> Vec<u8> {
    build(FLAVOURS[1]).bytes
}
