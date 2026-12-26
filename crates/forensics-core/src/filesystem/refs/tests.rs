use super::*;
use crate::datasource::memory::BytesSource;

const C: usize = CLUSTER as usize;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// One record: key, value, flags.
type Rec = (Vec<u8>, Vec<u8>, u16);

/// The records laid out the way a node holds them, and the offsets array:
/// `(bytes from the node header on, offset of the array, count)`.
fn layout(records: &[Rec], flags: u8, level: u8) -> Vec<u8> {
    // The node header (32 bytes) first, then the records, then the array.
    let mut body = vec![0u8; 32];
    let mut offsets = Vec::new();
    for (key, value, fl) in records {
        offsets.push(body.len() as u32);
        let size = 14 + key.len() + value.len();
        let mut r = vec![0u8; 14];
        put32(&mut r, 0, size as u32);
        put16(&mut r, 4, 14);
        put16(&mut r, 6, key.len() as u16);
        put16(&mut r, 8, *fl);
        put16(&mut r, 10, (14 + key.len()) as u16);
        put16(&mut r, 12, value.len() as u16);
        r.extend_from_slice(key);
        r.extend_from_slice(value);
        body.extend_from_slice(&r);
    }
    let array = body.len();
    for o in &offsets {
        body.extend_from_slice(&(0xFFFF_0000 | o).to_le_bytes());
    }
    put32(&mut body, 0, 32);
    put32(&mut body, 4, array as u32);
    body[12] = level;
    body[13] = flags;
    put32(&mut body, 16, array as u32);
    put32(&mut body, 20, offsets.len() as u32);
    body
}

/// A metadata page at cluster `first` of table `table`.
fn page(first: u64, table: u64, records: &[Rec], branch: bool) -> Vec<u8> {
    let mut p = vec![0u8; PAGE];
    p[..4].copy_from_slice(b"MSB+");
    for i in 0..4 {
        put64(&mut p, 32 + i * 8, first + i as u64);
    }
    put64(&mut p, 72, table);
    put32(&mut p, 80, 8);
    let node = layout(records, if branch { 3 } else { 2 }, u8::from(branch));
    p[88..88 + node.len()].copy_from_slice(&node);
    p
}

fn object_key(id: u64) -> Vec<u8> {
    let mut k = vec![0u8; 16];
    put64(&mut k, 8, id);
    k
}

fn object_value(first: u64) -> Vec<u8> {
    let mut v = vec![0u8; 80];
    for i in 0..4 {
        put64(&mut v, 32 + i * 8, first + i as u64);
    }
    v
}

fn entry_key(kind: u16, name: &str) -> Vec<u8> {
    let mut k = vec![0u8; 4];
    put16(&mut k, 0, 0x30);
    put16(&mut k, 2, kind);
    k.extend(utf16le(name));
    k
}

fn dir_value(id: u64) -> Vec<u8> {
    let mut v = vec![0u8; 72];
    put64(&mut v, 8, id);
    put64(&mut v, 16, 133_000_000_000_000_000);
    v
}

/// An attribute record: `(key, value, flags)`.
fn attribute(marker: u32, kind: u16, name: &str, value: Vec<u8>, flags: u16) -> Rec {
    let mut key = vec![0u8; 16];
    put32(&mut key, 8, marker);
    put16(&mut key, 12, kind);
    key.extend(utf16le(name));
    (key, value, flags)
}

fn resident(data: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 60];
    put32(&mut v, 12, 48);
    put64(&mut v, 32, data.len() as u64);
    v.extend_from_slice(data);
    v
}

/// The bytes of a stream node (from its header on) holding the runs
/// `(vcn, tag, logical, count)`.
fn stream_body(runs: &[(u64, u32, u64, u32)], flags: u8) -> Vec<u8> {
    let mut node = vec![0u8; 32];
    let mut offsets = Vec::new();
    for &(vcn, tag, logical, count) in runs {
        offsets.push(node.len() as u32);
        let mut r = vec![0u8; 24];
        put64(&mut r, 0, vcn);
        put32(&mut r, 8, tag);
        put64(&mut r, 12, logical);
        put32(&mut r, 20, count);
        node.extend_from_slice(&r);
    }
    let array = node.len();
    for o in &offsets {
        node.extend_from_slice(&o.to_le_bytes());
    }
    put32(&mut node, 16, array as u32);
    put32(&mut node, 20, offsets.len() as u32);
    node[13] = flags;
    node
}

/// A value embedding a node: the offset of the node header first.
fn embed(node: Vec<u8>) -> Vec<u8> {
    let mut v = vec![0u8; 168];
    put32(&mut v, 0, 168);
    put16(&mut v, 4, 40);
    v.extend(node);
    v
}

/// A stream node with the runs `(vcn, logical, count)`.
fn runs_node(runs: &[(u64, u64, u32)]) -> Vec<u8> {
    let tagged: Vec<_> = runs.iter().map(|&(v, l, c)| (v, 0x50, l, c)).collect();
    embed(stream_body(&tagged, 0x0E))
}

/// A page of stream records (table `table`).
fn stream_page(first: u64, table: u64, runs: &[(u64, u32, u64, u32)]) -> Vec<u8> {
    let mut p = vec![0u8; PAGE];
    p[..4].copy_from_slice(b"MSB+");
    for i in 0..4 {
        put64(&mut p, 32 + i * 8, first + i as u64);
    }
    put64(&mut p, 72, table);
    put32(&mut p, 80, 8);
    let node = stream_body(runs, 0x0C);
    p[88..88 + node.len()].copy_from_slice(&node);
    p
}

/// A run list that branches: the embedded node points to the page at `first`.
fn branching_runs(first: u64) -> Vec<u8> {
    let mut node = layout(
        &[(
            vec![0u8; 16],
            {
                let mut r = vec![0u8; 48];
                for i in 0..4 {
                    put64(&mut r, i * 8, first + i as u64);
                }
                r
            },
            0,
        )],
        0x0F,
        1,
    );
    node[13] = 0x0F;
    embed(node)
}

/// A file entry's value: the 128-byte header data, then the attribute node.
fn file_value(size: u64, allocated: u64, id: u64, attributes: &[Rec]) -> Vec<u8> {
    let mut v = vec![0u8; 168];
    put32(&mut v, 0, 168);
    put16(&mut v, 4, 40);
    put64(&mut v, 40, 133_000_000_000_000_000); // created
    put32(&mut v, 40 + 32, 0x20);
    put64(&mut v, 40 + 40, id);
    put64(&mut v, 40 + 48, size);
    put64(&mut v, 40 + 56, allocated);
    v.extend(layout(attributes, 2, 0));
    v
}

const FILE_CLUSTER: u64 = 60;
const BIG: &[u8] = b"data held in a cluster of the volume, longer than the resident one";

/// A volume: header, superblock (30), checkpoint (34), objects (38),
/// volume (42), root (46), "Docs" (50), a file's cluster (60).
fn volume() -> Vec<u8> {
    let mut img = vec![0u8; 96 * C];
    img[3..7].copy_from_slice(b"ReFS");
    img[16..20].copy_from_slice(b"FSRS");
    put64(&mut img, 24, 96 * 8);
    put32(&mut img, 32, 512);
    put32(&mut img, 36, 8);
    img[40] = 3;
    img[41] = 14;
    put64(&mut img, 56, 0xABCD);

    let mut superblock = vec![0u8; PAGE];
    superblock[..4].copy_from_slice(b"SUPB");
    put64(&mut superblock, 32, 30);
    put32(&mut superblock, 80 + 32, 192);
    put32(&mut superblock, 80 + 36, 1);
    put64(&mut superblock, 192, 34);

    let mut checkpoint = vec![0u8; PAGE];
    checkpoint[..4].copy_from_slice(b"CHKP");
    put64(&mut checkpoint, 32, 34);
    put64(&mut checkpoint, 96, 7);
    put32(&mut checkpoint, 144, 1);
    put32(&mut checkpoint, 148, 300);
    for i in 0..4 {
        put64(&mut checkpoint, 300 + i * 8, 38 + i as u64);
    }

    let objects = page(
        38,
        TABLE_OBJECTS,
        &[
            (object_key(VOLUME_OBJECT), object_value(42), 0),
            (object_key(ROOT_DIRECTORY), object_value(46), 0),
            (object_key(0x701), object_value(50), 0),
            (object_key(0x702), object_value(54), 0),
        ],
        false,
    );
    let mut name_key = vec![0u8; 8];
    put64(&mut name_key, 0, VOLUME_NAME_KEY);
    let volume_info = page(42, 0, &[(name_key, utf16le("Evidence"), 0)], false);

    let small = file_value(
        5,
        5,
        0x100,
        &[attribute(
            ATTR_RESIDENT,
            ATTR_DATA,
            "",
            resident(b"hello"),
            0,
        )],
    );
    let big = file_value(
        BIG.len() as u64,
        C as u64,
        0x101,
        &[
            attribute(ATTR_NONRESIDENT, ATTR_DATA, "", vec![0u8; 40], 0),
            attribute(
                ATTR_NONRESIDENT,
                ATTR_DATA,
                "",
                runs_node(&[(FILE_CLUSTER, 0, 1)]),
                1,
            ),
            attribute(
                ATTR_RESIDENT,
                ATTR_NAMED_DATA,
                "Zone",
                resident(b"[Zone]"),
                0,
            ),
        ],
    );
    // A hard link: the entry names file 0x200, whose record is in the root;
    // a file whose run list branches into a page, with a hole in it.
    let mut link_value = dir_value(0x600);
    put64(&mut link_value, 0, 0x200);
    put32(&mut link_value, 64, 0x20);
    let mut file_key = vec![0u8; 24];
    put32(&mut file_key, 0, FILE_RECORD);
    put64(&mut file_key, 8, 0x200);
    put64(&mut file_key, 16, ROOT_DIRECTORY);
    let linked = file_value(
        6,
        6,
        0x200,
        &[attribute(
            ATTR_RESIDENT,
            ATTR_DATA,
            "",
            resident(b"linked"),
            0,
        )],
    );
    let sparse = file_value(
        2 * C as u64,
        2 * C as u64,
        0x300,
        &[attribute(
            ATTR_NONRESIDENT,
            ATTR_DATA,
            "",
            branching_runs(66),
            1,
        )],
    );
    let root = page(
        46,
        ROOT_DIRECTORY,
        &[
            (entry_key(2, "Big"), dir_value(0x702), 0),
            (entry_key(2, "Linked.TXT"), link_value, 0),
            (file_key, linked, 0),
            (entry_key(1, "sparse.bin"), sparse, 0),
            (entry_key(2, "Docs"), dir_value(0x701), 0),
            (entry_key(1, "big.bin"), big, 0),
            (entry_key(1, "Hello.TXT"), small.clone(), 0),
        ],
        false,
    );
    let docs = page(
        50,
        0,
        &[(entry_key(1, "inner.txt"), small.clone(), 0)],
        false,
    );
    // A directory of two levels: the branch's keys are the largest below.
    let branch_ref = |first: u64| {
        let mut r = vec![0u8; 48];
        for i in 0..4 {
            put64(&mut r, i * 8, first + i as u64);
        }
        r
    };
    let big_dir = page(
        54,
        0x702,
        &[
            (entry_key(1, "Charlie.txt"), branch_ref(58), 0),
            (Vec::new(), branch_ref(62), 2),
        ],
        true,
    );
    let leaf_a = page(
        58,
        0x702,
        &[
            (entry_key(1, "alpha.txt"), small.clone(), 0),
            (entry_key(1, "charlie.txt"), small.clone(), 0),
        ],
        false,
    );
    let leaf_b = page(
        62,
        0x702,
        &[
            (entry_key(1, "delta.txt"), small.clone(), 0),
            (entry_key(1, "zulu.txt"), small, 0),
        ],
        false,
    );
    let runs_page = stream_page(66, 0x703, &[(0, 0x60, 0, 1), (FILE_CLUSTER, 0x50, 1, 1)]);

    for (cluster, bytes) in [
        (30, superblock),
        (34, checkpoint),
        (38, objects),
        (42, volume_info),
        (46, root),
        (50, docs),
        (54, big_dir),
        (58, leaf_a),
        (62, leaf_b),
        (66, runs_page),
    ] {
        img[cluster * C..cluster * C + bytes.len()].copy_from_slice(&bytes);
    }
    img[FILE_CLUSTER as usize * C..FILE_CLUSTER as usize * C + BIG.len()].copy_from_slice(BIG);
    img
}

fn mount(bytes: Vec<u8>) -> Result<ReFs, ForensicsError> {
    ReFs::open(Arc::new(BytesSource::new(bytes)))
}

fn read_all(source: &dyn DataSource) -> Vec<u8> {
    let mut out = vec![0u8; source.len() as usize];
    let mut done = 0;
    while done < out.len() {
        let n = source.read_at(done as u64, &mut out[done..]).unwrap();
        assert!(n > 0);
        done += n;
    }
    out
}

#[test]
fn a_volume_is_recognized_and_described() {
    let img = volume();
    assert!(probe_signature(&BytesSource::new(img.clone()), 0));
    assert!(!probe_signature(&BytesSource::new(vec![0; 4096]), 0));
    let fs = mount(img).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "ReFS 3.14");
    assert_eq!(info.label.as_deref(), Some("Evidence"));
    assert_eq!(info.total_bytes, 96 * 4096);
}

#[test]
fn a_partition_holding_one_is_named_refs() {
    // No boot signature at 510: only the header's own names tell.
    let source = BytesSource::new(volume());
    let info = crate::partition::detect_filesystem(&source, 0).unwrap();
    assert_eq!(info.filesystem, "ReFS");
    let mounted = crate::filesystem::FileSystemRegistry::default()
        .mount(Arc::new(BytesSource::new(volume())))
        .unwrap()
        .unwrap();
    assert_eq!(mounted.read_dir("/").unwrap().len(), 7);
}

#[test]
fn the_root_lists_its_entries() {
    let fs = mount(volume()).unwrap();
    let names: Vec<(String, bool, u64)> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.is_dir, e.logical_size))
        .collect();
    assert_eq!(
        names,
        [
            ("Big".to_string(), true, 0),
            ("Docs".to_string(), true, 0),
            ("big.bin".to_string(), false, BIG.len() as u64),
            ("Hello.TXT".to_string(), false, 5),
            ("Linked.TXT".to_string(), false, 6),
            ("sparse.bin".to_string(), false, 2 * C as u64),
            ("Boot sector".to_string(), false, 512),
        ]
    );
    let docs = fs.read_dir("/docs").unwrap();
    assert_eq!(docs[0].name, "inner.txt");
    assert!(fs.read_dir("/Hello.TXT").is_err());
}

#[test]
fn a_hard_link_takes_its_size_and_data_from_the_file_record() {
    let fs = mount(volume()).unwrap();
    assert_eq!(
        read_all(fs.open_file("/linked.txt").unwrap().as_ref()),
        b"linked"
    );
    let listing = fs.read_dir("/").unwrap();
    let linked = listing.iter().find(|e| e.name == "Linked.TXT").unwrap();
    // The address tells the name apart (two names of one file must not share it).
    assert!(
        linked.address.matches(':').count() == 3,
        "{}",
        linked.address
    );
    assert_eq!(
        read_all(fs.open_entry("/x", Some(&linked.address)).unwrap().as_ref()),
        b"linked"
    );
}

#[test]
fn a_run_list_that_branches_and_a_sparse_run_read_back() {
    let fs = mount(volume()).unwrap();
    let bytes = read_all(fs.open_file("/sparse.bin").unwrap().as_ref());
    assert_eq!(bytes.len(), 2 * C);
    assert!(
        bytes[..C].iter().all(|&b| b == 0),
        "the hole reads as zeros"
    );
    assert_eq!(&bytes[C..C + BIG.len()], BIG);
}

#[test]
fn names_are_found_by_descending_a_two_level_directory() {
    let fs = mount(volume()).unwrap();
    for name in ["alpha.txt", "CHARLIE.txt", "delta.txt", "Zulu.TXT"] {
        assert!(fs.open_file(&format!("/Big/{name}")).is_ok(), "{name}");
    }
    assert!(fs.open_file("/Big/missing.txt").is_err());
    let listing = fs.read_dir("/Big").unwrap();
    assert_eq!(listing.len(), 4);
    // Found by address too, in the second leaf.
    let zulu = listing.iter().find(|e| e.name == "zulu.txt").unwrap();
    assert_eq!(
        read_all(fs.open_entry("/x", Some(&zulu.address)).unwrap().as_ref()),
        b"hello"
    );
}

#[test]
fn the_boot_sector_is_a_file_of_the_root() {
    let fs = mount(volume()).unwrap();
    let boot = fs.open_file("/Boot sector").unwrap();
    assert_eq!(boot.len(), 512);
    assert_eq!(&read_all(boot.as_ref())[3..7], b"ReFS");
}

#[test]
fn files_read_resident_and_from_clusters() {
    let fs = mount(volume()).unwrap();
    assert_eq!(
        read_all(fs.open_file("/hello.txt").unwrap().as_ref()),
        b"hello"
    );
    assert_eq!(read_all(fs.open_file("/big.bin").unwrap().as_ref()), BIG);
    // By address, whatever the path says.
    let listing = fs.read_dir("/").unwrap();
    let big = listing.iter().find(|e| e.name == "big.bin").unwrap();
    assert_eq!(
        read_all(
            fs.open_entry("/elsewhere", Some(&big.address))
                .unwrap()
                .as_ref()
        ),
        BIG
    );
    assert!(fs.open_file("/missing").is_err());
}

#[test]
fn a_named_stream_is_a_child() {
    let fs = mount(volume()).unwrap();
    let listing = fs.read_dir("/").unwrap();
    let big = listing.iter().find(|e| e.name == "big.bin").unwrap();
    assert_eq!(big.children.as_ref().map(|c| c.count), Some(Some(1)));
    let streams = fs.open_container(&big.address).unwrap().unwrap();
    let elements = streams.read_dir("/").unwrap();
    assert_eq!(elements[0].name, ":Zone");
    assert_eq!(
        read_all(streams.open_file("/:Zone").unwrap().as_ref()),
        b"[Zone]"
    );
}

#[test]
fn a_directory_opens_as_its_pages() {
    let fs = mount(volume()).unwrap();
    let raw = fs.open_file("/Docs").unwrap();
    assert_eq!(raw.len(), PAGE as u64);
    assert_eq!(&read_all(raw.as_ref())[..4], b"MSB+");
}

#[test]
fn unsupported_volumes_are_refused_not_misread() {
    let mut v1 = volume();
    v1[40] = 1;
    assert!(mount(v1).is_err());
    let mut big_cluster = volume();
    put32(&mut big_cluster, 36, 128);
    assert!(mount(big_cluster).is_err());
}

#[test]
fn a_run_list_with_holes_and_a_short_tail_reads_zeros() {
    let fs = mount(volume()).unwrap();
    let runs = [Run {
        vcn: FILE_CLUSTER,
        logical: 1,
        count: 1,
        hole: false,
    }];
    let bytes = fs.byte_runs(&runs, 3 * C as u64).unwrap();
    assert_eq!(
        bytes,
        [
            (RUN_HOLE, C as u64),
            (FILE_CLUSTER * CLUSTER, C as u64),
            (RUN_HOLE, C as u64)
        ]
    );
    let overlap = [
        Run {
            vcn: 1,
            logical: 0,
            count: 2,
            hole: false,
        },
        Run {
            vcn: 5,
            logical: 1,
            count: 1,
            hole: false,
        },
    ];
    assert!(fs.byte_runs(&overlap, 3 * C as u64).is_err());
}

#[test]
fn damaged_volumes_never_panic() {
    let good = volume();
    for cut in (0..good.len()).step_by(997) {
        if let Ok(fs) = mount(good[..cut].to_vec()) {
            let _ = fs.read_dir("/");
        }
    }
    for seed in 0..400usize {
        let mut bad = good.clone();
        // A few bytes of every metadata cluster, differently each time.
        for cluster in [0usize, 30, 34, 38, 42, 46, 50] {
            for k in 0..3 {
                let at = cluster * C + (seed * 31 + k * 977) % C;
                bad[at] ^= (seed as u8).wrapping_mul(7).wrapping_add(1);
            }
        }
        if let Ok(fs) = mount(bad) {
            for path in ["/", "/Docs", "/big.bin", "/hello.txt"] {
                let _ = fs.read_dir(path);
                if let Ok(f) = fs.open_file(path) {
                    let mut buf = vec![0u8; 256];
                    let _ = f.read_at(0, &mut buf);
                }
            }
            let _ = fs.info();
        }
    }
}

/// A real volume: `FORENSICS_REFS_IMG=<image> FORENSICS_REFS_OFFSET=<partition
/// byte offset>`.
#[test]
#[ignore]
fn real_refs_volume() {
    let (Ok(path), Ok(offset)) = (
        std::env::var("FORENSICS_REFS_IMG"),
        std::env::var("FORENSICS_REFS_OFFSET"),
    ) else {
        return;
    };
    let disk: Arc<dyn DataSource> = Arc::from(
        crate::datasource::vdisk::open(std::path::Path::new(&path))
            .unwrap()
            .unwrap(),
    );
    let offset: u64 = offset.parse().unwrap();
    // The recovery scans find it too, with its size.
    let found = crate::partition::recovery::quick_found(disk.as_ref());
    println!("quick scan: {found:?}");
    assert!(found
        .iter()
        .any(|f| f.start == offset && f.filesystem == "ReFS" && f.size.is_some()));
    // The deep scan meets the header and its copy at the end: one volume.
    let deep = crate::partition::recovery::deep_scan(
        disk.as_ref(),
        &|| false,
        &mut |_, _| {},
        &mut |_| {},
    )
    .unwrap();
    println!("deep scan: {deep:?}");
    assert_eq!(deep.len(), 1);
    assert_eq!(deep[0].start, offset);
    let volume: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&disk),
            offset,
            disk.len() - offset,
            "refs".into(),
        ));
    let fs = ReFs::open(volume).unwrap();
    let info = fs.info().unwrap();
    println!("{} {:?} {}", info.fs_type, info.label, info.total_bytes);
    let mut stack = vec!["/".to_string()];
    let (mut files, mut dirs, mut bytes) = (0u64, 0u64, 0u64);
    let mut visited = std::collections::HashSet::new();
    while let Some(dir) = stack.pop() {
        for e in fs.read_dir(&dir).unwrap() {
            let path = super::super::join_path(&dir, &e.name);
            if e.is_dir {
                if visited.insert(e.address.clone()) {
                    dirs += 1;
                    stack.push(path);
                }
            } else {
                files += 1;
                let src = fs.open_entry(&path, Some(&e.address)).unwrap();
                let mut h = [0u8; 8];
                let _ = src.read_at(0, &mut h);
                bytes += src.len();
            }
        }
    }
    println!("{files} files, {dirs} directories, {bytes} bytes");
    // The inventory (what the application builds the case's tree from) walks
    // it through the registry's wrapper, loops and links included.
    {
        use crate::inventory::{inventory_volume, InventorySink};
        struct Count(u64, u64);
        impl InventorySink for Count {
            fn write_dir(
                &mut self,
                _: Option<i64>,
                files: &[crate::case::file_refs::NewFile],
            ) -> Result<Vec<i64>, String> {
                self.0 += files.iter().filter(|f| !f.is_dir).count() as u64;
                self.1 += files.iter().filter(|f| f.is_dir).count() as u64;
                Ok((0..files.len() as i64).collect())
            }
        }
        let mounted = crate::filesystem::FileSystemRegistry::default()
            .mount(Arc::new(
                crate::datasource::partition_view::PartitionViewSource::new(
                    Arc::clone(&disk),
                    offset,
                    disk.len() - offset,
                    "refs".into(),
                ),
            ))
            .unwrap()
            .unwrap();
        let mut count = Count(0, 0);
        inventory_volume(
            mounted.as_ref(),
            &mut count,
            &crate::job::CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        println!("inventory: {} files, {} directories", count.0, count.1);
    }
    // `FORENSICS_REFS_OUT=<dir>`: two files copied out to check with other tools.
    if let Ok(out) = std::env::var("FORENSICS_REFS_OUT") {
        for path in [
            "/Clé_USB/Forensics-windows-x86_64.zip",
            "/Dell-Airplane-Mode-Switch-Driver_RN8CN_WIN_1.4.4_A01_03.EXE",
        ] {
            let src = fs.open_file(path).unwrap();
            let name = path.rsplit('/').next().unwrap();
            std::fs::write(
                std::path::Path::new(&out).join(name),
                read_all(src.as_ref()),
            )
            .unwrap();
        }
    }
    assert!(files > 0);
}

/// A volume and the manifest (`path|size|SHA-256`, one per line, a stream as
/// `path:stream`) made by `~/.win-build-scripts/refs-fill.ps1` in Windows:
/// `FORENSICS_REFS_IMG=<vhdx> FORENSICS_REFS_MANIFEST=<file>`.
#[test]
#[ignore]
fn real_refs_manifest() {
    use sha2::{Digest, Sha256};
    let (Ok(path), Ok(manifest)) = (
        std::env::var("FORENSICS_REFS_IMG"),
        std::env::var("FORENSICS_REFS_MANIFEST"),
    ) else {
        return;
    };
    let disk: Arc<dyn DataSource> = Arc::from(
        crate::datasource::vdisk::open(std::path::Path::new(&path))
            .unwrap()
            .unwrap(),
    );
    let found = crate::partition::recovery::quick_found(disk.as_ref());
    let start = found.iter().find(|f| f.filesystem == "ReFS").unwrap().start;
    let volume: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&disk),
            start,
            disk.len() - start,
            "refs".into(),
        ));
    let fs = ReFs::open(volume).unwrap();
    let text = std::fs::read_to_string(manifest).unwrap();
    let (mut ok, mut bad) = (0, 0);
    for line in text.trim_start_matches('\u{feff}').lines() {
        let mut parts = line.rsplitn(3, '|');
        let (Some(sha), Some(size), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (file, stream) = match name.rsplit_once(':') {
            Some((f, s)) => (f, Some(s)),
            None => (name, None),
        };
        let path = format!("/{}", file.trim_start_matches('/'));
        let read = || -> Result<Vec<u8>, ForensicsError> {
            let source = match stream {
                None => fs.open_file(&path)?,
                Some(stream) => {
                    let parent =
                        path.rsplit_once('/')
                            .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
                    let leaf = path.rsplit('/').next().unwrap();
                    let entry = fs
                        .read_dir(parent)?
                        .into_iter()
                        .find(|e| e.name == leaf)
                        .ok_or_else(|| fs_err("no host"))?;
                    let container = fs
                        .open_container(&entry.address)?
                        .ok_or_else(|| fs_err("no streams"))?;
                    container.open_file(&format!("/:{stream}"))?
                }
            };
            Ok(read_all(source.as_ref()))
        };
        match read() {
            Ok(bytes) => {
                let digest: String = Sha256::digest(&bytes)
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                // A symbolic link has no data of its own: the manifest hashed its target.
                if bytes.len().to_string() == size
                    && (digest.eq_ignore_ascii_case(sha) || bytes.is_empty())
                {
                    ok += 1;
                } else {
                    bad += 1;
                    println!("MISMATCH {name}: {} bytes (manifest {size})", bytes.len());
                }
            }
            Err(e) => {
                bad += 1;
                println!("ERROR {name}: {e}");
            }
        }
    }
    println!("manifest: {ok} identical, {bad} not");
    assert_eq!(bad, 0);
}

/// The deleted file, the reparse points and the boot sector of the volume made
/// by `refs-fill.ps1`.
#[test]
#[ignore]
fn real_refs_extras() {
    let path = std::env::var("FORENSICS_REFS_IMG").unwrap();
    let disk: Arc<dyn DataSource> = Arc::from(
        crate::datasource::vdisk::open(std::path::Path::new(&path))
            .unwrap()
            .unwrap(),
    );
    let found = crate::partition::recovery::quick_found(disk.as_ref());
    let start = found.iter().find(|f| f.filesystem == "ReFS").unwrap().start;
    let volume: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&disk),
            start,
            disk.len() - start,
            "refs".into(),
        ));
    let fs = ReFs::open(volume).unwrap();
    for p in ["/names/symlink.txt", "/names/junction", "/names/host.txt"] {
        println!(
            "{p}: {:?}",
            fs.extra_metadata(p, None)
                .unwrap_or_default()
                .iter()
                .map(|f| format!("{}={}", f.label, f.value))
                .collect::<Vec<_>>()
        );
    }
    let boot = fs.open_file("/Boot sector").unwrap();
    println!(
        "boot sector {} bytes {:?}",
        boot.len(),
        String::from_utf8_lossy(&read_all(boot.as_ref())[3..7])
    );
}
