use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::filesystem::FsPropertyValue as V;

const SECTOR: usize = 512;

/// Builds a synthetic FAT16 (or FAT12) volume in memory: BPB + one FAT +
/// fixed root directory + data area. Cluster size = 1 sector. The caller
/// stamps directory entries and cluster contents by hand.
struct FatImage {
    bytes: Vec<u8>,
    kind: FatKind,
    fat_start: usize,
    root_start: usize,
    data_start: usize, // byte offset of cluster 2
    cluster_bytes: usize,
}

impl FatImage {
    fn new(kind: FatKind, cluster_count: u32) -> FatImage {
        assert!(kind != FatKind::Fat32, "use new_fat32 for FAT32");
        let bps = SECTOR;
        let spc = 1usize;
        let reserved = 1usize;
        let num_fats = 1usize;
        let root_entries = 32usize;
        let root_sectors = root_entries * 32 / bps; // = 2
        let fat_bytes_needed = match kind {
            FatKind::Fat12 => ((cluster_count as usize + 2) * 3).div_ceil(2),
            FatKind::Fat16 => (cluster_count as usize + 2) * 2,
            FatKind::Fat32 => unreachable!(),
        };
        let fat_sectors = fat_bytes_needed.div_ceil(bps);
        let first_data_sector = reserved + num_fats * fat_sectors + root_sectors;
        let total_sectors = first_data_sector + cluster_count as usize * spc;

        let mut bytes = vec![0u8; total_sectors * bps];
        // BPB
        bytes[3..11].copy_from_slice(b"MSDOS5.0");
        bytes[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        bytes[13] = spc as u8;
        bytes[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        bytes[16] = num_fats as u8;
        bytes[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
        if total_sectors < 0x10000 {
            bytes[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
        } else {
            bytes[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes());
        }
        bytes[21] = 0xF8;
        bytes[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
        bytes[0x2B..0x2B + 11].copy_from_slice(b"TESTVOL    ");
        bytes[510] = 0x55;
        bytes[511] = 0xAA;

        let fat_start = reserved * bps;
        let root_start = (reserved + num_fats * fat_sectors) * bps;
        FatImage {
            bytes,
            kind,
            fat_start,
            root_start,
            data_start: first_data_sector * bps,
            cluster_bytes: spc * bps,
        }
    }

    fn new_fat32(cluster_count: u32, root_cluster: u32) -> FatImage {
        let bps = SECTOR;
        let spc = 1usize;
        let reserved = 32usize;
        let num_fats = 1usize;
        let fat_bytes_needed = (cluster_count as usize + 2) * 4;
        let fat_sectors = fat_bytes_needed.div_ceil(bps);
        let first_data_sector = reserved + num_fats * fat_sectors;
        let total_sectors = first_data_sector + cluster_count as usize;

        let mut bytes = vec![0u8; total_sectors * bps];
        bytes[3..11].copy_from_slice(b"MSDOS5.0");
        bytes[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        bytes[13] = spc as u8;
        bytes[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        bytes[16] = num_fats as u8;
        bytes[17..19].copy_from_slice(&0u16.to_le_bytes());
        bytes[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes());
        bytes[21] = 0xF8;
        bytes[36..40].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
        bytes[44..48].copy_from_slice(&root_cluster.to_le_bytes());
        bytes[0x47..0x47 + 11].copy_from_slice(b"FAT32VOL   ");
        bytes[510] = 0x55;
        bytes[511] = 0xAA;

        FatImage {
            bytes,
            kind: FatKind::Fat32,
            fat_start: reserved * bps,
            root_start: 0, // FAT32: root is a cluster chain
            data_start: first_data_sector * bps,
            cluster_bytes: spc * bps,
        }
    }

    /// Sets FAT entry `cluster` → `value`.
    fn set_fat(&mut self, cluster: u32, value: u32) {
        match self.kind {
            FatKind::Fat12 => {
                let off = self.fat_start + (cluster as usize + cluster as usize / 2);
                let mut raw = u16::from_le_bytes([self.bytes[off], self.bytes[off + 1]]);
                if cluster & 1 == 0 {
                    raw = (raw & 0xF000) | (value as u16 & 0x0FFF);
                } else {
                    raw = (raw & 0x000F) | ((value as u16 & 0x0FFF) << 4);
                }
                self.bytes[off..off + 2].copy_from_slice(&raw.to_le_bytes());
            }
            FatKind::Fat16 => {
                let off = self.fat_start + cluster as usize * 2;
                self.bytes[off..off + 2].copy_from_slice(&(value as u16).to_le_bytes());
            }
            FatKind::Fat32 => {
                let off = self.fat_start + cluster as usize * 4;
                self.bytes[off..off + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
    }

    /// Marks a single-cluster chain as end-of-chain.
    fn eoc(&mut self, cluster: u32) {
        self.set_fat(cluster, self.kind.eoc() | 0x7);
    }

    fn cluster_off(&self, cluster: u32) -> usize {
        self.data_start + (cluster as usize - 2) * self.cluster_bytes
    }

    fn write_cluster(&mut self, cluster: u32, data: &[u8]) {
        let off = self.cluster_off(cluster);
        self.bytes[off..off + data.len()].copy_from_slice(data);
    }

    /// Writes a 32-byte short-name directory entry at byte `at`.
    fn short_entry(
        &mut self,
        at: usize,
        name8_3: &[u8; 11],
        attr: u8,
        first_cluster: u32,
        size: u32,
        deleted: bool,
    ) {
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(name8_3);
        if deleted {
            e[0] = 0xE5;
        }
        e[11] = attr;
        e[16..18].copy_from_slice(&mk_date(2021, 6, 15).to_le_bytes());
        e[14..16].copy_from_slice(&mk_time(10, 30, 0).to_le_bytes());
        e[24..26].copy_from_slice(&mk_date(2021, 6, 15).to_le_bytes());
        e[22..24].copy_from_slice(&mk_time(10, 30, 0).to_le_bytes());
        e[18..20].copy_from_slice(&mk_date(2021, 6, 16).to_le_bytes());
        e[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        self.bytes[at..at + 32].copy_from_slice(&e);
    }

    /// Pokes `DIR_NTRes` (offset 12) and `DIR_CrtTimeTenth` (offset 13) on
    /// an already-written short entry -- a separate step rather than new
    /// `short_entry` parameters, since every other call site has no
    /// opinion on either and would otherwise need updating too.
    fn set_nt_res_and_tenth(&mut self, at: usize, nt_res: u8, tenth: u8) {
        self.bytes[at + 12] = nt_res;
        self.bytes[at + 13] = tenth;
    }

    /// Writes an LFN entry (one 13-char chunk).
    fn lfn_entry(&mut self, at: usize, seq: u8, chksum: u8, chunk: &[u16; 13]) {
        let mut e = [0u8; 32];
        e[0] = seq;
        e[11] = 0x0F;
        e[13] = chksum;
        for (i, pos) in [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
            .into_iter()
            .enumerate()
        {
            e[pos..pos + 2].copy_from_slice(&chunk[i].to_le_bytes());
        }
        self.bytes[at..at + 32].copy_from_slice(&e);
    }

    fn source(&self) -> (tempfile::TempDir, Arc<dyn DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fat.img");
        std::fs::write(&path, &self.bytes).unwrap();
        (dir, Arc::new(FileDataSource::open(&path).unwrap()))
    }
}

fn mk_date(y: u16, m: u16, d: u16) -> u16 {
    ((y - 1980) << 9) | (m << 5) | d
}
fn mk_time(h: u16, min: u16, s: u16) -> u16 {
    (h << 11) | (min << 5) | (s / 2)
}

fn lfn_short_checksum(name8_3: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &c in name8_3 {
        sum = sum.rotate_right(1).wrapping_add(c);
    }
    sum
}

// --- detection ----------------------------------------------------------

#[test]
fn detects_fat12_fat16_fat32_by_cluster_count() {
    let (_d, s12) = FatImage::new(FatKind::Fat12, 100).source();
    assert_eq!(Geometry::parse(s12.as_ref()).unwrap().kind, FatKind::Fat12);

    let (_d, s16) = FatImage::new(FatKind::Fat16, 5000).source();
    assert_eq!(Geometry::parse(s16.as_ref()).unwrap().kind, FatKind::Fat16);

    let (_d, s32) = FatImage::new_fat32(70_000, 2).source();
    assert_eq!(Geometry::parse(s32.as_ref()).unwrap().kind, FatKind::Fat32);

    let (_d, garbage) = {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        std::fs::write(&p, vec![0u8; 4096]).unwrap();
        (
            dir,
            Arc::new(FileDataSource::open(&p).unwrap()) as Arc<dyn DataSource>,
        )
    };
    assert!(!FatParser.detect(garbage.as_ref()));
}

// --- a realistic FAT16 volume -----------------------------------------

/// Root: SUB/ (dir), HELLO.TXT (1 cluster), BIG.BIN (2 non-contiguous
/// clusters), a deleted GONE.TXT, and an LFN "Rapport final.txt".
/// SUB/: NESTED.TXT.
fn populated_fat16() -> FatImage {
    let mut img = FatImage::new(FatKind::Fat16, 5000);

    // cluster 2: SUB directory contents
    // cluster 3: HELLO.TXT
    // clusters 4 + 6: BIG.BIN (fragmented, 4 -> 6)
    // cluster 5: GONE.TXT (deleted, contiguous)
    // cluster 7: LFN file "Rapport final.txt"
    img.eoc(2);
    img.eoc(3);
    img.set_fat(4, 6);
    img.eoc(6);
    img.eoc(5);
    img.eoc(7);

    let hello = b"hello world\n";
    img.write_cluster(3, hello);

    let mut big = vec![0u8; 700];
    for (i, b) in big.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    img.write_cluster(4, &big[..512]);
    img.write_cluster(6, &big[512..]);

    img.write_cluster(5, b"deleted content");
    img.write_cluster(7, b"rapport");

    // SUB directory: "." ".." and NESTED.TXT
    let sub_off = img.cluster_off(2);
    img.short_entry(sub_off, b".          ", 0x10, 2, 0, false);
    img.short_entry(sub_off + 32, b"..         ", 0x10, 0, 0, false);
    img.short_entry(sub_off + 64, b"NESTED  TXT", 0x20, 0, 0, false);

    // root directory entries
    let r = img.root_start;
    img.short_entry(r, b"SUB        ", 0x10, 2, 0, false);
    img.short_entry(r + 32, b"HELLO   TXT", 0x20, 3, hello.len() as u32, false);
    img.short_entry(r + 64, b"BIG     BIN", 0x20, 4, big.len() as u32, false);
    img.short_entry(r + 96, b"GONE    TXT", 0x20, 5, 15, true);
    // LFN: "Rapport final.txt" -> one chunk is enough (17 chars <= 13? no, 2 chunks)
    let long = "Rapport final.txt";
    let units: Vec<u16> = long.encode_utf16().collect();
    let short = b"RAPPOR~1TXT";
    let cs = lfn_short_checksum(short);
    // chunk 2 (chars 13..) then chunk 1 (chars 0..13) — on disk LFN is stored last-first
    let mut c2 = [0xFFFFu16; 13];
    c2[0] = units[13];
    c2[1] = units[14];
    c2[2] = units[15];
    c2[3] = units[16];
    c2[4] = 0x0000;
    let mut c1 = [0u16; 13];
    c1[..13].copy_from_slice(&units[..13]);
    img.lfn_entry(r + 128, 0x42, cs, &c2); // seq 2, last
    img.lfn_entry(r + 160, 0x01, cs, &c1); // seq 1
    img.short_entry(r + 192, short, 0x20, 7, 7, false);

    img
}

#[test]
fn lists_the_root_directory() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();
    let entries = fs.read_dir("/").unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"SUB"));
    assert!(names.contains(&"HELLO.TXT"));
    assert!(names.contains(&"BIG.BIN"));
    assert!(
        names.contains(&"Rapport final.txt"),
        "LFN reassembled: {names:?}"
    );
    // directories sort first
    assert_eq!(entries[0].name, "SUB");
    assert!(entries[0].is_dir);

    let gone = entries.iter().find(|e| e.name.starts_with('_')).unwrap();
    assert!(gone.deleted);
    assert_eq!(gone.name, "_ONE.TXT");
}

#[test]
fn metadata_tab_exposes_short_name_case_and_subsecond_creation() {
    let mut img = populated_fat16();
    // HELLO.TXT (root offset +32): NTRes 0x08 = base name stored lowercase
    // (the "hello" a tool would write instead of a full LFN just to avoid
    // shouting the name), CrtTimeTenth 37 = +370ms on top of 10:30:00.
    img.set_nt_res_and_tenth(img.root_start + 32, 0x08, 37);
    let (_d, s) = img.source();
    let fs = FatParser.mount(s).unwrap();
    let entries = fs.read_dir("/").unwrap();

    let hello = entries.iter().find(|e| e.name == "HELLO.TXT").unwrap();
    let field = |label: &str| {
        hello
            .filesystem_metadata
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.clone())
    };
    assert_eq!(field("Short name (8.3)").as_deref(), Some("HELLO.TXT"));
    assert_eq!(
        field("Short name case (NTRes)").as_deref(),
        Some("base name stored lowercase")
    );
    assert_eq!(
        field("Created, sub-second remainder").as_deref(),
        Some("+370 ms")
    );

    // Rapport final.txt: a real LFN entry, so its short name (the on-disk
    // 8.3 fallback, distinct from the reassembled long name) must still
    // show up as its own row.
    let long = entries
        .iter()
        .find(|e| e.name == "Rapport final.txt")
        .unwrap();
    assert_eq!(
        long.filesystem_metadata
            .iter()
            .find(|f| f.label == "Short name (8.3)")
            .map(|f| f.value.as_str()),
        Some("RAPPOR~1.TXT")
    );
}

#[test]
fn virtual_root_files_are_listed_openable_and_root_only() {
    let img = populated_fat16();
    let (_d, s) = img.source();
    let fs = FatParser.mount(s).unwrap();

    let root = fs.read_dir("/").unwrap();
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"Boot sector"), "{names:?}");
    assert!(names.contains(&"FAT 1"), "{names:?}");
    assert!(names.contains(&"Free space"), "{names:?}");
    // X-Ways groups these at the bottom of the listing -- once a virtual
    // entry starts, every entry after it must be virtual too.
    let first_virtual = root.iter().position(|e| e.virtual_file).unwrap();
    assert!(root[first_virtual..].iter().all(|e| e.virtual_file));
    assert!(root[..first_virtual].iter().all(|e| !e.virtual_file));

    // Not real directory entries -- absent from a subdirectory's listing.
    let sub = fs.read_dir("/SUB").unwrap();
    assert!(sub.iter().all(|e| !e.virtual_file));

    // "Boot sector" opens to the volume's first sector (the VBR).
    let boot = fs.open_file("/Boot sector").unwrap();
    assert_eq!(
        boot.read_range(0..boot.len()).unwrap(),
        img.bytes[0..boot.len() as usize].to_vec()
    );

    // "FAT 1" opens to the exact on-disk bytes of that FAT copy.
    let fat1 = fs.open_file("/FAT 1").unwrap();
    let expected = img.bytes[img.fat_start..img.fat_start + fat1.len() as usize].to_vec();
    assert_eq!(fat1.read_range(0..fat1.len()).unwrap(), expected);

    // "Free space" opens to the volume's free clusters concatenated --
    // cluster 8 is the fixture's first free one (2..=7 are all allocated,
    // `GONE.TXT`'s deleted cluster 5 included -- its own FAT chain was
    // never cleared) and was never written to, so it's still zeroed.
    let free = fs.open_file("/Free space").unwrap();
    assert_eq!(free.read_range(0..512).unwrap(), vec![0u8; 512]);
}

#[test]
fn descends_into_a_subdirectory() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();
    let sub = fs.read_dir("/SUB").unwrap();
    // `.`/`..` are shown here (unlike the root, which has neither) --
    // sorted first alongside any other directory, ahead of the file.
    let names: Vec<&str> = sub.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, [".", "..", "NESTED.TXT"]);
    assert!(sub[0].is_dir && sub[1].is_dir);
}

#[test]
fn reads_a_fragmented_file_byte_for_byte() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();

    let hello = fs.open_file("/HELLO.TXT").unwrap();
    assert_eq!(hello.read_range(0..hello.len()).unwrap(), b"hello world\n");

    let big = fs.open_file("/BIG.BIN").unwrap();
    assert_eq!(big.len(), 700);
    let got = big.read_range(0..700).unwrap();
    let expected: Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();
    assert_eq!(got, expected, "clusters 4 then 6 reassembled in order");

    // A short read at EOF, and a read straddling the cluster boundary.
    assert_eq!(big.read_range(500..520).unwrap(), expected[500..520]);
}

/// Regression: a regular file's cluster chain must never be truncated by
/// `MAX_DIR_BYTES` -- that cap exists only to bound a *directory* read
/// against a corrupt/looping chain. `entry_runs` used to call
/// `cluster_chain` with no way to opt out of it, so any file whose chain
/// happened to cross that byte count (16 MiB) silently lost everything
/// past it -- exactly what a user hit live on a 134 MB file (blank hex
/// rows past the 16 MiB mark).
#[test]
fn a_files_cluster_chain_is_never_capped_by_the_directory_guard() {
    let (_d, s) = populated_fat16().source();
    let geom = Geometry::parse(s.as_ref()).unwrap();
    let fs = FatFs {
        source: s,
        geom,
        fat_window: Mutex::new(None),
    };

    let big = fs.find_entry("/BIG.BIN", None).unwrap();
    assert!(!big.is_dir);

    // The cap mechanism itself still works when asked for...
    assert_eq!(
        fs.cluster_chain(big.first_cluster, Some(1)).unwrap().len(),
        1
    );
    // ...but `entry_runs` -- what `open_file` actually calls -- never asks
    // for it on a file, so both of BIG.BIN's non-contiguous clusters (4
    // then 6) come back regardless.
    let full = fs.cluster_chain(big.first_cluster, None).unwrap();
    assert_eq!(full.len(), 2);
    let runs = fs.entry_runs(&big, 0).unwrap();
    assert_eq!(runs.len(), 2, "a file's own runs must stay uncapped");
}

/// Wraps a source so every `read_at` stops after `cap` bytes -- exactly what
/// the `DataSource` contract permits and what an E01 or a device read does
/// in practice at an internal chunk boundary.
struct ShortReads {
    inner: Arc<dyn DataSource>,
    cap: usize,
}

impl DataSource for ShortReads {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.cap);
        self.inner.read_at(offset, &mut buf[..n])
    }
    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        self.inner.metadata()
    }
}

/// Regression: `FatFileSource::read_at` must stay on a run until the bytes
/// it still needs are past that run's end. Advancing on a short read used to
/// compute the next offset against the wrong run base -- an underflowing
/// subtraction (panic in debug) or, in release, silently reassembling the
/// file from the wrong bytes.
#[test]
fn a_short_read_from_the_parent_still_reassembles_byte_for_byte() {
    let (_d, s) = populated_fat16().source();
    let expected: Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();

    // Caps chosen to land mid-run, exactly on the run boundary, and to make
    // a single logical read take many parent reads.
    for cap in [1usize, 7, 100, 512, 513] {
        let choppy: Arc<dyn DataSource> = Arc::new(ShortReads {
            inner: Arc::clone(&s),
            cap,
        });
        let fs = FatParser.mount(choppy).unwrap();
        let big = fs.open_file("/BIG.BIN").unwrap();
        assert_eq!(
            big.read_range(0..700).unwrap(),
            expected,
            "fragmented file reassembled with parent reads capped at {cap}"
        );
        assert_eq!(
            big.read_range(500..520).unwrap(),
            expected[500..520],
            "cluster-straddling read with parent reads capped at {cap}"
        );
    }
}

#[test]
fn a_deleted_file_is_recovered_best_effort() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();
    let f = fs.open_file("/_ONE.TXT").unwrap();
    // Contiguous-from-first-cluster assumption; size 15.
    assert_eq!(f.len(), 15);
    assert_eq!(f.read_range(0..15).unwrap(), b"deleted content");
}

/// Two deleted "GONE.TXT" entries (both listed as "_ONE.TXT" -- the first
/// character is lost) that even share their first cluster, differing only
/// in recorded size: neither the path nor the node id can tell them apart,
/// their entry address does -- unique, and stable across listings.
#[test]
fn same_named_deleted_entries_have_distinct_stable_addresses() {
    let mut img = FatImage::new(FatKind::Fat16, 5000);
    img.write_cluster(5, b"first version");
    let r = img.root_start;
    img.short_entry(r, b"GONE    TXT", 0x20, 5, 5, true);
    img.short_entry(r + 32, b"GONE    TXT", 0x20, 5, 13, true);
    let (_d, s) = img.source();
    let fs = FatParser.mount(s).unwrap();

    let addresses = || -> Vec<String> {
        fs.read_dir("/")
            .unwrap()
            .into_iter()
            .filter(|e| e.name == "_ONE.TXT")
            .map(|e| e.address)
            .collect()
    };
    let listed = addresses();
    assert_eq!(
        listed,
        vec![format!("fat:{r:x}"), format!("fat:{:x}", r + 32)]
    );
    assert_eq!(addresses(), listed, "stable across listings");

    let read = |address: Option<&str>| {
        let f = fs.open_entry("/_ONE.TXT", address).unwrap();
        f.read_range(0..f.len()).unwrap()
    };
    assert_eq!(read(Some(&listed[1])), b"first version");
    assert_eq!(read(Some(&listed[0])), b"first");
    // No address (or an unknown one): the first match, as before.
    assert_eq!(read(None), b"first");
    assert_eq!(read(Some("fat:ffffff")), b"first");
}

/// `.` designates the directory itself (its own entry in its parent) and
/// `..` its parent -- the root's own fixed address one level down.
#[test]
fn dot_entries_carry_the_address_of_the_directory_they_designate() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();
    let sub_in_root = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "SUB")
        .unwrap()
        .address;
    let inside = fs.read_dir("/SUB").unwrap();
    let addr = |name: &str| {
        inside
            .iter()
            .find(|e| e.name == name)
            .unwrap()
            .address
            .clone()
    };
    assert_eq!(addr("."), sub_in_root);
    assert_eq!(addr(".."), fs.root_address());
    assert_eq!(fs.root_address(), "fat:root");
    // The literal raw view keeps each record's own position instead.
    let raw = fs.read_dir_raw("/SUB", None).unwrap();
    assert_ne!(
        raw.iter().find(|e| e.name == ".").unwrap().address,
        sub_in_root
    );
}

/// A minimal FAT16 image for the "directory read like a file" tests: one
/// live directory (DOCS, cluster 2) and one *deleted* directory (root
/// entry marked `0xE5`, cluster 4) whose own cluster still holds its old
/// listing — deleting a directory only marks its own entry, it doesn't
/// touch the cluster its contents lived in (same reasoning as a deleted
/// file's content usually surviving until overwritten).
fn fat16_with_a_deleted_directory() -> FatImage {
    let mut img = FatImage::new(FatKind::Fat16, 5000);
    img.eoc(2);
    img.eoc(4);

    let docs_off = img.cluster_off(2);
    img.short_entry(docs_off, b".          ", 0x10, 2, 0, false);
    img.short_entry(docs_off + 32, b"..         ", 0x10, 0, 0, false);
    img.short_entry(docs_off + 64, b"REPORT  TXT", 0x20, 0, 42, false);

    // What used to be GONE_DIR's own cluster -- still "." / ".." /
    // OLDFILE.TXT, none of *those* records touched by deleting the parent.
    let gone_off = img.cluster_off(4);
    img.short_entry(gone_off, b".          ", 0x10, 4, 0, false);
    img.short_entry(gone_off + 32, b"..         ", 0x10, 0, 0, false);
    img.short_entry(gone_off + 64, b"OLDFILE TXT", 0x20, 0, 7, false);

    let r = img.root_start;
    img.short_entry(r, b"DOCS       ", 0x10, 2, 0, false);
    img.short_entry(r + 32, b"GONE_DIR   ", 0x10, 4, 0, true);
    img
}

#[test]
fn a_live_directory_opens_like_a_file_and_shows_its_own_raw_bytes() {
    let (_d, s) = fat16_with_a_deleted_directory().source();
    let fs = FatParser.mount(s).unwrap();

    // DOCS is one cluster (512 B); its "file" content is exactly that.
    let docs = fs.open_file("/DOCS").unwrap();
    assert_eq!(docs.len(), 512);
    let bytes = docs.read_range(0..32).unwrap();
    assert_eq!(bytes[0], b'.', "first record is DOCS's own \".\" entry");
    assert_eq!(bytes[11], 0x10, "directory attribute byte");

    // `read_dir` now shows `.`/`..` too (they only ever occur in a
    // subdirectory's own bytes to begin with, never the root's).
    let listed = fs.read_dir("/DOCS").unwrap();
    let names: Vec<&str> = listed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".", "..", "REPORT.TXT"]);
}

/// The root has no entry in any parent, but it still opens like any other
/// directory -- what a ".." one level down points at (hex view and
/// "Aperçu" both).
#[test]
fn the_root_opens_like_a_directory_too() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();

    // FAT16 fixed root area: 32 entries * 32 bytes, SUB recorded first.
    let root = fs.open_file("/").unwrap();
    assert_eq!(root.len(), 32 * 32);
    assert_eq!(&root.read_range(0..11).unwrap(), b"SUB        ");

    let raw = fs.read_dir_raw("/", None).unwrap();
    let names: Vec<&str> = raw.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"SUB") && names.contains(&"HELLO.TXT"),
        "{names:?}"
    );
}

#[test]
fn a_deleted_directory_is_recovered_best_effort() {
    let (_d, s) = fat16_with_a_deleted_directory().source();
    let fs = FatParser.mount(s).unwrap();

    // Deleting a directory frees its FAT chain, but its start cluster still
    // begins with its own `.` record: the path-resolving view enters it
    // best-effort and reports everything inside as deleted (the records
    // themselves, seen raw below, still look live).
    let listed = fs.read_dir("/_ONE_DIR").unwrap();
    let names: Vec<&str> = listed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".", "..", "OLDFILE.TXT"]);
    assert!(listed.iter().all(|e| e.deleted || e.name.starts_with('.')));
    assert!(
        listed[2].deleted,
        "unreachable now, whatever its record says"
    );

    // But its own entry (name, attributes, first cluster) is still right
    // there in its live parent, so both "open it like a file" and the
    // interpreted listing recover it the same best-effort way a deleted
    // *file* is recovered — contiguous from its recorded first cluster,
    // capped at `DELETED_DIR_RECOVERY_CLUSTERS` since a directory has no
    // recorded size to size a better guess from.
    let as_file = fs.open_file("/_ONE_DIR").unwrap();
    assert_eq!(as_file.len(), DELETED_DIR_RECOVERY_CLUSTERS as u64 * 512);
    let bytes = as_file.read_range(0..32).unwrap();
    assert_eq!(bytes[0], b'.');
    assert_eq!(bytes[11], 0x10);

    let raw = fs.read_dir_raw("/_ONE_DIR", None).unwrap();
    let names: Vec<&str> = raw.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".", "..", "OLDFILE.TXT"], "{raw:?}");
    assert!(
        !raw[2].deleted,
        "only GONE_DIR's own entry was marked deleted, not its children"
    );
}

#[test]
fn reports_volume_info() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(s).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "FAT16");
    assert_eq!(info.label.as_deref(), Some("TESTVOL"));
    // FAT records no timezone: its dates are the writer's wall clock.
    assert_eq!(info.time_basis, crate::filesystem::TimeBasis::Local);
    assert_eq!(info.property("clusterSize"), Some(&V::Bytes(512)));
    // 5000 clusters total; a handful allocated.
    assert_eq!(info.total_bytes, 5000 * 512);
    assert!(info.used_bytes >= 6 * 512 && info.used_bytes < 20 * 512);
    assert_eq!(info.used_bytes + info.free_bytes, info.total_bytes);
    // Geometry facts for the "Propriétés FS" tab (§8) -- straight from
    // `FatImage::new`'s own BPB construction.
    assert_eq!(info.property("bytesPerSector"), Some(&V::Bytes(512)));
    assert_eq!(info.property("sectorsPerCluster"), Some(&V::Number(1)));
    assert_eq!(info.property("numFats"), Some(&V::Number(1)));
    assert_eq!(info.property("totalClusters"), Some(&V::Number(5000)));
    assert_eq!(
        info.property("rootEntryCount"),
        Some(&V::Number(32)),
        "FAT16 has a fixed root"
    );
    // More geometry facts, added for the X-Ways-inspired extra fields
    // (§8): reserved(1) + num_fats(1)*fat_sectors(20) + root_sectors(2).
    assert_eq!(info.property("firstDataSector"), Some(&V::Number(23)));
    assert_eq!(
        info.property("sectorCount"),
        Some(&V::Number(23 + 5000)),
        "first_data_sector + clusters"
    );
    assert_eq!(
        info.property("usableSectors"),
        Some(&V::Number(5000)),
        "1 sector/cluster here"
    );
    let Some(V::Ratio { part, of }) = info.property("freeClusters") else {
        panic!("freeClusters is a ratio")
    };
    assert_eq!(*of, 5000);
    assert_eq!(
        part * 512,
        info.free_bytes,
        "free clusters is just free_bytes in cluster units"
    );
    assert_eq!(
        info.property("fatsIdentical"),
        Some(&V::NotApplicable),
        "only one FAT copy in this fixture"
    );
    // FAT[1] is never touched by this fixture -- stays zeroed, so neither
    // dirty-flag bit is set.
    assert_eq!(info.property("cleanShutdown"), Some(&V::Bool(false)));
    assert_eq!(info.property("ioErrorFree"), Some(&V::Bool(false)));
    // BS_VolID is never set either -- stays zeroed.
    assert_eq!(
        info.property("volumeSerialHex"),
        Some(&V::Text("00000000".into()))
    );
    assert_eq!(info.property("volumeSerialDecRev"), Some(&V::Number(0)));
}

#[test]
fn reports_a_set_dirty_flag_and_a_real_volume_serial() {
    // Cluster count must land in the FAT16 range (Microsoft's own
    // by-cluster-count rule, not what's passed to `FatImage::new` here) --
    // same 5000 as `populated_fat16`'s.
    let mut img = FatImage::new(FatKind::Fat16, 5000);
    // FAT16's FAT[1]: bit 15 (clean shutdown) + bit 14 (no I/O error) set.
    img.set_fat(1, 0xC000);
    // BS_VolID (0x27..0x2B for FAT12/16) -- an arbitrary real-looking
    // value, on-disk byte order.
    img.bytes[0x27..0x2B].copy_from_slice(&[0xD7, 0x0E, 0x5A, 0xEC]);
    let (_d, s) = img.source();
    let fs = FatParser.mount(s).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.property("cleanShutdown"), Some(&V::Bool(true)));
    assert_eq!(info.property("ioErrorFree"), Some(&V::Bool(true)));
    assert_eq!(
        info.property("volumeSerialHex"),
        Some(&V::Text("D70E5AEC".into()))
    );
    assert_eq!(
        info.property("volumeSerialDecRev"),
        Some(&V::Number(0xEC5A0ED7))
    );
}

#[test]
fn fat32_root_directory_is_a_cluster_chain() {
    let mut img = FatImage::new_fat32(70_000, 2);
    img.eoc(2);
    img.eoc(3);
    img.write_cluster(3, b"data");
    let r = img.cluster_off(2);
    img.short_entry(r, b"README  TXT", 0x20, 3, 4, false);
    let (_d, s) = img.source();

    let fs = FatParser.mount(s).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "FAT32");
    assert_eq!(
        info.property("rootEntryCount"),
        Some(&V::NotApplicable),
        "FAT32's root has no fixed capacity"
    );
    let entries = fs.read_dir("/").unwrap();
    // "FAT 1" and "Free space" are the two virtual root entries alongside
    // README.TXT (this fixture's single FAT copy) -- see
    // `reports_virtual_root_files_at_the_volume_root` for those.
    let real: Vec<_> = entries.iter().filter(|e| !e.virtual_file).collect();
    assert_eq!(real.len(), 1);
    assert_eq!(real[0].name, "README.TXT");
    assert_eq!(real[0].node_id, 3);
    assert_eq!(
        fs.open_file("/README.TXT")
            .unwrap()
            .read_range(0..4)
            .unwrap(),
        b"data"
    );
}

#[test]
fn a_non_fat_region_does_not_mount() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x");
    std::fs::write(&p, vec![0xAAu8; 4096]).unwrap();
    let s: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&p).unwrap());
    assert!(super::super::FileSystemRegistry::with_defaults()
        .mount(s)
        .unwrap()
        .is_none());
}

/// Opt-in end-to-end against a real FAT image. Build one with e.g.
/// `mkfs.vfat` on a loopback file, add a few dirs/files, delete one, then:
/// `FORENSICS_FAT_TEST_IMAGE=/path/to.img cargo test -p forensics-core filesystem:: -- --ignored --nocapture`
#[test]
#[ignore]
fn reads_a_real_fat_volume() {
    let Ok(path) = std::env::var("FORENSICS_FAT_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_FAT_TEST_IMAGE");
        return;
    };
    if !std::path::Path::new(&path).exists() {
        eprintln!("skipping: {path} does not exist");
        return;
    }
    let src: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
    let fs = super::super::FileSystemRegistry::with_defaults()
        .mount(src)
        .unwrap()
        .expect("a recognized filesystem");
    let info = fs.info().unwrap();
    eprintln!(
        "{} label={:?} {}/{} used",
        info.fs_type, info.label, info.used_bytes, info.total_bytes
    );
    let root = fs.read_dir("/").unwrap();
    eprintln!(
        "root: {:?}",
        root.iter().map(|e| &e.name).collect::<Vec<_>>()
    );
    assert!(!root.is_empty());

    // Reassemble the largest live file in the root and check the run-list
    // walk against itself: reading it whole must equal reading it in small
    // chunks. Asserts structure, not a fixed name, so any real FAT volume
    // with a file in its root satisfies it -- and it exercises a multi-
    // cluster chain on real data, which the synthetic images can't.
    let biggest = root
        .iter()
        .filter(|e| !e.is_dir && !e.deleted && e.logical_size > 0)
        .max_by_key(|e| e.logical_size);
    if let Some(entry) = biggest {
        let file = fs.open_file(&format!("/{}", entry.name)).unwrap();
        assert_eq!(file.len(), entry.logical_size, "{}", entry.name);
        let whole = file.read_range(0..file.len()).unwrap();
        assert_eq!(whole.len() as u64, entry.logical_size);

        let mut chunked = Vec::with_capacity(whole.len());
        let mut at = 0u64;
        while at < file.len() {
            let end = (at + 4096).min(file.len());
            chunked.extend_from_slice(&file.read_range(at..end).unwrap());
            at = end;
        }
        assert_eq!(
            chunked, whole,
            "{} reassembled identically whole and in 4 KiB chunks",
            entry.name
        );
        eprintln!("reassembled {} ({} bytes)", entry.name, entry.logical_size);
    }
}

/// Writes straight into a case connection -- what the app's sink does,
/// minus its per-directory locking.
struct ConnSink<'a> {
    conn: &'a rusqlite::Connection,
    source_id: i64,
}

impl crate::inventory::InventorySink for ConnSink<'_> {
    fn write_dir(
        &mut self,
        parent: Option<i64>,
        files: &[crate::case::file_refs::NewFile],
    ) -> Result<Vec<i64>, String> {
        crate::case::file_refs::upsert_files(self.conn, self.source_id, parent, files)
            .map_err(|e| e.to_string())
    }
}

/// A whole volume into the case's file table: one row per entry (root,
/// real, deleted and virtual; never `.`/`..`), parents linked, the two
/// same-named deleted files as two rows -- and a second pass (an
/// interrupted inventory resumed) adds nothing.
#[test]
fn inventory_writes_one_row_per_entry_with_parents_and_is_idempotent() {
    let mut img = populated_fat16();
    let r = img.root_start;
    // A second deleted "GONE.TXT", next to populated_fat16's own one.
    img.short_entry(r + 224, b"GONE    TXT", 0x20, 8, 3, true);
    let (_d, s) = img.source();
    let fs = FatParser.mount(s).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let case = crate::case::Case::create(
        dir.path(),
        "INVENTORY",
        &std::collections::BTreeMap::new(),
        None,
    )
    .unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    let source = crate::case::sources::add_source(
        conn,
        &crate::case::sources::NewSource {
            host_id: host,
            display_name: "fat.img",
            backend_kind: "raw_image",
            origin_path: Some("/tmp/fat.img"),
            ..Default::default()
        },
    )
    .unwrap();

    let run = || {
        let mut sink = ConnSink {
            conn,
            source_id: source,
        };
        crate::inventory::inventory_volume(
            fs.as_ref(),
            &mut sink,
            &crate::job::CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap()
    };
    let outcome = run();
    assert!(!outcome.cancelled);

    // Root + everything `read_dir` lists at "/" + SUB's own entries
    // (minus "."/"..").
    let root_listing = fs.read_dir("/").unwrap().len() as u64;
    let sub_listing = fs
        .read_dir("/SUB")
        .unwrap()
        .iter()
        .filter(|e| e.name != "." && e.name != "..")
        .count() as u64;
    assert_eq!(outcome.found, 1 + root_listing + sub_listing);
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(count("SELECT count(*) FROM file_ref") as u64, outcome.found);
    assert_eq!(
        count("SELECT count(*) FROM file_ref WHERE name = '_ONE.TXT'"),
        2,
        "same-named deleted entries stay distinct"
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM file_ref f JOIN file_ref p ON p.id = f.parent_file_id
             WHERE f.path = '/SUB/NESTED.TXT' AND p.path = '/SUB'"
        ),
        1
    );

    assert_eq!(run(), outcome, "a second pass changes nothing");
    assert_eq!(count("SELECT count(*) FROM file_ref") as u64, outcome.found);
}

fn walked(fs: &dyn FileSystem) -> Vec<(String, Vec<DirEntry>)> {
    let mut out = Vec::new();
    crate::filesystem::walk_dirs(fs, &mut |d| {
        out.push((d.path.to_string(), d.entries.to_vec()));
        true
    });
    out
}

/// The inventory's walk enters a deleted directory through its own address
/// and reports what it holds as deleted; those files open by address alone,
/// with no resolvable path.
#[test]
fn the_tree_walk_recovers_a_deleted_directorys_files_and_they_open_by_address() {
    let (_d, s) = fat16_with_a_deleted_directory().source();
    let fs = FatParser.mount(s).unwrap();
    let dirs = walked(fs.as_ref());
    let (_, inside) = dirs
        .iter()
        .find(|(p, _)| p == "/_ONE_DIR")
        .expect("the deleted directory is walked");
    let old = inside.iter().find(|e| e.name == "OLDFILE.TXT").unwrap();
    assert!(old.deleted);
    assert_eq!(old.logical_size, 7);

    // Address alone identifies it -- the path is nonsense on purpose.
    let opened = fs
        .open_entry("/no/such/OLDFILE.TXT", Some(&old.address))
        .unwrap();
    assert_eq!(opened.len(), 7);
}

/// A deleted directory whose start cluster was reused no longer begins with
/// its own `.` record: it must not be entered (it would list garbage).
#[test]
fn an_overwritten_deleted_directory_is_not_entered() {
    let mut img = fat16_with_a_deleted_directory();
    let gone_off = img.cluster_off(4);
    img.short_entry(gone_off, b"REUSED  BIN", 0x20, 9, 1234, false);
    let (_d, s) = img.source();
    let fs = FatParser.mount(s).unwrap();

    assert!(fs.read_dir("/_ONE_DIR").is_err());
    assert!(!walked(fs.as_ref()).iter().any(|(p, _)| p == "/_ONE_DIR"));
}

/// A raw search's hit is given its file (`search::owners`).
#[test]
fn the_map_gives_each_stored_byte_its_file() {
    let (_d, s) = populated_fat16().source();
    let fs = FatParser.mount(Arc::clone(&s)).unwrap();
    let checked = crate::search::owners::check_map(fs.as_ref(), s.as_ref());
    assert!(checked >= 2, "{checked}");
}
