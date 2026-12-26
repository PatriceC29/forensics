use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;

const SECTOR: usize = 512;

/// Builds a synthetic exFAT volume in memory: Main Boot Sector + one FAT +
/// cluster heap. Cluster size = 1 sector, root directory always at cluster
/// 2. The caller stamps the root's own entries (Allocation Bitmap, Up-case
/// Table are omitted -- `parse_entries`/`bitmap_location` only need what a
/// given test actually reads) and cluster contents by hand.
struct ExFatImage {
    bytes: Vec<u8>,
    fat_start: usize,
    data_start: usize, // byte offset of cluster 2
    cluster_bytes: usize,
}

impl ExFatImage {
    fn new(cluster_count: u32) -> ExFatImage {
        let bps = SECTOR;
        let spc = 1usize;
        let fat_offset_sectors = 8usize; // room for the boot region
        let fat_bytes_needed = (cluster_count as usize + 2) * 4;
        let fat_sectors = fat_bytes_needed.div_ceil(bps);
        let cluster_heap_sector = fat_offset_sectors + fat_sectors;
        let total_sectors = cluster_heap_sector + cluster_count as usize * spc;

        let mut bytes = vec![0u8; total_sectors * bps];
        bytes[3..11].copy_from_slice(b"EXFAT   ");
        bytes[72..80].copy_from_slice(&(total_sectors as u64).to_le_bytes());
        bytes[80..84].copy_from_slice(&(fat_offset_sectors as u32).to_le_bytes());
        bytes[84..88].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
        bytes[88..92].copy_from_slice(&(cluster_heap_sector as u32).to_le_bytes());
        bytes[92..96].copy_from_slice(&cluster_count.to_le_bytes());
        bytes[96..100].copy_from_slice(&2u32.to_le_bytes()); // root at cluster 2
        bytes[100..104].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        bytes[108] = 9; // 2^9 = 512 bytes/sector
        bytes[109] = 0; // 2^0 = 1 sector/cluster
        bytes[110] = 1; // one FAT
        bytes[510] = 0x55;
        bytes[511] = 0xAA;

        let mut img = ExFatImage {
            bytes,
            fat_start: fat_offset_sectors * bps,
            data_start: cluster_heap_sector * bps,
            cluster_bytes: spc * bps,
        };
        img.eoc(2); // root: one cluster, end-of-chain
        img
    }

    fn set_fat(&mut self, cluster: u32, value: u32) {
        let off = self.fat_start + cluster as usize * 4;
        self.bytes[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn eoc(&mut self, cluster: u32) {
        self.set_fat(cluster, 0xFFFF_FFFF);
    }

    fn cluster_off(&self, cluster: u32) -> usize {
        self.data_start + (cluster as usize - 2) * self.cluster_bytes
    }

    fn write_cluster(&mut self, cluster: u32, data: &[u8]) {
        let off = self.cluster_off(cluster);
        self.bytes[off..off + data.len()].copy_from_slice(data);
    }

    /// Writes a File Directory Entry + Stream Extension + File Name
    /// record(s) at byte `at` (must be 32-byte aligned within the
    /// directory). `no_fat_chain`: `first_cluster`'s extent is `size` bytes
    /// contiguous, not FAT-tracked (the common case for an unfragmented
    /// entry).
    #[allow(clippy::too_many_arguments)]
    fn file_entry(
        &mut self,
        at: usize,
        name: &str,
        is_dir: bool,
        first_cluster: u32,
        size: u64,
        no_fat_chain: bool,
        deleted: bool,
    ) {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_secondaries = name_units.len().div_ceil(15).max(1);
        let secondary_count = 1 + name_secondaries;

        let mut primary = [0u8; 32];
        primary[0] = if deleted { 0x05 } else { 0x85 };
        primary[1] = secondary_count as u8;
        let attr: u16 = if is_dir { ATTR_DIRECTORY } else { 0 };
        primary[4..6].copy_from_slice(&attr.to_le_bytes());
        primary[8..12].copy_from_slice(&mk_timestamp(2021, 6, 15, 10, 30, 0).to_le_bytes());
        primary[12..16].copy_from_slice(&mk_timestamp(2021, 6, 15, 10, 30, 0).to_le_bytes());
        primary[16..20].copy_from_slice(&mk_timestamp(2021, 6, 16, 0, 0, 0).to_le_bytes());
        self.bytes[at..at + 32].copy_from_slice(&primary);

        let mut stream = [0u8; 32];
        stream[0] = if deleted { 0x40 } else { 0xC0 };
        stream[1] = if no_fat_chain { FLAG_NO_FAT_CHAIN } else { 0 };
        stream[3] = name_units.len() as u8;
        stream[8..16].copy_from_slice(&size.to_le_bytes()); // ValidDataLength
        stream[20..24].copy_from_slice(&first_cluster.to_le_bytes());
        stream[24..32].copy_from_slice(&size.to_le_bytes()); // DataLength
        self.bytes[at + 32..at + 64].copy_from_slice(&stream);

        for (n, chunk) in name_units.chunks(15).enumerate() {
            let off = at + 64 + n * 32;
            let mut rec = [0u8; 32];
            rec[0] = if deleted { 0x41 } else { 0xC1 };
            for (i, &u) in chunk.iter().enumerate() {
                rec[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            self.bytes[off..off + 32].copy_from_slice(&rec);
        }
    }

    /// Pokes the primary File Directory Entry's sub-second/UTC-offset
    /// bytes (offsets 20-24, all zero by default in `file_entry`) -- a
    /// separate step so every other test's entries keep their current
    /// all-absent behavior unchanged.
    fn set_exfat_extra(
        &mut self,
        primary_at: usize,
        create_10ms: u8,
        create_utc: u8,
        accessed_utc: u8,
    ) {
        self.bytes[primary_at + 20] = create_10ms;
        self.bytes[primary_at + 22] = create_utc;
        self.bytes[primary_at + 24] = accessed_utc;
    }

    /// Pokes the Stream Extension's own `ValidDataLength` (offset 8 of the
    /// secondary record right after the primary) below `DataLength` --
    /// simulating a sparse file whose trailing bytes were never written.
    fn set_valid_data_length(&mut self, primary_at: usize, valid: u64) {
        let off = primary_at + 32 + 8;
        self.bytes[off..off + 8].copy_from_slice(&valid.to_le_bytes());
    }

    /// Writes a root Allocation Bitmap record (`0x81`) at byte `at`,
    /// covering every cluster of `bitmap_cluster` as free (`0`) except those
    /// explicitly marked used.
    fn bitmap_entry(&mut self, at: usize, bitmap_cluster: u32, cluster_count: u32, used: &[u32]) {
        let bitmap_bytes = (cluster_count as usize).div_ceil(8);
        let mut bitmap = vec![0u8; self.cluster_bytes];
        for &c in used {
            let i = (c - 2) as usize;
            bitmap[i / 8] |= 1 << (i % 8);
        }
        self.write_cluster(bitmap_cluster, &bitmap);

        let mut e = [0u8; 32];
        e[0] = 0x81;
        e[20..24].copy_from_slice(&bitmap_cluster.to_le_bytes());
        e[24..32].copy_from_slice(&(bitmap_bytes as u64).to_le_bytes());
        self.bytes[at..at + 32].copy_from_slice(&e);
    }

    fn source(&self) -> (tempfile::TempDir, Arc<dyn DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exfat.img");
        std::fs::write(&path, &self.bytes).unwrap();
        (dir, Arc::new(FileDataSource::open(&path).unwrap()))
    }
}

fn mk_timestamp(y: u16, mo: u16, d: u16, h: u16, mi: u16, s: u16) -> u32 {
    let date = ((y - 1980) << 9) | (mo << 5) | d;
    let time = (h << 11) | (mi << 5) | (s / 2);
    ((date as u32) << 16) | time as u32
}

// --- detection ------------------------------------------------------------

#[test]
fn detects_a_valid_exfat_boot_sector_and_rejects_garbage() {
    let (_d, s) = ExFatImage::new(100).source();
    assert!(ExFatParser.detect(s.as_ref()));

    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x");
    std::fs::write(&p, vec![0u8; 4096]).unwrap();
    let garbage: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&p).unwrap());
    assert!(!ExFatParser.detect(garbage.as_ref()));
}

// --- a populated volume -----------------------------------------------

/// Root: HELLO.TXT (contiguous, `NoFatChain`, cluster 3), SUB/ (contiguous,
/// cluster 4), a deleted GONE.TXT (cluster 5, still `NoFatChain` -- its
/// Stream Extension survives deletion intact) and a fragmented BIG.BIN
/// spanning two non-contiguous clusters (6 then 8, FAT-tracked). SUB/
/// contains NESTED.TXT (cluster 7).
fn populated_exfat() -> ExFatImage {
    let mut img = ExFatImage::new(10);
    let root = img.cluster_off(2);

    img.write_cluster(3, b"hello world");
    img.file_entry(root, "HELLO.TXT", false, 3, 11, true, false);

    img.eoc(4); // SUB/'s own single cluster
    img.file_entry(root + 96, "SUB", true, 4, 512, true, false);

    img.write_cluster(5, b"gone");
    img.file_entry(root + 192, "GONE.TXT", false, 5, 4, true, true);

    // BIG.BIN: cluster 6 -> 8 -> EOC, fragmented, FAT-tracked.
    img.set_fat(6, 8);
    img.eoc(8);
    img.write_cluster(6, &[b'A'; 512]);
    img.write_cluster(8, &[b'B'; 512]);
    img.file_entry(root + 288, "BIG.BIN", false, 6, 1024, false, false);

    let sub = img.cluster_off(4);
    img.write_cluster(7, b"nested");
    img.file_entry(sub, "NESTED.TXT", false, 7, 6, true, false);

    img
}

#[test]
fn lists_files_directories_and_a_deleted_entry_with_its_true_recovered_size() {
    let img = populated_exfat();
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    let mut entries = fs.read_dir("/").unwrap();
    entries.retain(|e| !e.virtual_file);
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["BIG.BIN", "GONE.TXT", "HELLO.TXT", "SUB"]);

    let hello = entries.iter().find(|e| e.name == "HELLO.TXT").unwrap();
    assert_eq!(hello.logical_size, 11);
    assert!(!hello.deleted);
    assert_eq!(hello.created.as_deref(), Some("2021-06-15 10:30:00"));

    let sub = entries.iter().find(|e| e.name == "SUB").unwrap();
    assert!(sub.is_dir);

    let big = entries.iter().find(|e| e.name == "BIG.BIN").unwrap();
    assert_eq!(big.logical_size, 1024);
    assert_eq!(big.clusters_used, 2); // fragmented, walked via the FAT

    // Deleted, but its Stream Extension survived intact (unlike FAT's lost
    // first character) -- the *real* size is recovered, not guessed.
    let gone = entries.iter().find(|e| e.name == "GONE.TXT").unwrap();
    assert!(gone.deleted);
    assert_eq!(gone.logical_size, 4);
}

#[test]
fn metadata_tab_exposes_utc_offsets_subsecond_time_and_sparse_length() {
    let mut img = populated_exfat();
    let root = img.cluster_off(2);
    // HELLO.TXT is the root's first entry set. +02:00 created, -01:00
    // accessed, modified left unset (raw 0 -- no bit-7 valid flag) to
    // prove an absent offset produces no row at all.
    img.set_exfat_extra(root, 45, 0x88, 0xFC);
    img.set_valid_data_length(root, 5); // sparse: only 5 of 11 bytes real
    img.bytes[root + 2..root + 4].copy_from_slice(&0xBEEFu16.to_le_bytes()); // SetChecksum
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    let hello = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "HELLO.TXT")
        .unwrap();
    let field = |label: &str| {
        hello
            .filesystem_metadata
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.clone())
    };
    assert_eq!(field("Created, UTC offset").as_deref(), Some("+02:00"));
    assert_eq!(field("Accessed, UTC offset").as_deref(), Some("-01:00"));
    assert_eq!(field("Modified, UTC offset"), None);
    assert_eq!(
        field("Created, sub-second remainder").as_deref(),
        Some("+450 ms")
    );
    assert_eq!(field("Valid data length (sparse)").as_deref(), Some("5"));
    assert_eq!(field("Entry set checksum").as_deref(), Some("0xBEEF"));
}

#[test]
fn opens_a_contiguous_and_a_fragmented_file_by_content() {
    let img = populated_exfat();
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();

    let mut buf = vec![0u8; 11];
    let hello = fs.open_file("/HELLO.TXT").unwrap();
    hello.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"hello world");

    let mut buf = vec![0u8; 1024];
    let big = fs.open_file("/BIG.BIN").unwrap();
    big.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..512], &[b'A'; 512][..]);
    assert_eq!(&buf[512..], &[b'B'; 512][..]);

    let nested = fs.open_file("/SUB/NESTED.TXT").unwrap();
    let mut buf = vec![0u8; 6];
    nested.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"nested");
}

/// A deleted entry's own recovered content is still readable by address
/// (§9's disambiguation), even though its FAT-chain neighbor exists too --
/// proving `find_entry`/`open_entry` pick the right record.
#[test]
fn a_deleted_entrys_content_is_recovered_and_addressable() {
    let img = populated_exfat();
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    let entries = fs.read_dir("/").unwrap();
    let gone = entries.iter().find(|e| e.name == "GONE.TXT").unwrap();
    assert!(gone.address.starts_with("exfat:"));

    let mut buf = vec![0u8; 4];
    let content = fs.open_entry("/GONE.TXT", Some(&gone.address)).unwrap();
    content.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"gone");
}

#[test]
fn free_space_is_read_from_the_allocation_bitmap_not_the_fat() {
    let mut img = populated_exfat();
    let root = img.cluster_off(2);
    // Clusters 3..=8 used by the entries above; the bitmap is authoritative
    // for free/used, independent of what the FAT itself says about
    // cluster 7 (SUB/NESTED.TXT's cluster, `NoFatChain` and so never
    // touched by the FAT at all -- if `free_space` fell back to scanning
    // the FAT it would wrongly count 7 as free).
    img.bitmap_entry(root + 384, 9, 10, &[3, 4, 5, 6, 7, 8]);
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    let info = fs.info().unwrap();
    // 10 clusters total, 6 used -> 4 free.
    assert_eq!(
        info.property("freeClusters"),
        Some(&crate::filesystem::FsPropertyValue::Ratio { part: 4, of: 10 })
    );
    assert_eq!(info.free_bytes, 4 * 512);
    assert_eq!(info.total_bytes, 10 * 512);
}

#[test]
fn read_dir_raw_matches_read_dir_for_a_plain_directory() {
    let img = populated_exfat();
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    let mut curated = fs.read_dir("/").unwrap();
    curated.retain(|e| !e.virtual_file);
    let mut raw = fs.read_dir_raw("/", None).unwrap();
    curated.sort_by(|a, b| a.name.cmp(&b.name));
    raw.sort_by(|a, b| a.name.cmp(&b.name));
    let curated_names: Vec<&str> = curated.iter().map(|e| e.name.as_str()).collect();
    let raw_names: Vec<&str> = raw.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(curated_names, raw_names);
}

#[test]
fn no_dot_entry_is_synthesized_and_dotdot_addresses_the_real_parent() {
    let img = populated_exfat();
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();

    // The root has no parent, so no ".." there.
    let root = fs.read_dir("/").unwrap();
    assert!(root.iter().all(|e| e.name != "." && e.name != ".."));

    // A real subdirectory gets a synthesized ".." pointing at the root's
    // own address -- navigation convenience only, never a real record.
    let sub = fs.read_dir("/SUB").unwrap();
    assert!(sub.iter().all(|e| e.name != "."));
    let dotdot = sub.iter().find(|e| e.name == "..").unwrap();
    assert!(dotdot.is_dir);
    assert_eq!(dotdot.address, fs.root_address());

    // Never fabricated in the raw ("Aperçu") view -- that's exactly what's
    // on disk, and exFAT genuinely has no such record there.
    let raw = fs.read_dir_raw("/SUB", None).unwrap();
    assert!(raw.iter().all(|e| e.name != ".." && e.name != "."));
}

fn walked(fs: &dyn FileSystem) -> Vec<(String, Vec<DirEntry>)> {
    let mut out = Vec::new();
    crate::filesystem::walk_dirs(fs, &mut |d| {
        out.push((d.path.to_string(), d.entries.to_vec()));
        true
    });
    out
}

/// SUB/ deleted (its Stream Extension, and NESTED.TXT's record inside it,
/// survive): the walk enters it by address, reports NESTED.TXT deleted, and
/// the file opens by address alone.
#[test]
fn the_tree_walk_recovers_a_deleted_directorys_files_and_they_open_by_address() {
    let mut img = populated_exfat();
    let root = img.cluster_off(2);
    img.file_entry(root + 96, "SUB", true, 4, 512, true, true);
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();

    let dirs = walked(fs.as_ref());
    let (_, inside) = dirs
        .iter()
        .find(|(p, _)| p == "/SUB")
        .expect("SUB is walked");
    let nested = inside.iter().find(|e| e.name == "NESTED.TXT").unwrap();
    assert!(nested.deleted);

    let opened = fs
        .open_entry("/no/such/NESTED.TXT", Some(&nested.address))
        .unwrap();
    let mut buf = vec![0u8; 6];
    opened.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"nested");
    // The path-resolving view enters it too, reporting the same.
    assert!(fs
        .read_dir("/SUB")
        .unwrap()
        .iter()
        .all(|e| e.deleted || e.name == ".."));
}

#[test]
fn a_deleted_directory_whose_clusters_were_reused_is_not_entered() {
    let mut img = populated_exfat();
    let root = img.cluster_off(2);
    img.file_entry(root + 96, "SUB", true, 4, 512, true, true);
    img.write_cluster(4, &[0x41; 512]); // reused by something else
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    assert!(fs.read_dir("/SUB").is_err());
}

/// A raw search's hit is given its file (`search::owners`).
#[test]
fn the_map_gives_each_stored_byte_its_file() {
    let (_d, s) = populated_exfat().source();
    let fs = ExFatParser.mount(Arc::clone(&s)).unwrap();
    let checked = crate::search::owners::check_map(fs.as_ref(), s.as_ref());
    assert!(checked >= 2, "{checked}");
}

/// Past `ValidDataLength` a file reads as zeros, whatever its cluster holds.
#[test]
fn bytes_past_the_valid_data_length_read_as_zeros() {
    let mut img = populated_exfat();
    let root = img.cluster_off(2);
    img.set_valid_data_length(root, 5);
    let (_d, s) = img.source();
    let fs = ExFatParser.mount(s).unwrap();
    let file = fs.open_file("/HELLO.TXT").unwrap();
    let buf = file.read_range(0..file.len()).unwrap();
    assert_eq!(buf.len(), 11);
    assert_eq!(&buf[..5], b"hello");
    assert!(buf[5..].iter().all(|&b| b == 0), "{buf:?}");
}
