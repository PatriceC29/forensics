use super::*;
use crate::datasource::memory::BytesSource;

/// A packed date of 2026-01-02 at `h:m:s`.
fn at(h: u32, m: u32, s: u32) -> u32 {
    (26 << 26) | (1 << 22) | (2 << 17) | (h << 12) | (m << 6) | s
}

/// A small DHFS4.1 disk: one area of 256 sectors, blocks of 8 sectors (4 KiB) from sector 0x40, a table at
/// sector 0x30. One recording (root 2) of channel 2 (`DHAV` byte 6 = 1) in three blocks whose index entries are
/// out of order, and a reserved entry.
fn disk() -> Vec<u8> {
    let mut d = vec![0u8; 256 * 512];
    d[..7].copy_from_slice(b"DHFS4.1");
    let area = 0x3C40;
    d[area + 8..area + 12].copy_from_slice(&0x22u32.to_le_bytes());
    d[area + 0x2C..area + 0x34].copy_from_slice(&256u64.to_le_bytes());
    let h = 0x22 * 512;
    let put = |d: &mut Vec<u8>, at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut d, h + 0x10, at(10, 0, 0));
    put(&mut d, h + 0x14, at(10, 0, 30));
    put(&mut d, h + 0x18, 5); // entries
    put(&mut d, h + 0x30, 8); // sectors a block
    put(&mut d, h + 0x44, 0x30); // table
    put(&mut d, h + 0x48, 0x40); // block 0
    let t = 0x30 * 512;
    d[t] = 0xFE; // reserved
                 // k, kind, start, end, block, root
    for (k, kind, s, e, blk) in [
        (1usize, 2u8, at(10, 0, 20), at(10, 0, 30), 5u32),
        (2, 1, at(10, 0, 0), at(10, 0, 10), 3),
        (3, 2, at(10, 0, 10), at(10, 0, 20), 1),
        // The closing fragment: block 0, a `+16`, no data of its own.
        (4, 2, at(10, 0, 29), at(10, 0, 30), 0),
    ] {
        let p = t + 32 * k;
        d[p] = kind;
        put(&mut d, p + 4, s);
        put(&mut d, p + 8, e);
        put(&mut d, p + 12, blk);
        if k == 4 || kind == 1 {
            put(&mut d, p + 16, 0x900);
        }
        put(&mut d, p + 24, 2);
    }
    // Each block: its number, so the order read back shows; the first holds a frame of channel index 1.
    for blk in [1u32, 3, 5] {
        let o = (0x40 + blk as usize * 8) * 512;
        d[o..o + 4096].fill(blk as u8);
    }
    let first = (0x40 + 3 * 8) * 512;
    d[first + 16..first + 24].copy_from_slice(b"DHAV\xfd\x00\x01\x00");
    // The last block: a frame of the recording at 100, then an older frame an earlier round left at 164.
    let last = (0x40 + 5 * 8) * 512;
    d[last + 100..last + 164].copy_from_slice(&frame(1, at(10, 0, 25)));
    let older = (26 << 26) | (11 << 22) | (23 << 17) | (10 << 12) | 5;
    d[last + 164..last + 228].copy_from_slice(&frame(1, older));
    d
}

/// A 64-byte `DHAV` frame of channel index `ch`, dated `date`, closed by `dhav` and its length.
fn frame(ch: u8, date: u32) -> Vec<u8> {
    let mut f = vec![0u8; 64];
    f[..8].copy_from_slice(&[b'D', b'H', b'A', b'V', 0xFC, 0, ch, 0]);
    f[12..16].copy_from_slice(&64u32.to_le_bytes());
    f[16..20].copy_from_slice(&date.to_le_bytes());
    f[56..60].copy_from_slice(b"dhav");
    f[60..64].copy_from_slice(&64u32.to_le_bytes());
    f
}

#[test]
fn a_recording_is_its_blocks_in_the_order_of_their_start_under_its_channel() {
    let fs = open(Arc::new(BytesSource::new(disk()))).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "DHFS4.1 (Dahua)");
    assert!(matches!(info.time_basis, TimeBasis::Local));
    let mut root: Vec<String> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    root.sort();
    assert_eq!(root, ["CH02", "_DHFS"]);
    // The reserved block (entry 0): block 0, its 4 KiB.
    let reserved = fs.open_file("/_DHFS/reserved area 0.bin").unwrap();
    assert_eq!(reserved.len(), 4096);
    let files = fs.read_dir("/CH02").unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "2026-01-02 10.00.00 - 10.00.30 (0-2).dav");
    let src = fs.open_file(&format!("/CH02/{}", files[0].name)).unwrap();
    // From the first whole frame (16 bytes into block 3): the end of a frame cut before is left out; to the end
    // of the recording's last frame in block 5 (at 164): the older frame after it is an earlier round's.
    assert_eq!(src.len(), 2 * 4096 - 16 + 164);
    let b = src.read_range(0..src.len()).unwrap();
    assert!(b.starts_with(b"DHAV"));
    // Blocks 3, 1, 5: the entries by start, not by their place in the table.
    assert_eq!((b[100], b[4096 - 16], b[8192 - 16]), (3, 1, 5));
}

#[test]
fn seconds_of_packed_dates_follow_the_calendar() {
    assert_eq!(seconds(at(10, 0, 0)) - seconds(at(9, 59, 59)), 1);
    let dec1 = (26 << 26) | (12 << 22) | (1 << 17);
    let nov30 = (26 << 26) | (11 << 22) | (30 << 17) | (23 << 12) | (59 << 6) | 59;
    assert_eq!(seconds(dec1) - seconds(nov30), 1);
}

#[test]
fn packed_dates_and_damaged_disks() {
    assert_eq!(date(0x6844_3105).as_deref(), Some("2026-01-02 03:04:05"));
    assert_eq!(date(0), None);
    assert!(!detect(b"DHFS4.0"));
    // Truncated or corrupted: an error or a volume, never a panic.
    let good = disk();
    for cut in [16usize, 0x3C50, 0x22 * 512 + 0x20, 0x30 * 512 + 40] {
        let _ = open(Arc::new(BytesSource::new(good[..cut].to_vec())));
    }
    let mut seed = 5u32;
    for _ in 0..200 {
        let mut b = good.clone();
        for _ in 0..8 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let i = 0x3C40 + (seed as usize >> 8) % (0x31 * 512 - 0x3C40);
            b[i] = (seed >> 3) as u8;
        }
        let _ = open(Arc::new(BytesSource::new(b)));
    }
}

/// `FORENSICS_DHFS_E01`: a real Dahua disk image. Its channels and recordings, and one recording walked frame by
/// frame across all its blocks (`FORENSICS_DHFS_WALK`: how many recordings of the first channel).
#[test]
#[ignore]
fn real_dhfs() {
    let Ok(path) = std::env::var("FORENSICS_DHFS_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let started = std::time::Instant::now();
    let fs = open(image).unwrap();
    println!(
        "mounted in {:?}: {:?}",
        started.elapsed(),
        fs.info().unwrap().properties
    );
    let mut first = Vec::new();
    for ch in fs.read_dir("/").unwrap() {
        let files = fs.read_dir(&format!("/{}", ch.name)).unwrap();
        let bytes: u64 = files.iter().map(|f| f.logical_size).sum();
        println!(
            "{} {} recordings, {:.1} GB, {} .. {}",
            ch.name,
            files.len(),
            bytes as f64 / 1e9,
            files.first().map(|f| f.name.as_str()).unwrap_or(""),
            files.last().map(|f| f.name.as_str()).unwrap_or("")
        );
        if first.is_empty() {
            first = files
                .iter()
                .map(|f| format!("/{}/{}", ch.name, f.name))
                .collect();
        }
    }
    let walk: usize = std::env::var("FORENSICS_DHFS_WALK")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    for p in first.iter().take(walk) {
        let src = fs.open_file(p).unwrap();
        let b = src.read_range(0..src.len()).unwrap();
        let mut i = b.windows(4).position(|w| w == b"DHAV").unwrap();
        let (mut frames, mut breaks, mut channels) =
            (0u64, 0u64, std::collections::BTreeSet::new());
        while i + 24 <= b.len() {
            if &b[i..i + 4] != b"DHAV" {
                breaks += 1;
                match b[i..].windows(4).position(|w| w == b"DHAV") {
                    Some(j) => i += j,
                    None => break,
                }
                continue;
            }
            channels.insert(b[i + 6]);
            let len = u32::from_le_bytes(b[i + 12..i + 16].try_into().unwrap()) as usize;
            frames += 1;
            if len < 24 {
                break;
            }
            i += len;
        }
        println!(
            "{p}: {} bytes, {frames} frames, {breaks} breaks, channels {channels:?}",
            b.len()
        );
    }
}
