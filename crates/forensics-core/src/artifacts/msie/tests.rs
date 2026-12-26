use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

fn ft(unix: u64) -> [u8; 8] {
    ((unix + 11_644_473_600) * 10_000_000).to_le_bytes()
}

/// A URL record of `blocks` blocks.
fn url(blocks: usize, location: &str, a: u64, b: u64, data_at: usize, data: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; blocks * BLOCK];
    put(&mut r, 0, b"URL ");
    put(&mut r, 4, &(blocks as u32).to_le_bytes());
    put(&mut r, 8, &ft(a));
    put(&mut r, 16, &ft(b));
    put(&mut r, 52, &0x68u32.to_le_bytes());
    put(&mut r, 68, &(data_at as u32).to_le_bytes());
    put(&mut r, 72, &(data.len() as u32).to_le_bytes());
    put(&mut r, 84, &3u32.to_le_bytes());
    put(&mut r, 0x68, location.as_bytes());
    put(&mut r, data_at, data);
    r
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A history, a cookie, a cached file and a deleted visit (block not allocated).
fn index() -> Vec<u8> {
    let records = [
        (
            url(
                4,
                "Visited: Alice@http://example.org/a",
                1_700_000_000,
                1_700_000_100,
                0xd8,
                &[&[0x2C, 0, 0x10, 0x1F][..], &utf16("Example page")].concat(),
            ),
            true,
        ),
        (
            url(
                2,
                "Cookie:alice@example.org/",
                1_700_000_200,
                1_700_000_300,
                0x90,
                b"",
            ),
            true,
        ),
        (
            url(
                3,
                "http://example.org/logo.png",
                1_700_000_400,
                1_700_000_500,
                0xcc,
                b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n",
            ),
            true,
        ),
        (
            url(
                2,
                "Visited: Alice@http://gone.example/",
                1_700_000_600,
                1_700_000_600,
                0x90,
                b"",
            ),
            false,
        ),
    ];
    let mut f = vec![0u8; BASE + BLOCK];
    f[..28].copy_from_slice(b"Client UrlCache MMF Ver 5.2\0");
    let mut blocks = 1;
    let mut bitmap = vec![0u8; 8];
    bitmap[0] |= 1; // the hash block
    f[BASE..BASE + 4].copy_from_slice(b"HASH");
    f[BASE + 4..BASE + 8].copy_from_slice(&1u32.to_le_bytes());
    let mut set = |first: usize, n: usize, live: bool| {
        if live {
            for b in first..first + n {
                bitmap[b / 8] |= 1 << (b % 8);
            }
        }
    };
    for (rec, live) in &records {
        let n = rec.len() / BLOCK;
        set(blocks, n, *live);
        f.extend(rec);
        blocks += n;
    }
    f[0x24..0x28].copy_from_slice(&(blocks as u32).to_le_bytes());
    f[BITMAP..BITMAP + bitmap.len()].copy_from_slice(&bitmap);
    f
}

fn rows(b: Vec<u8>) -> Vec<NewArtifact> {
    let none = |_: &str| None;
    let input = Input {
        path: "/Documents and Settings/Alice/Local Settings/History/History.IE5/index.dat",
        source: Arc::new(BytesSource::new(b)),
        sibling: &none,
    };
    read(&input).unwrap()
}

#[test]
fn history_cookies_cache_and_deleted_entries_are_told_apart() {
    let r = rows(index());
    assert_eq!(r.len(), 4);
    let text = |i: usize, k: &str| {
        r[i].data
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    assert_eq!(text(0, "entry_type").as_deref(), Some("visited"));
    assert_eq!(text(0, "user").as_deref(), Some("Alice"));
    assert_eq!(text(0, "url").as_deref(), Some("http://example.org/a"));
    assert_eq!(text(0, "title").as_deref(), Some("Example page"));
    assert_eq!(
        text(0, "last_visit").as_deref(),
        Some("2023-11-14 22:15:00")
    );
    assert_eq!(r[0].data["visits"], 3);
    assert!(text(0, "state").is_none());
    assert_eq!(text(1, "entry_type").as_deref(), Some("cookie"));
    assert_eq!(text(1, "url").as_deref(), Some("example.org/"));
    assert_eq!(text(2, "entry_type").as_deref(), Some("cached file"));
    assert_eq!(text(2, "response").as_deref(), Some("HTTP/1.1 200 OK"));
    assert_eq!(text(2, "content_type").as_deref(), Some("image/png"));
    assert_eq!(text(3, "entry_type").as_deref(), Some("visited"));
    assert!(text(3, "state").unwrap().starts_with("recovered"));
}

#[test]
fn daily_history_times_are_local() {
    let mut b = index();
    // Rewrite the first location as a daily container's.
    let at = BASE + BLOCK + 0x68;
    b[at..at + 60].fill(0);
    let loc = b":2018102520181026: Alice@http://example.org/a";
    b[at..at + loc.len()].copy_from_slice(loc);
    let r = rows(b);
    assert_eq!(r[0].data["entry_type"], "daily/weekly history");
    assert!(r[0].data.contains_key("last_visit_local"));
    assert!(!r[0].data.contains_key("last_visit"));
}

#[test]
fn damaged_indexes_never_panic() {
    let b = index();
    for cut in (0..b.len()).step_by(37) {
        let _ = rows(b[..cut].to_vec());
    }
    let mut seed = 7u32;
    for _ in 0..300 {
        let mut c = b.clone();
        for _ in 0..8 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = BASE + (seed >> 8) as usize % (c.len() - BASE);
            c[i] = (seed >> 24) as u8;
        }
        let _ = rows(c);
    }
}
