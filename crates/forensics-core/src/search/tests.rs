use std::sync::Mutex;

use super::*;
use crate::datasource::memory::BytesSource;

fn hits(data: Vec<u8>, query: &RawQuery, threads: usize) -> Vec<RawHit> {
    let source = BytesSource::new(data);
    let found = Mutex::new(Vec::new());
    scan(
        &source,
        0..source.len(),
        query,
        threads,
        &CancellationToken::new(),
        &|h| {
            found.lock().unwrap().push(h);
            true
        },
        &|_| {},
    )
    .unwrap();
    let mut found = found.into_inner().unwrap();
    found.sort_by_key(|h| h.offset);
    found
}

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_text_is_found_in_each_ticked_encoding_and_says_which() {
    let mut data = b"..R\xc3\xa9gl\xc3\xa9e..".to_vec(); // UTF-8 "Réglée"
    let at_utf16 = data.len();
    data.extend("RÉGLÉE".encode_utf16().flat_map(u16::to_le_bytes));
    let at_1252 = data.len();
    data.extend(b"r\xe9gl\xe9e"); // Windows-1252 "réglée"
    data.extend(b"reglee"); // no accent: no match
    let query = RawQuery::text(
        "réglée",
        false,
        &ids(&["utf-8", "utf-16le", "windows-1252"]),
    )
    .unwrap();
    let found = hits(data, &query, 2);
    let got: Vec<(u64, &str)> = found
        .iter()
        .map(|h| (h.offset, h.encodings.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            (2, "utf-8"),
            (at_utf16 as u64, "utf-16le"),
            (at_1252 as u64, "windows-1252")
        ]
    );
}

#[test]
fn ascii_text_is_one_hit_in_every_encoding_it_reads_as() {
    let query = RawQuery::text("Facture", true, &ids(&["utf-8", "windows-1252"])).unwrap();
    let found = hits(b"xx Facture facture".to_vec(), &query, 1);
    assert_eq!(found.len(), 1, "case-sensitive");
    assert_eq!(found[0].encodings, "utf-8,windows-1252");
}

#[test]
fn a_hit_across_two_slices_is_found_once() {
    let mut data = vec![b'.'; SLICE as usize * 2 + 10];
    let at = SLICE as usize - 3;
    data[at..at + 6].copy_from_slice(b"marker");
    let query = RawQuery::text("MARKER", false, &ids(&["utf-8"])).unwrap();
    let found = hits(data, &query, 4);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].offset, at as u64);
}

/// A pattern that overlaps itself across a slice edge: two slices each find
/// it, one hit is kept -- as one reading finds -- on any number of threads.
#[test]
fn a_self_overlapping_match_across_two_slices_is_found_once() {
    let mut data = vec![b'.'; SLICE as usize * 2 + 10];
    let at = SLICE as usize - 1;
    data[at..at + 3].copy_from_slice(b"aaa");
    let query = RawQuery::text("aa", true, &ids(&["utf-8"])).unwrap();
    for threads in [1, 4] {
        let found = hits(data.clone(), &query, threads);
        let offsets: Vec<u64> = found.iter().map(|h| h.offset).collect();
        assert_eq!(offsets, [at as u64], "{threads} threads");
    }
}

#[test]
fn an_encoding_without_the_character_is_left_out_and_said() {
    let query = RawQuery::text("€uro", false, &ids(&["ibm437", "windows-1252"])).unwrap();
    assert_eq!(query.skipped, vec!["ibm437".to_string()]);
    let found = hits(b"..\x80uro..".to_vec(), &query, 1);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].encodings, "windows-1252");
    assert!(RawQuery::text("€", false, &ids(&["ibm437"])).is_err());
}

#[test]
fn a_byte_sequence_is_found_as_is() {
    let query = RawQuery::hex(&parse_hex_pattern("4D 5A 90 00").unwrap()).unwrap();
    let found = hits(b"..MZ\x90\x00..mz\x90\x00".to_vec(), &query, 1);
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].offset, found[0].len, found[0].encodings.as_str()),
        (2, 4, HEX)
    );
}

#[test]
fn every_offered_encoding_encodes_and_decodes_plain_letters() {
    for e in ENCODINGS {
        let bytes: Vec<u8> = "Az"
            .chars()
            .flat_map(|c| encode_char(e.id, c).unwrap())
            .collect();
        assert_eq!(decode(e.id, &bytes), "Az", "{}", e.id);
    }
}

#[test]
fn a_search_stops_when_asked() {
    let query = RawQuery::text("a", true, &ids(&["utf-8"])).unwrap();
    let source = BytesSource::new(vec![b'a'; 1000]);
    let n = Mutex::new(0);
    scan(
        &source,
        0..1000,
        &query,
        1,
        &CancellationToken::new(),
        &|_| {
            *n.lock().unwrap() += 1;
            *n.lock().unwrap() < 10
        },
        &|_| {},
    )
    .unwrap();
    assert_eq!(*n.lock().unwrap(), 10);
}

#[test]
fn parse_hex_pattern_accepts_spaced_and_compact_forms() {
    assert_eq!(
        parse_hex_pattern("4D 5A 90 00").unwrap(),
        vec![0x4D, 0x5A, 0x90, 0x00]
    );
    assert_eq!(
        parse_hex_pattern("4d5a9000").unwrap(),
        vec![0x4D, 0x5A, 0x90, 0x00]
    );
    assert!(parse_hex_pattern("4D5").is_err());
    assert!(parse_hex_pattern("ZZZZ").is_err());
    assert!(parse_hex_pattern("").is_err());
}

/// `FORENSICS_SEARCH_SPEED=<image.E01>`: a text search over the first 4 GiB
/// of the image on 1, 2, 4 and 8 threads, with the throughput of each.
#[test]
#[ignore = "needs a real image"]
fn real_search_throughput() {
    use crate::datasource::ewf_image::EwfDataSource;
    let Ok(path) = std::env::var("FORENSICS_SEARCH_SPEED") else {
        return;
    };
    let source = EwfDataSource::open(std::path::Path::new(&path)).unwrap();
    let len = (4u64 << 30).min(source.len());
    let query = RawQuery::text("el wadi", false, &ids(&["utf-8", "utf-16le"])).unwrap();
    for threads in [1, 2, 4, 8] {
        let started = std::time::Instant::now();
        let found = std::sync::atomic::AtomicU64::new(0);
        scan(
            &source,
            0..len,
            &query,
            threads,
            &CancellationToken::new(),
            &|_| {
                found.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            },
            &|_| {},
        )
        .unwrap();
        let secs = started.elapsed().as_secs_f64();
        println!(
            "{threads} threads: {secs:.1} s, {:.0} MB/s, {} hits",
            len as f64 / 1e6 / secs,
            found.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
}

/// A range past what the source holds (a partition larger than the image cut
/// short) is counted as unreadable, never as searched.
#[test]
fn bytes_the_source_does_not_hold_are_unreadable() {
    let source = BytesSource::new(vec![0u8; 1000]);
    let query = RawQuery::hex(&[0xAB]).unwrap();
    let missing = scan(
        &source,
        0..5000,
        &query,
        2,
        &CancellationToken::new(),
        &|_| true,
        &|_| {},
    )
    .unwrap();
    assert_eq!(missing, 4000);
}
