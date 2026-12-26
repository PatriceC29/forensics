use super::*;
use crate::datasource::memory::BytesSource;

fn entries(bytes: &[u8]) -> Vec<Entry> {
    let src = BytesSource::new(bytes.to_vec());
    let mut out = Vec::new();
    let n = scan(&src, &mut |e| {
        out.push(e);
        true
    });
    assert_eq!(n as usize, out.len());
    out
}

fn text<'a>(bytes: &'a [u8], e: &Entry) -> &'a str {
    std::str::from_utf8(&bytes[e.body as usize..e.end as usize]).unwrap()
}

#[test]
fn messages_are_split_at_envelope_lines_only() {
    let mbox = b"From - Wed Oct  7 10:03:11 2026\nSubject: one\n\nbody one\n>From not a separator\nFrom bad line without a time\nlast\n\nFrom me@x.org Thu Oct  8 11:04:12 2026\r\nSubject: two\r\n\r\nbody two\r\n\r\nFrom - Fri Oct  9 12:05:13 2026\nSubject: three\n\n";
    let e = entries(mbox);
    assert_eq!(e.len(), 3);
    assert_eq!(
        text(mbox, &e[0]),
        "Subject: one\n\nbody one\n>From not a separator\nFrom bad line without a time\nlast\n"
    );
    assert_eq!(text(mbox, &e[1]), "Subject: two\r\n\r\nbody two\r\n");
    assert_eq!(text(mbox, &e[2]), "Subject: three\n");
    assert_eq!(e[0].start, 0);
    assert!(e[1].start > e[0].end);
}

#[test]
fn what_is_not_an_mbox_has_no_message() {
    assert!(entries(b"").is_empty());
    // Opening on a header counts as a message without its envelope line.
    assert_eq!(entries(b"Subject: loose\n\nno envelope\n").len(), 1);
    assert!(entries(b"no header shape\n\ntext\n").is_empty());
    let src = BytesSource::new(b"From - Wed Oct  7 10:03:11 2026\nX: y\n".to_vec());
    assert!(looks_like_mbox(&src));
    assert!(!looks_like_mbox(&BytesSource::new(b"PK\x03\x04".to_vec())));
}

/// A line cut by a block boundary is still one line: build a file whose
/// envelope lines straddle the 1 MiB reads.
#[test]
fn an_envelope_cut_by_a_block_boundary_is_found() {
    let mut mbox = Vec::new();
    let mut starts = Vec::new();
    let mut i = 0;
    while mbox.len() < 3 * BLOCK {
        starts.push(mbox.len());
        mbox.extend(
            format!(
                "From - Wed Oct  7 10:03:{:02} 2026\nSubject: {i}\n\n",
                i % 60
            )
            .bytes(),
        );
        mbox.extend(vec![b'x'; 70_000 + (i % 7) * 31]);
        mbox.extend(b"\n\n");
        i += 1;
    }
    let e = entries(&mbox);
    assert_eq!(e.len(), starts.len());
    for (entry, start) in e.iter().zip(&starts) {
        assert_eq!(entry.start as usize, *start);
    }
    // Stopping early stops.
    let src = BytesSource::new(mbox);
    let mut seen = 0;
    scan(&src, &mut |_| {
        seen += 1;
        seen < 2
    });
    assert_eq!(seen, 2);
}

/// Seen on a real profile: a draft's envelope is a bare `From `, and an IMAP
/// folder cache can open straight on the first message's headers.
#[test]
fn a_bare_envelope_and_a_missing_first_one_are_read() {
    let draft = b"From \r\nMessage-ID: <a@x>\r\n\r\nbody\r\n";
    assert_eq!(entries(draft).len(), 1);
    let cache = b"Delivered-To: a@x\r\nSubject: one\r\n\r\nbody\r\n\r\nFrom - Mon Feb 12 06:21:58 2024\r\nSubject: two\r\n\r\nbody\r\n";
    let e = entries(cache);
    assert_eq!(e.len(), 2);
    assert_eq!(e[0].body, 0);
    assert!(text(cache, &e[0]).starts_with("Delivered-To"));
    assert!(text(cache, &e[1]).starts_with("Subject: two"));
}

/// A real IMAP cache held many messages with no envelope line at all: they
/// are told apart by their first header after a blank line.
#[test]
fn messages_without_envelopes_are_split_at_their_first_header() {
    let file = b"Delivered-To: a@x\r\nSubject: one\r\n\r\nbody\r\nDelivered-To: not a start\r\n\r\nDelivered-To: b@x\r\nSubject: two\r\n\r\nbody2\r\n";
    let e = entries(file);
    assert_eq!(e.len(), 2);
    assert!(text(file, &e[0]).contains("not a start"));
    assert!(text(file, &e[1]).starts_with("Delivered-To: b@x"));
    assert_eq!(e[1].body, e[1].start);
}

/// `FORENSICS_MAILBOX=<an mbox file>`: how fast the file is cut into messages,
/// with nothing done to them (a probe: `--ignored --nocapture`, release).
#[test]
#[ignore]
fn probe_scan_speed() {
    let Ok(path) = std::env::var("FORENSICS_MAILBOX") else {
        return;
    };
    let source =
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap();
    let size = source.len();
    let t = std::time::Instant::now();
    let mut messages = 0u64;
    scan(&source, &mut |_| {
        messages += 1;
        true
    });
    let took = t.elapsed();
    println!(
        "SCAN {size} bytes, {messages} messages in {took:?}: {:.0} MB/s",
        size as f64 / took.as_secs_f64() / 1e6
    );
}

/// A line longer than a block, whose part in the next block starts like an
/// envelope (`From x … 12:34 …`): it is the end of that line, not a message.
#[test]
fn the_tail_of_a_line_too_long_is_no_envelope() {
    let head = b"From - Wed Oct  7 10:03:11 2026\nSubject: one\n\n".to_vec();
    let mut mbox = head.clone();
    mbox.extend(std::iter::repeat_n(b'x', BLOCK - head.len()));
    mbox.extend(b"From y@z.org Thu Oct  8 11:04:12 2026 still the same line\nend\n");
    assert_eq!(entries(&mbox).len(), 1);
}
