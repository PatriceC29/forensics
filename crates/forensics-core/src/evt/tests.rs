use super::*;
use crate::datasource::memory::BytesSource;

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(|u| u.to_le_bytes())
        .collect()
}

/// A record the way Windows XP writes it.
fn record(number: u32, id: u32, kind: u16, source: &str, strings: &[&str]) -> Vec<u8> {
    let sid: Vec<u8> = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0].to_vec();
    let mut body = utf16z(source);
    body.extend(utf16z("PC"));
    while !(56 + body.len()).is_multiple_of(4) {
        body.push(0);
    }
    let sid_at = 56 + body.len();
    body.extend(&sid);
    let strings_at = 56 + body.len();
    for s in strings {
        body.extend(utf16z(s));
    }
    while !(56 + body.len()).is_multiple_of(4) {
        body.push(0);
    }
    let data_at = 56 + body.len();
    let data = [0xDE, 0xAD, 0xBE, 0xEF];
    body.extend(data);
    let size = 56 + body.len() + 4;
    let mut r = Vec::new();
    for v in [
        size as u32,
        0x654C_664C,
        number,
        1_425_000_000 + number,
        1_425_000_001 + number,
        id,
    ] {
        r.extend(v.to_le_bytes());
    }
    r.extend(kind.to_le_bytes());
    r.extend((strings.len() as u16).to_le_bytes());
    r.extend(7u16.to_le_bytes());
    r.extend(0u16.to_le_bytes());
    for v in [
        0u32,
        strings_at as u32,
        sid.len() as u32,
        sid_at as u32,
        data.len() as u32,
        data_at as u32,
    ] {
        r.extend(v.to_le_bytes());
    }
    r.extend(&body);
    r.extend((size as u32).to_le_bytes());
    r
}

fn eof(first: u32, end: u32, next: u32, oldest: u32) -> Vec<u8> {
    let mut e = Vec::new();
    for v in [
        0x28u32,
        0x1111_1111,
        0x2222_2222,
        0x3333_3333,
        0x4444_4444,
        first,
        end,
        next,
        oldest,
        0x28,
    ] {
        e.extend(v.to_le_bytes());
    }
    e
}

fn header(first: u32, end: u32, next: u32, oldest: u32, size: u32, flags: u32) -> Vec<u8> {
    let mut h = Vec::new();
    for v in [
        0x30u32,
        0x654C_664C,
        1,
        1,
        first,
        end,
        next,
        oldest,
        size,
        flags,
        604_800,
        0x30,
    ] {
        h.extend(v.to_le_bytes());
    }
    h
}

fn open(file: Vec<u8>) -> Evt {
    Evt::open(Arc::new(BytesSource::new(file))).unwrap()
}

fn all(evt: &Evt) -> Vec<EvtRecord> {
    let mut out = Vec::new();
    evt.records(&mut |r| {
        out.push(r);
        true
    });
    out
}

#[test]
fn a_plain_log_gives_its_records_in_order() {
    let a = record(1, 0x4000_03E8, 4, "LoadPerf", &["one", "two"]);
    let b = record(2, 0xC000_0001, 1, "Service", &["x"]);
    let end = 0x30 + a.len() + b.len();
    let mut f = header(0x30, end as u32, 3, 1, 0x1000, 8);
    f.extend(&a);
    f.extend(&b);
    f.extend(eof(0x30, end as u32, 3, 1));
    f.resize(0x1000, 0);
    let recs = all(&open(f));
    assert_eq!(recs.len(), 2);
    let r = &recs[0];
    assert_eq!(
        (r.number, r.event_id(), r.kind_name(), r.source.as_str()),
        (1, 1000, "Information", "LoadPerf")
    );
    assert_eq!(r.computer, "PC");
    assert_eq!(r.user_sid, "S-1-5-18");
    assert_eq!(r.strings, ["one", "two"]);
    assert_eq!(r.data, [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(r.generated.as_deref(), Some("2015-02-27 01:20:01"));
    assert_eq!(recs[1].kind_name(), "Error");
    assert!(recs.iter().all(|r| r.live));
}

#[test]
fn a_wrapped_log_is_read_from_its_oldest_record_and_keeps_the_dropped_ones() {
    // Records 4 and 5 were written over 1 and 2; 3 is the oldest left; the
    // rest of record 2 and a whole old record 6' (dropped) remain after the end.
    let recs: Vec<Vec<u8>> = (3..=5)
        .map(|n| record(n, 100 + n, 4, "S", &["s"]))
        .collect();
    let old = record(2, 102, 4, "Old", &["gone"]);
    let size = recs[0].len();
    let file_len = 0x30 + 2 * size + old.len() + 0x28 + size / 2;
    let mut f = header(0, 0, 6, 3, file_len as u32, 2);
    // 4 and 5 first (after the header), then the EOF record, then a dropped
    // record, then 3 at the end.
    let end = 0x30 + 2 * size;
    f.extend(&recs[1]);
    f.extend(&recs[2]);
    f.extend(eof(end as u32 + 0x28 + old.len() as u32, end as u32, 6, 3));
    f.extend(&old);
    let first = f.len();
    f.extend(&recs[0]);
    f.resize(first + recs[0].len(), 0);
    let mut f2 = header(first as u32, end as u32, 6, 3, f.len() as u32, 2);
    f2.extend(&f[0x30..]);
    let evt = open(f2);
    let got = all(&evt);
    let numbers: Vec<(u32, bool)> = got.iter().map(|r| (r.number, r.live)).collect();
    assert_eq!(numbers, [(3, true), (4, true), (5, true), (2, false)]);
    assert_eq!(got[3].source, "Old");
}

#[test]
fn damaged_logs_never_panic() {
    let a = record(1, 1, 4, "S", &["a", "b"]);
    let end = 0x30 + a.len();
    let mut f = header(0x30, end as u32, 2, 1, 0x400, 2);
    f.extend(&a);
    f.extend(eof(0x30, end as u32, 2, 1));
    f.resize(0x400, 0);
    for cut in 0..f.len().min(300) {
        if let Ok(e) = Evt::open(Arc::new(BytesSource::new(f[..cut].to_vec()))) {
            e.records(&mut |_| true);
        }
    }
    let mut seed = 0x1234_5678u32;
    for _ in 0..500 {
        let mut g = f.clone();
        for _ in 0..6 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = (seed >> 8) as usize % g.len();
            g[i] = (seed >> 24) as u8;
        }
        if let Ok(e) = Evt::open(Arc::new(BytesSource::new(g))) {
            e.records(&mut |_| true);
        }
    }
}

/// `FORENSICS_EVT_DIR` (a folder of `.evt` files) `FORENSICS_EVT_OUT` (a
/// folder): writes, for each log, `<name>.txt` with one line a record
/// (`number|event id|time created (UTC, ISO)|source|live`), to compare with
/// what Windows' own reader says (`Get-WinEvent -Path`).
#[test]
#[ignore]
fn real_evt_logs_listed() {
    let (Ok(dir), Ok(out)) = (
        std::env::var("FORENSICS_EVT_DIR"),
        std::env::var("FORENSICS_EVT_OUT"),
    ) else {
        return;
    };
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(evt) = Evt::open(Arc::new(BytesSource::new(std::fs::read(e.path()).unwrap())))
        else {
            println!("{name}: not an event log");
            continue;
        };
        let mut lines = String::new();
        let (mut live, mut dead) = (0, 0);
        let broken = evt.records(&mut |r| {
            if r.live {
                live += 1;
            } else {
                dead += 1;
            }
            lines.push_str(&format!(
                "{}|{}|{}|{}|{}\n",
                r.number,
                r.event_id(),
                r.generated.clone().unwrap_or_default().replace(' ', "T"),
                r.source,
                r.live
            ));
            true
        });
        println!(
            "{name}: {live} in the log, {dead} recovered, {broken} breaks (wrapped {}, dirty {})",
            evt.wrapped, evt.dirty
        );
        std::fs::write(
            std::path::Path::new(&out).join(format!("{name}.txt")),
            lines,
        )
        .unwrap();
    }
}
