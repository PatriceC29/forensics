use super::*;
use crate::datasource::memory::BytesSource;

use super::fixture::{catalog_row, file, page, PS};

/// A row of table "T": a fixed long (7), a variable text, a tagged long text.
fn row(n: i32, plain: &str, wide: &str) -> Vec<u8> {
    let mut r = vec![1, 128, 9, 0];
    r.extend(n.to_le_bytes());
    r.push(0); // null bitmap
    r.extend((plain.len() as u16).to_le_bytes());
    r.extend(plain.as_bytes());
    // Tagged: one entry (column 256, extended-info flag, value at 4).
    r.extend(256u16.to_le_bytes());
    r.extend((0x4000u16 | 4).to_le_bytes());
    r.push(1);
    r.extend(wide.encode_utf16().flat_map(u16::to_le_bytes));
    r
}

fn database() -> Vec<u8> {
    let key = |n: u8| vec![0x80, 0, 0, n];
    let catalog = vec![
        (key(1), catalog_row(10, 1, 10, 5, 0, 0, "T")),
        (key(2), catalog_row(10, 2, 1, 4, 0, 4, "N")),
        (key(3), catalog_row(10, 2, 128, 10, 1252, 0, "Plain")),
        (key(4), catalog_row(10, 2, 256, 12, 1200, 0, "Wide")),
    ];
    // The table's tree: a branch page (5) over two leaves (6, 7).
    let branch = vec![
        (key(1), 6u32.to_le_bytes().to_vec()),
        (key(3), 7u32.to_le_bytes().to_vec()),
    ];
    file(&[
        (4, page(3, &catalog)),
        (5, page(1 | 4, &branch)),
        (
            6,
            page(
                2,
                &[
                    (key(1), row(7, "abc", "héllo")),
                    (key(2), row(8, "def", "wörld")),
                ],
            ),
        ),
        (7, page(2, &[(key(3), row(9, "ghi", "日本"))])),
    ])
}

fn open(bytes: Vec<u8>) -> Result<Database, ForensicsError> {
    Database::open(Arc::new(BytesSource::new(bytes)))
}

#[test]
fn a_catalog_and_a_table_over_two_leaves_are_read() {
    let db = open(database()).unwrap();
    assert!(db.clean());
    let t = db.table("T").expect("table T");
    let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["N", "Plain", "Wide"]);
    let mut rows = Vec::new();
    db.scan(t, &mut |r| {
        rows.push(r.to_vec());
        true
    })
    .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0][0], Some(Value::Int(7)));
    assert_eq!(rows[0][1], Some(Value::Text("abc".into())));
    assert_eq!(rows[0][2], Some(Value::Text("héllo".into())));
    assert_eq!(rows[2][2], Some(Value::Text("日本".into())));
    // A scan stops when asked.
    let mut n = 0;
    db.scan(t, &mut |_| {
        n += 1;
        false
    })
    .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn what_is_not_an_ese_database_is_refused() {
    assert!(open(vec![0; 8192]).is_err());
    assert!(open(b"SQLite format 3\0".to_vec()).is_err());
    assert!(open(Vec::new()).is_err());
}

#[test]
fn a_damaged_database_is_refused_not_panicked_on() {
    let good = database();
    for n in 0..good.len().min(40_000) {
        let _ = open(good[..n].to_vec());
    }
    // A byte flipped anywhere in the pages that matter.
    for n in (4 * PS..9 * PS).step_by(3) {
        let mut f = good.clone();
        f[n] ^= 0xff;
        if let Ok(db) = open(f) {
            for t in db.tables() {
                let _ = db.scan(t, &mut |_| true);
            }
        }
    }
    // A tree that loops on itself ends.
    let mut f = good.clone();
    let looped = page(1 | 4, &[(vec![0x80, 0, 0, 1], 5u32.to_le_bytes().to_vec())]);
    f[6 * PS..7 * PS].copy_from_slice(&looped);
    let db = open(f).unwrap();
    assert!(db.scan(db.table("T").unwrap(), &mut |_| true).is_err());
}

/// `FORENSICS_ESE=<a .edb / store.vol / .dat>`: the tables with their column
/// counts and the number of rows (printed with `--nocapture`).
#[test]
#[ignore]
fn real_database_reads() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    println!("clean: {}", db.clean());
    for t in db.tables() {
        let mut n = 0usize;
        let r = db.scan(t, &mut |_| {
            n += 1;
            true
        });
        println!(
            "{} ({} columns): {n} rows {}",
            t.name,
            t.columns.len(),
            if r.is_err() { "(scan error)" } else { "" }
        );
    }
}

/// `FORENSICS_ESE=<Windows.edb>`: the property store's columns of interest
/// and the first rows' values, to read the index's naming.
#[test]
#[ignore]
fn real_windows_search_columns() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db.table("SystemIndex_PropertyStore").unwrap();
    let wanted = [
        "Thumbnail",
        "ItemUrl",
        "ItemPathDisplay",
        "System_Size",
        "DateModified",
        "DateCreated",
        "DateAccessed",
        "FileOwner",
        "ComputerName",
        "WorkID",
    ];
    let cols: Vec<usize> = t
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| wanted.iter().any(|w| c.name.contains(w)))
        .map(|(i, _)| i)
        .collect();
    for &i in &cols {
        let c = &t.columns[i];
        println!(
            "col {} id {} type {} offset {} length {} {}",
            i, c.id, c.ctype, c.offset, c.length, c.name
        );
    }
    let mut n = 0;
    db.scan(t, &mut |row| {
        if n < 4 {
            for &i in &cols {
                println!("  row {n} {}: {:?}", t.columns[i].name, row[i]);
            }
        }
        n += 1;
        n < 4
    })
    .unwrap();
}

#[test]
#[ignore]
fn real_tagged_stats() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db
        .table(&std::env::var("FORENSICS_ESE_TABLE").unwrap())
        .unwrap();
    for line in db.tagged_samples(t) {
        println!("{line}");
    }
    for (k, n) in db.tagged_stats(t) {
        println!("type {} entryflags {} first {:#04x}: {n}", k.0, k.1, k.2);
    }
}

#[test]
fn seven_bit_text_is_unpacked() {
    // "folder" and a 32-character path, packed as ESE does (header 0x1x).
    let widened = |t: &[u8]| t.iter().flat_map(|&b| [b, 0]).collect::<Vec<u8>>();
    assert_eq!(
        decompress(&[0x11, 0xe6, 0x37, 0x9b, 0x5c, 0x96, 0x03], None).unwrap(),
        widened(b"folder")
    );
    // Scheme 1 (header 0x08 | n): ASCII text, not widened.
    assert_eq!(
        decompress(&[0x09, 0xe6, 0x37, 0x9b, 0x5c, 0x96, 0x03], None).unwrap(),
        b"folder"
    );
    let path = hex_bytes("431d172a7f9fe5e136314c0f739be9b1fc3d7f9be9dc6bda4d7edfe7");
    let packed = [&[0x17u8][..], &path].concat();
    assert_eq!(
        decompress(&packed, None).unwrap(),
        widened(b"C:\\ProgramData\\Microsoft\\Windows")
    );
    // An unknown scheme, or nothing at all, is nothing.
    assert!(decompress(&[0x20, 1, 2], None).is_none());
    assert!(decompress(&[], None).is_none());
}

#[test]
fn xpress_is_unpacked() {
    // Flag word 0x1000_0000 read from its top bit: three literals (a, b, c),
    // then -- the fourth item -- a match of distance 3 and length 3 + 3.
    let flags: u32 = 0x1000_0000;
    let mut data = flags.to_le_bytes().to_vec();
    data.extend_from_slice(b"abc");
    data.extend_from_slice(&((2u16 << 3) | 3).to_le_bytes());
    assert_eq!(xpress(&data, 9).unwrap(), b"abcabcabc");
    // A match reaching before the start is refused, so is truncated data.
    let mut bad = 0x8000_0000u32.to_le_bytes().to_vec();
    bad.extend_from_slice(&((5u16 << 3) | 1).to_le_bytes());
    assert!(xpress(&bad, 4).is_none());
    assert!(xpress(&data[..6], 9).is_none());
    // In ESE: header 0x18, the size (two bytes), the stream.
    let mut value = vec![0x18, 9, 0];
    value.extend_from_slice(&data);
    assert_eq!(decompress(&value, None).unwrap(), b"abcabcabc");
    // More than the stream holds is refused.
    assert!(decompress(&value, Some(20)).is_none());
}

#[test]
fn lz4_is_unpacked() {
    // "abcd" then a match of distance 4 and length 8 (token 0x44).
    let block = [0x44, b'a', b'b', b'c', b'd', 4, 0];
    assert_eq!(lz4_block(&block, 12).unwrap(), b"abcdabcdabcd");
    // In ESE: header 0x38, the size, the block; a wrong size is refused.
    let mut value = vec![0x38, 12, 0];
    value.extend_from_slice(&block);
    assert_eq!(decompress(&value, None).unwrap(), b"abcdabcdabcd");
    assert!(decompress(&value, Some(30)).is_none());
    // A distance before the start, or a cut sequence, is refused.
    assert!(lz4_block(&[0x44, b'a', b'b', b'c', b'd', 9, 0], 12).is_none());
    assert!(lz4_block(&block[..5], 12).is_none());
}

fn hex_bytes(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn tagged_values_of_a_large_page_database_carry_a_flag_byte() {
    let text = Column {
        id: 256,
        name: "t".into(),
        ctype: 12,
        offset: 0,
        length: 0,
        codepage: 1200,
    };
    let raw = |value: Vec<u8>| Raw {
        columns: Vec::new(),
        tagged: vec![(256, 0, value)],
        extended: true,
    };
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    // Plain (flag 1), 7-bit compressed (flag 3, widened to UTF-16), a long
    // value's id (flag 5): its bytes from the long-value tree, else raw.
    let none = |_: u32| None;
    let plain = raw([&[1u8][..], &utf16("Menu")].concat());
    assert_eq!(plain.value(&text, &none).unwrap().as_text(), Some("Menu"));
    let packed = raw(vec![3, 0x17, 0xe6, 0x37, 0x9b, 0x5c, 0x96, 0x03]);
    assert_eq!(
        packed.value(&text, &none).unwrap().as_text(),
        Some("folder")
    );
    let key = raw(vec![5, 0x28, 0, 0, 0]);
    assert!(matches!(key.value(&text, &none), Some(Value::Bytes(b)) if b.len() == 5));
    let long = |lid: u32| (lid == 0x28).then(|| utf16("A long text"));
    assert_eq!(
        key.value(&text, &long).unwrap().as_text(),
        Some("A long text")
    );
}

/// `FORENSICS_ESE=<a 32 KiB-page database>`: random damage never panics nor
/// hangs.
#[test]
#[ignore]
fn real_damaged_large_page_database_never_panics() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let good = std::fs::read(path).unwrap();
    let mut seed = 0x9E3779B9u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    for round in 0..60 {
        let mut f = good.clone();
        for _ in 0..1 + next() % 64 {
            let at = next() % f.len();
            f[at] = next() as u8;
        }
        if round % 3 == 0 {
            f.truncate(next() % good.len());
        }
        let src = Arc::new(crate::datasource::memory::BytesSource::new(f));
        if let Ok(db) = Database::open(src) {
            for t in db.tables() {
                let _ = db.scan(t, &mut |_| true);
            }
        }
    }
}

/// `FORENSICS_ESE_DIR`: every database of a folder, its page size and what
/// its tagged values are made of (the flag bytes), to see what is left unread.
#[test]
#[ignore]
fn real_ese_survey() {
    let dir = std::env::var("FORENSICS_ESE_DIR").expect("FORENSICS_ESE_DIR");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let src =
            Arc::new(crate::datasource::file_source::FileDataSource::open(&e.path()).unwrap());
        let db = match Database::open(src) {
            Ok(db) => db,
            Err(err) => {
                println!("{name}: {err}");
                continue;
            }
        };
        println!(
            "{name}: page {} clean {} tables {}",
            db.page_size,
            db.clean(),
            db.tables().len()
        );
        for ((ext, ctype, first, second), n) in db.survey() {
            if first == 254 || first == 0 || (first == 1 && ctype != 11 && ctype != 12) {
                continue;
            }
            println!("   ext {ext} type {ctype} flag {first:#04x} comp {second:#04x}: {n}");
        }
    }
}

/// `FORENSICS_ESE=<db>`: the tables of a database with the number of their columns.
#[test]
#[ignore]
fn real_ese_tables() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    for t in db.tables() {
        println!("table {} ({} columns)", t.name, t.columns.len());
    }
}

/// `FORENSICS_ESE=<db>` `FORENSICS_ESE_TABLE=<table>`: the first records of the
/// table's long-value tree (key and data, hex).
#[test]
#[ignore]
fn real_long_value_tree() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db
        .table(&std::env::var("FORENSICS_ESE_TABLE").unwrap())
        .unwrap();
    println!("lv root {:?}", t.long_values);
    let Some(root) = t.long_values else { return };
    let mut n = 0;
    db.walk_for_test(root, &mut |k, d| {
        if n < 12 {
            let h = |b: &[u8]| {
                b.iter()
                    .take(24)
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>()
            };
            println!(
                "key {} (len {}) data len {} {}",
                h(k),
                k.len(),
                d.len(),
                h(d)
            );
        }
        n += 1;
        true
    });
    println!("{n} records");
}

/// `FORENSICS_ESE_DIR`: for every long-text and long-binary column, how many
/// values come back decoded (text) and how many raw, and the longest text.
#[test]
#[ignore]
fn real_ese_values() {
    let dir = std::env::var("FORENSICS_ESE_DIR").expect("FORENSICS_ESE_DIR");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let src =
            Arc::new(crate::datasource::file_source::FileDataSource::open(&e.path()).unwrap());
        let Ok(db) = Database::open(src) else {
            continue;
        };
        let (mut text, mut raw_bytes, mut longest) = (0usize, 0usize, String::new());
        let mut raw_examples: Vec<String> = Vec::new();
        for t in db.tables() {
            let cols: Vec<usize> = t
                .columns
                .iter()
                .enumerate()
                .filter(|(_, c)| c.ctype == 12)
                .map(|(i, _)| i)
                .collect();
            let _ = db.scan(t, &mut |row| {
                for &i in &cols {
                    match &row[i] {
                        Some(Value::Text(s)) => {
                            text += 1;
                            if s.chars().count() > longest.chars().count() {
                                longest = format!(
                                    "{}.{} cp {} {:?}",
                                    t.name,
                                    t.columns[i].name,
                                    t.columns[i].codepage,
                                    s.chars().take(60).collect::<String>()
                                );
                            }
                        }
                        Some(Value::Bytes(b)) => {
                            raw_bytes += 1;
                            if raw_examples.len() < 3 {
                                raw_examples.push(format!(
                                    "{}.{}: {} bytes {:02x?}",
                                    t.name,
                                    t.columns[i].name,
                                    b.len(),
                                    &b[..b.len().min(6)]
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                true
            });
        }
        println!("{name}: long text decoded {text}, raw {raw_bytes}; e.g. {raw_examples:?}; longest {longest:?}");
    }
}

/// `FORENSICS_ESE=<db>` `FORENSICS_ESE_TABLE=<table>`: the columns (id, type,
/// name) and the first rows of a table.
#[test]
#[ignore]
fn real_table_rows() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db
        .table(&std::env::var("FORENSICS_ESE_TABLE").unwrap())
        .unwrap();
    for c in &t.columns {
        println!("col {} type {} cp {} {}", c.id, c.ctype, c.codepage, c.name);
    }
    let mut n = 0;
    db.scan(t, &mut |row| {
        if n < 3 {
            let vals: Vec<String> = row
                .iter()
                .map(|v| format!("{v:?}").chars().take(40).collect())
                .collect();
            println!("row {n}: {}", vals.join(" | "));
        }
        n += 1;
        true
    })
    .unwrap();
}

#[test]
#[ignore]
fn real_srum_idmap() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db.table("SruDbIdMapTable").unwrap();
    let mut seen = std::collections::BTreeMap::<i64, usize>::new();
    db.scan(t, &mut |row| {
        let ty = row[0].as_ref().and_then(Value::as_int).unwrap_or(-1);
        let n = seen.entry(ty).or_default();
        *n += 1;
        if *n <= 3 {
            let blob = row[2].as_ref().and_then(Value::as_bytes).map(|b| {
                b.iter()
                    .take(48)
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>()
            });
            println!("type {ty} index {:?} blob {:?}", row[1], blob);
        }
        true
    })
    .unwrap();
    println!("{seen:?}");
}

fn column(ctype: u32, codepage: u32) -> Column {
    Column {
        id: 256,
        name: "c".into(),
        ctype,
        offset: 0,
        length: 0,
        codepage,
    }
}

#[test]
fn a_multi_valued_column_gives_a_list() {
    // Windows Update's `tbUpdates`: offsets 6, 0x16, 0x26 (three), then three
    // 16-byte values, as found (a long-text column of UTF-16 values ending in NUL
    // is the same shape).
    let mut data = vec![0x06, 0, 0x16, 0, 0x26, 0];
    for i in 1..=3u8 {
        data.extend([i; 16]);
    }
    let l = multi_values(&column(11, 0), &data).unwrap();
    assert_eq!(
        l.as_list().unwrap(),
        [1u8, 2, 3].map(|i| Value::Bytes(vec![i; 16]))
    );
    let units = |s: &str| -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let (a, b) = (units("CVE-2006-4685"), units("CVE-2023-36799"));
    let mut data = vec![0x04, 0];
    data.extend(((4 + a.len()) as u16).to_le_bytes());
    data.extend(&a);
    data.extend(&b);
    let l = multi_values(&column(12, 1200), &data).unwrap();
    assert_eq!(
        l.as_list().unwrap(),
        [
            Value::Text("CVE-2006-4685".into()),
            Value::Text("CVE-2023-36799".into())
        ]
    );
    // Offsets that do not add up are not a list.
    assert!(multi_values(&column(11, 0), &[0x06, 0, 0x02, 0, 0x40, 0, 1, 2]).is_none());
    assert!(multi_values(&column(11, 0), &[0x05, 0, 0, 0]).is_none());
    assert!(multi_values(&column(11, 0), &[]).is_none());
}

#[test]
fn multi_values_never_panic() {
    let mut seed = 0x1234_5678u32;
    for len in 0..64usize {
        for _ in 0..200 {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (seed >> 24) as u8
                })
                .collect();
            let _ = multi_values(&column(12, 1200), &data);
            let _ = multi_values(&column(11, 0), &data);
        }
    }
}

/// `FORENSICS_ESE=<DataStore.edb>`: Windows Update's history, summarised by status and result.
#[test]
#[ignore]
fn real_update_history() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db.table("tbHistory").unwrap();
    let col = |n: &str| t.column(n).unwrap();
    let (status, mapped, unmapped, client, date) = (
        col("Status"),
        col("MappedResult"),
        col("UnmappedResult"),
        col("ClientId"),
        col("Date"),
    );
    let mut seen = std::collections::BTreeMap::<(i64, i64, i64), (usize, String)>::new();
    db.scan(t, &mut |row| {
        let int = |i: usize| row[i].as_ref().and_then(Value::as_int).unwrap_or(0);
        let e = seen
            .entry((int(status), int(mapped), int(unmapped)))
            .or_default();
        e.0 += 1;
        if e.1.is_empty() {
            e.1 = format!("{:?} {:?}", row[client], row[date]);
        }
        true
    })
    .unwrap();
    for ((s, m, u), (n, sample)) in seen {
        println!("status {s} mapped {m:#x} unmapped {u:#x}: {n} {sample}");
    }
}

#[test]
fn bits_above_the_tag_count_are_not_part_of_it() {
    // Recent databases set bit 12 of a page's tag count (a page of 5 tags
    // reads 0x1005): it is not a count of 4 101.
    let fixture = fixture::FixtureTable {
        name: "t",
        columns: &[(256, 4, "n")],
        rows: vec![vec![(256, fixture::Cell::Int(7))]],
    };
    let mut bytes = fixture::tagged_database(&[fixture]);
    let page_size = Database::open(Arc::new(crate::datasource::memory::BytesSource::new(
        bytes.clone(),
    )))
    .unwrap()
    .page_size;
    for page in bytes.chunks_mut(page_size).skip(2) {
        let count = u16::from_le_bytes([page[34], page[35]]) | 0x1000;
        page[34..36].copy_from_slice(&count.to_le_bytes());
    }
    let db = Database::open(Arc::new(crate::datasource::memory::BytesSource::new(bytes))).unwrap();
    let mut seen = Vec::new();
    db.scan(db.table("t").unwrap(), &mut |row| {
        seen.push(row[0].clone());
        true
    })
    .unwrap();
    assert_eq!(seen, [Some(Value::Int(7))]);
}

/// `FORENSICS_ESE=<db>` `FORENSICS_ESE_TABLE=<table>` `FORENSICS_ESE_COLS=a,b,c`
/// (empty: all): the first rows that have a value in those columns, in full.
#[test]
#[ignore]
fn real_named_columns() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db
        .table(&std::env::var("FORENSICS_ESE_TABLE").unwrap())
        .unwrap();
    let wanted = std::env::var("FORENSICS_ESE_COLS").unwrap_or_default();
    let cols: Vec<usize> = t
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| wanted.is_empty() || wanted.split(',').any(|w| w == c.name))
        .map(|(i, _)| i)
        .collect();
    let mut n = 0;
    db.scan(t, &mut |row| {
        if cols.iter().any(|&i| row[i].is_some()) && n < 6 {
            for &i in &cols {
                if let Some(v) = &row[i] {
                    let width = std::env::var("FORENSICS_ESE_WIDTH")
                        .ok()
                        .and_then(|w| w.parse().ok())
                        .unwrap_or(220);
                    let shown: String = format!("{v:?}").chars().take(width).collect();
                    println!("row {n} {} = {shown}", t.columns[i].name);
                }
            }
            println!();
            n += 1;
        }
        true
    })
    .unwrap();
}

/// `FORENSICS_ESE=<db>` `FORENSICS_ESE_TABLE=<table>` `FORENSICS_ESE_COL=<column>`:
/// how often each distinct small value of the column occurs.
#[test]
#[ignore]
fn real_column_values() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let t = db
        .table(&std::env::var("FORENSICS_ESE_TABLE").unwrap())
        .unwrap();
    let col = t
        .column(&std::env::var("FORENSICS_ESE_COL").unwrap())
        .unwrap();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    db.scan(t, &mut |row| {
        let key = match &row[col] {
            None => "(none)".to_string(),
            Some(v) => format!("{v:?}").chars().take(60).collect(),
        };
        *counts.entry(key).or_default() += 1;
        true
    })
    .unwrap();
    for (k, n) in counts.iter().take(40) {
        println!("{n:8} {k}");
    }
}

/// `FORENSICS_ESE=<IndexedDB.edb>`: the rows of every `T-n` table with their string and number indexes.
#[test]
#[ignore]
fn real_indexeddb_rows() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    let utf16 = |b: &[u8]| -> String {
        String::from_utf16_lossy(
            &b.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        )
    };
    for t in db.tables() {
        if !t.name.starts_with("T-") && t.name != "DatabaseAndObjectStoreCatalog" {
            continue;
        }
        println!(
            "== {} ({} rows columns: {})",
            t.name,
            t.columns.len(),
            t.columns
                .iter()
                .map(|c| c.name.clone())
                .collect::<Vec<_>>()
                .join(",")
        );
        db.scan(t, &mut |row| {
            let mut parts = Vec::new();
            for (c, v) in t.columns.iter().zip(row) {
                match v {
                    Some(Value::Bytes(b))
                        if c.name.contains("String")
                            || c.name.contains("Name")
                            || c.name == "dataBlob" =>
                    {
                        let text = utf16(b);
                        let shown: String =
                            text.chars().filter(|c| !c.is_control()).take(160).collect();
                        parts.push(format!("{}={shown:?}", c.name));
                    }
                    Some(Value::Real(r)) => parts.push(format!("{}={r}", c.name)),
                    Some(Value::Int(i)) => parts.push(format!("{}={i}", c.name)),
                    Some(Value::Text(s)) => parts.push(format!("{}={s:?}", c.name)),
                    _ => {}
                }
            }
            println!("  {}", parts.join(" | "));
            true
        })
        .unwrap();
    }
}

/// `FORENSICS_ESE=<WebCacheV01.dat>`: the Bing search addresses of every container, with their dates.
#[test]
#[ignore]
fn real_webcache_bing() {
    let Ok(path) = std::env::var("FORENSICS_ESE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    for t in db.tables() {
        if !t.name.starts_with("Container_") {
            continue;
        }
        let (url, accessed, modified, created, count, flags) = (
            t.column("Url"),
            t.column("AccessedTime"),
            t.column("ModifiedTime"),
            t.column("CreationTime"),
            t.column("AccessCount"),
            t.column("Flags"),
        );
        db.scan(t, &mut |row| {
            if let Some(Value::Text(u)) = url.and_then(|i| row[i].as_ref()) {
                if u.contains("bing.com/search") || u.contains("bing.com/AS/") && u.contains("q=") {
                    let ft =
                        |i: Option<usize>| i.and_then(|i| row[i].as_ref()).and_then(Value::as_int);
                    println!(
                        "{} acc={:?} mod={:?} cre={:?} count={:?} flags={:?} {}",
                        t.name,
                        ft(accessed),
                        ft(modified),
                        ft(created),
                        ft(count),
                        ft(flags),
                        u
                    );
                }
            }
            true
        })
        .unwrap();
    }
}
