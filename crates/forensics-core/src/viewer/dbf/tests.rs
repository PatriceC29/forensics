use std::sync::Arc;

use super::*;
use crate::viewer::testing::MemorySource;

/// A dBase III table: `(name, type, length, decimals)` fields, records as
/// raw bytes each (deletion flag included).
fn table(fields: &[(&str, u8, u8, u8)], records: &[Vec<u8>], ldid: u8) -> Vec<u8> {
    let record_len: usize = 1 + fields.iter().map(|f| usize::from(f.2)).sum::<usize>();
    let header_len = 32 + 32 * fields.len() + 1;
    let mut out = vec![0u8; header_len];
    out[0] = 0x03;
    out[1..4].copy_from_slice(&[124, 3, 9]); // 2024-03-09 (years since 1900)
    out[4..8].copy_from_slice(&(records.len() as u32).to_le_bytes());
    out[8..10].copy_from_slice(&(header_len as u16).to_le_bytes());
    out[10..12].copy_from_slice(&(record_len as u16).to_le_bytes());
    out[29] = ldid;
    for (i, (name, kind, len, dec)) in fields.iter().enumerate() {
        let d = &mut out[32 + 32 * i..64 + 32 * i];
        d[..name.len()].copy_from_slice(name.as_bytes());
        d[11] = *kind;
        d[16] = *len;
        d[17] = *dec;
    }
    out[header_len - 1] = 0x0D;
    for r in records {
        out.extend(r);
    }
    out.push(0x1A);
    out
}

fn render(bytes: Vec<u8>) -> Option<ViewerOutput> {
    let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
    DbfViewer
        .render(&source, "t.dbf", &ViewOptions::default())
        .unwrap()
}

fn rows(out: &ViewerOutput) -> Vec<Vec<String>> {
    match out.content.as_ref().unwrap() {
        ViewerContent::Sheet { rows, .. } => rows.clone(),
        _ => panic!("not a sheet"),
    }
}

#[test]
fn records_are_shown_and_deleted_ones_flagged() {
    let fields = [
        ("NAME", b'C', 8, 0),
        ("AGE", b'N', 3, 0),
        ("BORN", b'D', 8, 0),
        ("OK", b'L', 1, 0),
        ("NOTE", b'M', 10, 0),
    ];
    // "Caf\x82" is café in code page 437.
    let rec = |flag: u8, name: &[u8], age: &str, born: &str, ok: &str, memo: &str| {
        let mut r = vec![flag];
        r.extend(
            format!("{:<8}", "")
                .bytes()
                .collect::<Vec<_>>()
                .iter()
                .enumerate()
                .map(|(i, b)| name.get(i).copied().unwrap_or(*b)),
        );
        r.extend(format!("{age:>3}{born}{ok}{memo:>10}").bytes());
        r
    };
    let bytes = table(
        &fields,
        &[
            rec(b' ', b"Caf\x82", " 42", "20240131", "T", ""),
            rec(b'*', b"Gone", "  7", "19991231", "N", "12"),
        ],
        0x01,
    );
    let out = render(bytes).unwrap();
    let grid = rows(&out);
    assert_eq!(
        grid[0],
        ["#", "Deleted", "NAME", "AGE", "BORN", "OK", "NOTE"]
    );
    assert_eq!(grid[1], ["1", "", "Café", "42", "2024-01-31", "TRUE", ""]);
    assert_eq!(
        grid[2],
        [
            "2",
            "deleted",
            "Gone",
            "7",
            "1999-12-31",
            "FALSE",
            "[memo 12]"
        ]
    );
    let ViewerContent::Sheet { properties, .. } = out.content.as_ref().unwrap() else {
        unreachable!()
    };
    assert!(properties.contains(&("Last update".into(), "2024-03-09".into())));
    assert!(properties.contains(&("Deleted (shown)".into(), "1".into())));
    assert!(properties.contains(&("Code page".into(), "437".into())));
}

#[test]
fn the_record_count_is_clamped_to_what_the_file_holds() {
    let mut bytes = table(&[("X", b'C', 3, 0)], &[b" abc".to_vec()], 0x03);
    bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let out = render(bytes).unwrap();
    assert_eq!(rows(&out).len(), 2);
    assert!(out.notes.contains(&ViewerNote::Partial));
}

#[test]
fn only_a_dbf_with_a_known_version_is_taken() {
    let ok = table(&[("X", b'C', 3, 0)], &[], 0);
    assert!(DbfViewer.accepts(&ok, "A.DBF"));
    assert!(!DbfViewer.accepts(&ok, "a.txt"));
    let mut other = ok.clone();
    other[0] = 0x41;
    assert!(!DbfViewer.accepts(&other, "a.dbf"));
    assert!(render(vec![0x03; 10]).is_none());
}

#[test]
fn visual_foxpro_types_and_julian_dates() {
    assert_eq!(julian_to_civil(2_460_000), (2023, 2, 24));
    let f = |kind: u8, len: usize| Field {
        name: String::new(),
        kind,
        at: 1,
        len,
        decimals: 0,
    };
    assert_eq!(value(&f(b'I', 4), &(-5i32).to_le_bytes(), 1252), "-5");
    assert_eq!(
        value(&f(b'Y', 8), &(123_4500i64).to_le_bytes(), 1252),
        "123.4500"
    );
    let mut t = 2_460_000i32.to_le_bytes().to_vec();
    t.extend(3_661_000i32.to_le_bytes());
    assert_eq!(value(&f(b'T', 8), &t, 1252), "2023-02-24 01:01:01");
}

#[test]
fn damaged_tables_never_panic() {
    let good = table(
        &[("A", b'C', 4, 0), ("B", b'N', 5, 2)],
        &[b" abcd 1.50".to_vec(), b"*wxyz 2.00".to_vec()],
        0x03,
    );
    for n in 0..good.len() {
        let _ = render(good[..n].to_vec());
        let mut flipped = good.clone();
        flipped[n] ^= 0xff;
        let _ = render(flipped);
    }
}

/// `FORENSICS_DBF`: a real table. Prints its shape.
#[test]
#[ignore]
fn real_table_reads() {
    let Ok(path) = std::env::var("FORENSICS_DBF") else {
        return;
    };
    let source: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let out = DbfViewer
        .render(&source, &path, &ViewOptions::default())
        .unwrap()
        .expect("a table");
    let ViewerContent::Sheet {
        properties, rows, ..
    } = out.content.as_ref().unwrap()
    else {
        panic!()
    };
    println!("{properties:#?}");
    for r in rows.iter().take(4) {
        println!("{r:?}");
    }
    println!("{} rows", rows.len());
}
