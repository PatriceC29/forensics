use super::*;
use crate::viewer::testing::MemorySource;

fn record(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ty.to_le_bytes().to_vec();
    v.extend((body.len() as u16).to_le_bytes());
    v.extend(body);
    v
}

fn cell(fmt: u8, col: u16, row: u16, tail: &[u8]) -> Vec<u8> {
    let mut v = vec![fmt];
    v.extend(col.to_le_bytes());
    v.extend(row.to_le_bytes());
    v.extend(tail);
    v
}

fn render(bytes: Vec<u8>) -> Option<ViewerOutput> {
    let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
    LotusViewer
        .render(&source, "t.wks", &ViewOptions::default())
        .unwrap()
}

fn grid(out: &ViewerOutput) -> Vec<Vec<String>> {
    match out.content.as_ref().unwrap() {
        ViewerContent::Sheet { rows, .. } => rows.clone(),
        _ => panic!("not a sheet"),
    }
}

fn wks(records: &[Vec<u8>]) -> Vec<u8> {
    let mut v = record(0x0000, &[0x04, 0x04]);
    for r in records {
        v.extend(r);
    }
    v.extend(record(0x0001, &[]));
    v
}

#[test]
fn labels_numbers_and_formats_of_a_wks() {
    let mut pct = 0.255f64.to_le_bytes().to_vec();
    pct.truncate(8);
    let bytes = wks(&[
        record(0x000F, &cell(0xF1, 0, 0, b"'caf\x82\0")),
        record(0x000F, &cell(0xF1, 1, 0, b"^centre\0")),
        record(0x000D, &cell(0xF1, 0, 1, &42i16.to_le_bytes())),
        record(0x000E, &cell(0x31, 1, 1, &pct)), // percent, 1 decimal
        record(0x000D, &cell(0x82, 2, 1, &7i16.to_le_bytes())), // fixed, 2 decimals
        // Day 32540 shown as D-M-Y (format 0xF2).
        record(0x000D, &cell(0xF2, 0, 2, &32540i16.to_le_bytes())),
        record(0x000C, &cell(0, 5, 5, &[])),
    ]);
    let out = render(bytes).unwrap();
    let g = grid(&out);
    assert_eq!(g[0][..2], ["café", "centre"]);
    assert_eq!(g[1][..3], ["42", "25.5%", "7.00"]);
    assert_eq!(g[2][0], "01-Feb-89");
}

#[test]
fn works_for_windows_has_its_own_cell_layout() {
    let label = |col: u16, row: u16, text: &str| {
        let mut b = Vec::new();
        b.extend(col.to_le_bytes());
        b.extend(row.to_le_bytes());
        b.extend(10u16.to_le_bytes()); // style
        b.extend(text.as_bytes());
        b.push(0);
        record(0x000F, &b)
    };
    let mut num = Vec::new();
    num.extend(1u16.to_le_bytes());
    num.extend(0u16.to_le_bytes());
    num.extend(10u16.to_le_bytes());
    num.extend(2.5f64.to_le_bytes());
    // The short number: the high four bytes of 3.0.
    let mut short = Vec::new();
    short.extend(2u16.to_le_bytes());
    short.extend(0u16.to_le_bytes());
    short.extend(10u16.to_le_bytes());
    short.extend(&3.0f64.to_le_bytes()[4..]);
    let mut bytes = record(0x00FF, &[0x04, 0x04]);
    for r in [
        label(0, 0, "a b"),
        record(0x000E, &num),
        record(0x545B, &short),
    ] {
        bytes.extend(r);
    }
    bytes.extend(record(0x0001, &[]));
    let g = grid(&render(bytes).unwrap());
    assert_eq!(g[0], ["a b", "2.5", "3"]);
}

#[test]
fn only_a_bof_with_a_known_version_is_taken() {
    let ok = wks(&[]);
    assert!(LotusViewer.accepts(&ok, "x"));
    let mut other = ok.clone();
    other[4] = 0x09;
    assert!(!LotusViewer.accepts(&other, "x"));
    assert!(!LotusViewer.accepts(b"hello", "x.wks"));
}

#[test]
fn dates_times_and_columns() {
    assert_eq!(date_time(2, 32540.0), "01-Feb-89");
    assert_eq!(date_time(9, 36526.0), "01/01/00");
    assert_eq!(
        date_time(7, 0.5 + 23.0 / 1440.0 + 1.0 / 86400.0),
        "12:23:01 PM"
    );
    assert_eq!(date_time(11, 0.75), "18:00:00");
    assert_eq!(col_name(0), "A");
    assert_eq!(col_name(25), "Z");
    assert_eq!(col_name(26), "AA");
    assert_eq!(col_name(255), "IV");
}

#[test]
fn damaged_worksheets_never_panic() {
    let good = wks(&[
        record(0x000F, &cell(0xF1, 0, 0, b"'abc\0")),
        record(0x000E, &cell(0x31, 1, 1, &1.5f64.to_le_bytes())),
        record(0x0006, &[0, 0, 0, 0, 1, 0, 1, 0]),
    ]);
    for n in 0..good.len() {
        let _ = render(good[..n].to_vec());
        let mut flipped = good.clone();
        flipped[n] ^= 0xff;
        let _ = render(flipped);
    }
}

/// `FORENSICS_LEGACY_DIR`: a folder of real files; prints each worksheet.
#[test]
#[ignore]
fn real_worksheets_read() {
    let Ok(dir) = std::env::var("FORENSICS_LEGACY_DIR") else {
        return;
    };
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap());
        let head = source.read_range(0..16).unwrap();
        if !LotusViewer.accepts(&head, "") {
            continue;
        }
        let out = LotusViewer
            .render(&source, "", &ViewOptions::default())
            .unwrap()
            .unwrap();
        println!("== {}", path.display());
        for row in grid(&out) {
            println!("{}", row.join(" | "));
        }
    }
}
