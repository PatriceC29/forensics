use super::*;
use crate::datasource::memory::BytesSource;

#[test]
fn compressed_text_switches_between_bytes_and_pairs() {
    // FF FE, "Caf" + é (1252), 00 -> UTF-16 pairs: U+0141, 00 -> bytes again "!"
    let raw = [
        0xFF, 0xFE, b'C', b'a', b'f', 0xE9, 0x00, 0x41, 0x01, 0x00, b'!',
    ];
    assert_eq!(decode_jet4_text(&raw), "Café\u{141}!");
    // Plain UTF-16LE.
    assert_eq!(decode_jet4_text(&[b'o', 0, b'k', 0]), "ok");
    // A pair cut in two never panics.
    let _ = decode_jet4_text(&[0xFF, 0xFE, 0x00, 0x41]);
}

#[test]
fn the_header_key_round_trips() {
    let mut data = *b"codepage 1252 here";
    crate::crypto::rc4::apply(&HEADER_KEY, &mut data);
    assert_ne!(&data, b"codepage 1252 here");
    crate::crypto::rc4::apply(&HEADER_KEY, &mut data);
    assert_eq!(&data, b"codepage 1252 here");
}

/// A Jet 4 file: a header, `MSysObjects` on page 2 (its row on page 3), a
/// user table `People` (definition on page 4, rows on page 5).
pub(crate) fn database() -> Vec<u8> {
    const PS: usize = 4096;
    let mut file = vec![0u8; PS * 6];
    // Page 0.
    file[..4].copy_from_slice(&[0, 1, 0, 0]);
    file[4..4 + 16].copy_from_slice(b"Standard Jet DB\0");
    file[0x14] = 1;

    // Column entry (Jet 4): type, col_num@5, var@7, flags@15, fixed@21, size@23.
    let column = |ctype: u8, num: u16, var: u16, fixed: bool, off: u16, size: u16| {
        let mut e = vec![0u8; 25];
        e[0] = ctype;
        e[5..7].copy_from_slice(&num.to_le_bytes());
        e[7..9].copy_from_slice(&var.to_le_bytes());
        e[15] = u8::from(fixed);
        e[21..23].copy_from_slice(&off.to_le_bytes());
        e[23..25].copy_from_slice(&size.to_le_bytes());
        e
    };
    let name = |s: &str| {
        let u: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut v = (u.len() as u16).to_le_bytes().to_vec();
        v.extend(u);
        v
    };
    let tdef = |cols: &[(Vec<u8>, &str)], rows: u32| {
        let mut p = vec![0u8; PS];
        p[0] = 2;
        p[1] = 1;
        p[16..20].copy_from_slice(&rows.to_le_bytes());
        p[45..47].copy_from_slice(&(cols.len() as u16).to_le_bytes());
        let mut at = 63;
        for (entry, _) in cols {
            p[at..at + 25].copy_from_slice(entry);
            at += 25;
        }
        for (_, n) in cols {
            let v = name(n);
            p[at..at + v.len()].copy_from_slice(&v);
            at += v.len();
        }
        p
    };
    // A row: fixed bytes, then the variable columns with their offsets.
    let row = |ncols: u16, fixed: &[u8], vars: &[&[u8]], mask: &[u8]| {
        let mut r = ncols.to_le_bytes().to_vec();
        r.extend(fixed);
        let mut offs = vec![r.len() as u16];
        for v in vars {
            r.extend(*v);
            offs.push(r.len() as u16);
        }
        // EOD offset lowest in memory, offset 0 next to the count.
        for o in offs.iter().rev() {
            r.extend(o.to_le_bytes());
        }
        r.extend((vars.len() as u16).to_le_bytes());
        r.extend(mask);
        r
    };
    let data_page = |owner: u32, rows: &[(Vec<u8>, bool)]| {
        let mut p = vec![0u8; PS];
        p[0] = 1;
        p[1] = 1;
        p[4..8].copy_from_slice(&owner.to_le_bytes());
        p[12..14].copy_from_slice(&(rows.len() as u16).to_le_bytes());
        let mut end = PS;
        for (i, (r, deleted)) in rows.iter().enumerate() {
            let start = end - r.len();
            p[start..end].copy_from_slice(r);
            let flag = if *deleted { 0x8000 } else { 0 };
            p[14 + 2 * i..16 + 2 * i].copy_from_slice(&(start as u16 | flag).to_le_bytes());
            end = start;
        }
        p
    };
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };

    // MSysObjects: Id (long, fixed 0), Name (text, var 0), Type (integer, fixed 4), Flags (long, fixed 6).
    let catalog = tdef(
        &[
            (column(4, 0, 0, true, 0, 4), "Id"),
            (column(10, 1, 0, false, 0, 255), "Name"),
            (column(3, 2, 0, true, 4, 2), "Type"),
            (column(4, 3, 0, true, 6, 4), "Flags"),
        ],
        1,
    );
    file[PS * 2..PS * 3].copy_from_slice(&catalog);
    let mut fixed = 4u32.to_le_bytes().to_vec(); // Id: table definition on page 4
    fixed.extend(1u16.to_le_bytes()); // Type 1
    fixed.extend(0u32.to_le_bytes()); // Flags
    let cat_row = row(4, &fixed, &[&utf16("People")], &[0x0F]);
    file[PS * 3..PS * 4].copy_from_slice(&data_page(2, &[(cat_row, false)]));

    // People: Id (long, fixed), Name (text, var), Active (yes/no).
    let people = tdef(
        &[
            (column(4, 0, 0, true, 0, 4), "Id"),
            (column(10, 1, 0, false, 0, 255), "Name"),
            (column(1, 2, 0, true, 0, 0), "Active"),
        ],
        3,
    );
    file[PS * 4..PS * 5].copy_from_slice(&people);
    let person = |id: u32, n: &str, active: bool| {
        row(
            3,
            &id.to_le_bytes(),
            &[&utf16(n)],
            &[0b011 | (u8::from(active) << 2)],
        )
    };
    file[PS * 5..PS * 6].copy_from_slice(&data_page(
        4,
        &[
            (person(1, "Ada", true), false),
            (person(2, "Café", false), false),
            (person(3, "Gone", true), true),
        ],
    ));
    file
}

#[test]
fn a_jet4_database_gives_its_tables_and_rows() {
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(database()));
    let db = Database::open(src).unwrap();
    let tables = db.tables().unwrap();
    assert_eq!(tables.len(), 1);
    let t = &tables[0];
    assert_eq!(t.name, "People");
    assert_eq!(
        t.columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["Id", "Name", "Active"]
    );
    let rows = db.rows(t, 100).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].values[0], Value::Int(1));
    assert_eq!(rows[0].values[1], Value::Text("Ada".into()));
    assert_eq!(rows[0].values[2], Value::Bool(true));
    assert_eq!(rows[1].values[1], Value::Text("Café".into()));
    assert_eq!(rows[1].values[2], Value::Bool(false));
    assert!(!rows[1].deleted);
    // A deleted slot is still read, and says so.
    assert!(rows[2].deleted);
    assert_eq!(rows[2].values[1], Value::Text("Gone".into()));
}

#[test]
fn damaged_databases_never_panic() {
    let whole = database();
    let mut seed = 0x1234_5678u32;
    for cut in (0..whole.len()).step_by(97) {
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(whole[..cut].to_vec()));
        if let Ok(db) = Database::open(src) {
            if let Ok(tables) = db.tables() {
                for t in &tables {
                    let _ = db.rows(t, 100);
                }
            }
        }
    }
    for _ in 0..400 {
        let mut bytes = whole.clone();
        for _ in 0..12 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed >> 8) as usize % bytes.len();
            bytes[at] = (seed >> 24) as u8;
        }
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
        if let Ok(db) = Database::open(src) {
            if let Ok(tables) = db.tables() {
                for t in &tables {
                    let _ = db.rows(t, 100);
                }
            }
        }
    }
}

/// `FORENSICS_ACCESS_DIR=<folder of .mdb/.accdb>`: every table of every file,
/// the row counts and the first rows (`ACCESS_SHOW=<n>`).
#[test]
#[ignore]
fn real_databases_read() {
    let Ok(dir) = std::env::var("FORENSICS_ACCESS_DIR") else {
        return;
    };
    let show: usize = std::env::var("ACCESS_SHOW")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
    files.sort_by_key(|e| e.file_name());
    for entry in files {
        let bytes = std::fs::read(entry.path()).unwrap();
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
        println!("== {}", entry.file_name().to_string_lossy());
        let db = match Database::open(src) {
            Ok(db) => db,
            Err(e) => {
                println!("  open: {e}");
                continue;
            }
        };
        let tables = match db.tables() {
            Ok(t) => t,
            Err(e) => {
                println!("  catalog: {e}");
                continue;
            }
        };
        for t in tables.iter().filter(|t| !t.system) {
            let rows = db.rows(t, 1_000_000).unwrap_or_default();
            let deleted = rows.iter().filter(|r| r.deleted).count();
            println!(
                "  {} ({} cols, declared {}, read {}, deleted {})",
                t.name,
                t.columns.len(),
                t.declared_rows,
                rows.len(),
                deleted
            );
            for r in rows.iter().take(show) {
                println!("    {:?}", r.values);
            }
        }
    }
}

/// A damaged slot keeps its number: a pointer to slot 1 still reaches slot 1
/// (not slot 2, moved up into its place).
#[test]
fn a_damaged_slot_does_not_shift_the_others() {
    let mut file = database();
    let page = 4096 * 5;
    file[page + 14..page + 16].copy_from_slice(&1u16.to_le_bytes()); // slot 0 inside the header
    let db = Database::open(Arc::new(BytesSource::new(file))).unwrap();
    let cafe: Vec<u8> = "Caf".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let row = db.row_bytes(5, 1).unwrap();
    assert!(row.windows(cafe.len()).any(|w| w == cafe), "{row:?}");
    assert!(db.row_bytes(5, 0).is_none());
}
