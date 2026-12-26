use super::fixture::{catalog_row, file, page};
use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::memory::BytesSource;
use std::collections::BTreeMap;

const SIGN: [u8; 28] = [7; 28];

fn key(n: u8) -> Vec<u8> {
    vec![0x80, 0, 0, n]
}

/// A dirty database, attached at generation 1: the catalog (page 4) and one
/// table's single page (5) of rows `(key n, data)` whose `dbtime` is `time`.
fn dirty(rows: &[(u8, &str)], time: u64) -> Vec<u8> {
    let catalog = vec![(key(1), catalog_row(10, 1, 10, 5, 0, 0, "T"))];
    let entries: Vec<(Vec<u8>, Vec<u8>)> = rows
        .iter()
        .map(|(n, d)| (key(*n), d.as_bytes().to_vec()))
        .collect();
    let mut leaf = page(3, &entries);
    leaf[8..16].copy_from_slice(&time.to_le_bytes());
    let mut f = file(&[(4, page(3, &catalog)), (5, leaf)]);
    f[0x34..0x38].copy_from_slice(&2u32.to_le_bytes());
    f[0x54..0x58].copy_from_slice(&1i32.to_le_bytes());
    f[108..136].copy_from_slice(&SIGN);
    f
}

/// A node record (the 44 bytes every one starts with, then `body`).
fn node(ty: u8, pgno: u32, time: u64, before: u64, iline: u16, body: &[u8]) -> Vec<u8> {
    let mut r = vec![ty, 1, 0, 1];
    r.extend(pgno.to_le_bytes());
    r.extend(time.to_le_bytes());
    r.extend(before.to_le_bytes());
    r.extend([0; 4]);
    r.push(1);
    r.extend(iline.to_le_bytes());
    // versioned: a rollback can take it back
    r.push(1);
    r.extend([0; 4]);
    r.extend(5u32.to_le_bytes());
    r.extend(10u32.to_le_bytes());
    assert_eq!(r.len(), 44);
    r.extend(body);
    r
}

fn begin0() -> Vec<u8> {
    vec![8, 1, 0, 0x10, 0, 0, 0, 0]
}
fn commit0() -> Vec<u8> {
    vec![9, 1, 0, 0, 0, 0, 0, 0]
}
fn insert(pgno: u32, time: u64, before: u64, iline: u16, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for n in [key.len(), 0, data.len()] {
        body.extend((n as u16).to_le_bytes());
    }
    body.extend(key);
    body.extend(data);
    node(29, pgno, time, before, iline, &body)
}
fn replace(pgno: u32, time: u64, before: u64, iline: u16, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for _ in 0..3 {
        body.extend((data.len() as u16).to_le_bytes());
    }
    body.extend(data);
    node(33, pgno, time, before, iline, &body)
}

/// A log of generation 1 holding `records` in its first segment.
fn log_of(records: &[Vec<u8>]) -> Vec<u8> {
    let mut f = vec![0u8; 8192];
    f[4..8].copy_from_slice(&1i32.to_le_bytes());
    f[8..10].copy_from_slice(&4096u16.to_le_bytes());
    f[32..36].copy_from_slice(&8u32.to_le_bytes());
    f[10..12].copy_from_slice(&1u16.to_le_bytes());
    f[44..72].copy_from_slice(&SIGN);
    f[4096 + 10..4096 + 12].copy_from_slice(&1u16.to_le_bytes());
    f[4096 + 12..4096 + 16].copy_from_slice(&1i32.to_le_bytes());
    let mut at = 4096 + 40;
    for r in records {
        f[at..at + r.len()].copy_from_slice(r);
        at += r.len();
    }
    f
}

/// The table's rows (key number, data) after the replay of `records`.
fn replayed(db: Vec<u8>, records: &[Vec<u8>]) -> (Vec<(u8, String)>, ReplaySummary) {
    let log: Arc<dyn DataSource> = Arc::new(BytesSource::new(log_of(records)));
    let siblings = |name: &str| (name == "edb.log").then(|| log.clone());
    let db = Database::open_with_logs(Arc::new(BytesSource::new(db)), &siblings).unwrap();
    let mut out = Vec::new();
    db.walk_for_test(5, &mut |k, d| {
        out.push((k[3], String::from_utf8_lossy(d).into_owned()));
        true
    });
    (out, db.replayed().expect("a replay").clone())
}

/// Every row of every table, as text, by table.
fn rows(db: &Database) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for t in db.tables() {
        let mut v = Vec::new();
        let _ = db.scan(t, &mut |row| {
            v.push(format!("{row:?}"));
            true
        });
        out.insert(t.name.clone(), v);
    }
    out
}

/// A real dirty database and its log (`FORENSICS_ESE_DB`, `FORENSICS_ESE_LOG`:
/// the file `edb.log` of the database's folder): what the replay changes.
#[test]
#[ignore]
fn real_replay_changes_rows() {
    let Ok(db) = std::env::var("FORENSICS_ESE_DB") else {
        return;
    };
    let src: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&db)).unwrap());
    // The logs: the files of `FORENSICS_ESE_DIR` by name, or `FORENSICS_ESE_LOG` as `edb.log`.
    let dir = std::env::var("FORENSICS_ESE_DIR").ok();
    let one = std::env::var("FORENSICS_ESE_LOG").ok();
    let siblings = |name: &str| -> Option<Arc<dyn DataSource>> {
        let path = match (&dir, &one) {
            (Some(d), _) => std::path::Path::new(d).join(name),
            (None, Some(l)) if name == "edb.log" => std::path::PathBuf::from(l),
            _ => return None,
        };
        Some(Arc::new(FileDataSource::open(&path).ok()?))
    };
    let plain = Database::open(src.clone()).unwrap();
    let replayed = Database::open_with_logs(src, &siblings).unwrap();
    println!("summary: {:#?}", replayed.replayed());
    let (a, b) = (rows(&plain), rows(&replayed));
    for (t, rows) in &a {
        let Some(after) = b.get(t) else {
            println!("{t}: gone after the replay ({} rows)", rows.len());
            continue;
        };
        let changed = rows.iter().zip(after).filter(|(x, y)| x != y).count();
        if changed > 0 || rows.len() != after.len() {
            println!(
                "{t}: {} -> {} rows, {changed} changed",
                rows.len(),
                after.len()
            );
            for (x, y) in rows.iter().zip(after).filter(|(x, y)| x != y).take(3) {
                println!("  - {x}\n  + {y}");
            }
        }
    }
    // The oracle: the same database recovered by the engine (`esentutl /r`).
    if let Ok(path) = std::env::var("FORENSICS_ESE_ORACLE") {
        if std::env::var("FORENSICS_ESE_PAGES").is_ok() {
            compare_pages(&plain, &replayed, &path);
        }
        let oracle = Database::open(Arc::new(
            FileDataSource::open(std::path::Path::new(&path)).unwrap(),
        ))
        .unwrap();
        assert!(oracle.clean());
        let o = rows(&oracle);
        assert_eq!(
            o.keys().collect::<Vec<_>>(),
            b.keys().collect::<Vec<_>>(),
            "the tables differ from the engine's"
        );
        for (t, rows) in &o {
            assert_eq!(rows, &b[t], "table {t} differs from the engine's");
        }
        println!("identical to the engine's recovery: {} tables", o.len());
    }
    if let Ok(out) = std::env::var("FORENSICS_ESE_DUMP") {
        let text: String = b
            .iter()
            .flat_map(|(t, r)| r.iter().map(move |l| format!("{t}\t{l}\n")))
            .collect();
        std::fs::write(out, text).unwrap();
    }
}

/// A *clean* database's logs change nothing: every record after the attach
/// position is already in its pages (`FORENSICS_ESE_DB`, and
/// `FORENSICS_ESE_LOGS` = `name=path;name=path`, the names the log files
/// have beside the database).
#[test]
#[ignore]
fn real_replay_of_a_clean_database_changes_nothing() {
    let (Ok(db), Ok(logs)) = (
        std::env::var("FORENSICS_ESE_DB"),
        std::env::var("FORENSICS_ESE_LOGS"),
    ) else {
        return;
    };
    let src: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&db)).unwrap());
    let files: BTreeMap<String, String> = logs
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(n, p)| (n.to_string(), p.to_string()))
        .collect();
    let siblings = |name: &str| -> Option<Arc<dyn DataSource>> {
        let p = files.get(name)?;
        Some(Arc::new(
            FileDataSource::open(std::path::Path::new(p)).ok()?,
        ))
    };
    let (_, summary) = redo::replay_beside(&src, &siblings).expect("a replay");
    println!("{summary:#?}");
    assert_eq!(summary.applied, 0);
    assert_eq!(summary.changed_pages, 0);
    assert!(summary.stale_pages.is_empty(), "{:?}", summary.stale_pages);
}

/// `FORENSICS_ESE_LOG`: a log file read through, and the first record it
/// stops at.
#[test]
#[ignore]
fn real_log_reads() {
    let Ok(path) = std::env::var("FORENSICS_ESE_LOG") else {
        return;
    };
    let src = FileDataSource::open(std::path::Path::new(&path)).unwrap();
    let l = log::parse(&src).unwrap();
    let mut hist: BTreeMap<u8, usize> = BTreeMap::new();
    for r in &l.records {
        *hist.entry(r.bytes[0]).or_default() += 1;
    }
    println!(
        "gen {}: {} records, complete {}, stopped at {:?}\n{hist:?}",
        l.generation,
        l.records.len(),
        l.complete,
        l.unknown
    );
}

#[test]
fn committed_row_operations_are_replayed() {
    let (rows, sum) = replayed(
        dirty(&[(1, "one"), (3, "three")], 10),
        &[
            begin0(),
            insert(5, 11, 10, 1, &key(2), b"two"),
            replace(5, 12, 11, 0, b"ONE!"),
            commit0(),
        ],
    );
    let rows: Vec<(u8, &str)> = rows.iter().map(|(k, d)| (*k, d.as_str())).collect();
    assert_eq!(rows, [(1, "ONE!"), (2, "two"), (3, "three")]);
    assert_eq!((sum.applied, sum.changed_pages), (2, 1));
    assert!(sum.stale_pages.is_empty() && sum.complete);
}

#[test]
fn a_transaction_that_never_committed_is_not_applied() {
    let (rows, sum) = replayed(
        dirty(&[(1, "one")], 10),
        &[begin0(), replace(5, 11, 10, 0, b"lost")],
    );
    assert_eq!(rows, [(1, "one".to_string())]);
    assert_eq!((sum.applied, sum.uncommitted, sum.changed_pages), (0, 1, 0));
}

#[test]
fn a_page_already_flushed_is_left_alone() {
    let (rows, sum) = replayed(
        dirty(&[(1, "new")], 12),
        &[begin0(), replace(5, 12, 11, 0, b"new"), commit0()],
    );
    assert_eq!(rows, [(1, "new".to_string())]);
    assert_eq!((sum.applied, sum.current), (0, 1));
}

#[test]
fn a_page_that_missed_a_write_is_stale_and_not_patched() {
    // The record follows one the page never got (before 11, the page has 10).
    let (rows, sum) = replayed(
        dirty(&[(1, "one")], 10),
        &[begin0(), replace(5, 12, 11, 0, b"two"), commit0()],
    );
    assert_eq!(rows, [(1, "one".to_string())]);
    assert_eq!(sum.stale_pages.iter().copied().collect::<Vec<_>>(), [5]);
}

#[test]
fn a_record_that_reshapes_a_tree_marks_its_page() {
    // A split (new form) of page 5: only its pages' numbers are read.
    let mut split = vec![0u8; 400];
    split[0] = 62;
    split[4..8].copy_from_slice(&5u32.to_le_bytes());
    split[8..16].copy_from_slice(&11u64.to_le_bytes());
    split[16..24].copy_from_slice(&10u64.to_le_bytes());
    split[32..36].copy_from_slice(&9u32.to_le_bytes());
    split[48..52].copy_from_slice(&4u32.to_le_bytes());
    let mut recs = vec![begin0(), split, commit0()];
    // The size a split declares: the fixed part and nothing after it.
    let fixed = log::record_size(&recs[1]).unwrap();
    recs[1].truncate(fixed);
    let (_, sum) = replayed(dirty(&[(1, "one")], 10), &recs);
    assert_eq!(sum.unsupported.get(&62), Some(&1));
    assert!(sum.stale_pages.contains(&5));
}

#[test]
fn a_diff_gives_the_after_image() {
    // Keep 2 bytes, replace 3 by "XY", insert "!!" at 7, keep the rest.
    let old = b"abcdefghij";
    // DIFFHDR: offset in the low 13 bits, 0x2000 same length, 0x4000 insert.
    let mut d = Vec::new();
    d.extend((2u16 | 0x2000).to_le_bytes()); // same length: 2 bytes at 2
    d.extend([2, b'X', b'Y']);
    d.extend((7u16 | 0x4000).to_le_bytes()); // insert at 7
    d.extend([2, b'!', b'!']);
    let new = redo::apply_diff_for_test(&d, old, false).unwrap();
    assert_eq!(new, b"abXYefg!!hij");
}

#[test]
fn a_damaged_log_or_database_never_panics() {
    let db = dirty(&[(1, "one"), (3, "three")], 10);
    let log = log_of(&[
        begin0(),
        insert(5, 11, 10, 1, &key(2), b"two"),
        replace(5, 12, 11, 0, b"ONE!"),
        commit0(),
    ]);
    // A cheap deterministic generator: damage one byte, or cut the file.
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..600 {
        let (mut d, mut l) = (db.clone(), log.clone());
        let target = if round % 2 == 0 { &mut l } else { &mut d };
        match next() % 3 {
            0 => {
                let n = (next() as usize) % target.len();
                target.truncate(n);
            }
            _ => {
                for _ in 0..4 {
                    let i = (next() as usize) % target.len();
                    target[i] = next() as u8;
                }
            }
        }
        let log: Arc<dyn DataSource> = Arc::new(BytesSource::new(l));
        let siblings = |name: &str| (name == "edb.log").then(|| log.clone());
        let _ = Database::open_with_logs(Arc::new(BytesSource::new(d)), &siblings);
    }
}

/// A dirty database from `pages` (number, page), the catalog at 4 and the
/// table's root at 5, every page's `dbtime` 10.
fn dirty_tree(pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let catalog = vec![(key(1), catalog_row(10, 1, 10, 5, 0, 0, "T"))];
    let mut all: Vec<(u32, Vec<u8>)> = vec![(4, page(3, &catalog))];
    for (n, p) in pages {
        let mut p = p.clone();
        p[8..16].copy_from_slice(&10u64.to_le_bytes());
        all.push((*n, p));
    }
    let mut f = file(&all);
    f[0x34..0x38].copy_from_slice(&2u32.to_le_bytes());
    f[0x54..0x58].copy_from_slice(&1i32.to_le_bytes());
    f[108..136].copy_from_slice(&SIGN);
    f
}

fn pointer(k: &[u8], to: u32) -> (Vec<u8>, Vec<u8>) {
    (k.to_vec(), to.to_le_bytes().to_vec())
}

fn macro_mark(ty: u8, time: u64) -> Vec<u8> {
    let mut r = vec![ty, 1, 0];
    r.extend(time.to_le_bytes());
    r
}

/// A `Split2` record: this page, its new page, its right sibling, the
/// `dbtime`s, the shape of the split, the separator key above it.
#[allow(clippy::too_many_arguments)]
fn split2(
    pgno: u32,
    new: u32,
    right: u32,
    parent_before: u64,
    shape: (u8, u8, u16, u16, u16),
    flags: (u32, u32),
    separator: &[u8],
) -> Vec<u8> {
    let mut r = vec![0u8; 110];
    r[0] = 62;
    r[1] = 1;
    r[4..8].copy_from_slice(&pgno.to_le_bytes());
    r[8..16].copy_from_slice(&11u64.to_le_bytes());
    r[16..24].copy_from_slice(&10u64.to_le_bytes());
    r[32..36].copy_from_slice(&new.to_le_bytes());
    r[36..40].copy_from_slice(&right.to_le_bytes());
    r[40..48].copy_from_slice(&10u64.to_le_bytes());
    r[52..60].copy_from_slice(&parent_before.to_le_bytes());
    r[60..64].copy_from_slice(&5u32.to_le_bytes());
    r[64..68].copy_from_slice(&10u32.to_le_bytes());
    let (splittype, splitoper, il_oper, il_split, clines) = shape;
    r[68] = splittype;
    r[69] = splitoper;
    r[70..72].copy_from_slice(&il_oper.to_le_bytes());
    r[72..74].copy_from_slice(&il_split.to_le_bytes());
    r[74..76].copy_from_slice(&clines.to_le_bytes());
    r[76..80].copy_from_slice(&flags.0.to_le_bytes());
    r[80..84].copy_from_slice(&flags.1.to_le_bytes());
    r[88..92].copy_from_slice(&(-1i32).to_le_bytes());
    r[92..96].copy_from_slice(&(-1i32).to_le_bytes());
    r[100..102].copy_from_slice(&(separator.len() as u16).to_le_bytes());
    r.extend(separator);
    r
}

/// The rows (key number, data) of the table, walking from its root.
fn table_rows(db: &Database) -> Vec<(u8, String)> {
    let mut out = Vec::new();
    db.walk_for_test(5, &mut |k, d| {
        out.push((k[3], String::from_utf8_lossy(d).into_owned()));
        true
    });
    out
}

fn replay_tree(db: Vec<u8>, records: &[Vec<u8>]) -> (Database, ReplaySummary) {
    let log: Arc<dyn DataSource> = Arc::new(BytesSource::new(log_of(records)));
    let siblings = |name: &str| (name == "edb.log").then(|| log.clone());
    let db = Database::open_with_logs(Arc::new(BytesSource::new(db)), &siblings).unwrap();
    let sum = db.replayed().expect("a replay").clone();
    (db, sum)
}

#[test]
fn a_split_with_its_insert_is_replayed() {
    // Root 5 points to leaves 6 (keys 1 2 4 5) and 7 (key 9).
    let root = page(1, &[pointer(&key(5), 6), pointer(&[], 7)]);
    let leaf6 = page(
        2,
        &[
            (key(1), b"a".to_vec()),
            (key(2), b"b".to_vec()),
            (key(4), b"d".to_vec()),
            (key(5), b"e".to_vec()),
        ],
    );
    let leaf7 = page(2, &[(key(9), b"i".to_vec())]);
    let db = dirty_tree(&[(5, root), (6, leaf6), (7, leaf7)]);
    // Key 3 goes in at line 2, then the page splits in two after line 3.
    let records = vec![
        begin0(),
        macro_mark(11, 11),
        split2(5, 0, 0, 10, (0, 0, 0, 0, 0), (0, 0), &[]),
        split2(6, 8, 7, 10, (1, 1, 2, 3, 5), (2, 2), &key(3)),
        insert(6, 11, 10, 2, &key(3), b"c"),
        macro_mark(12, 11),
        commit0(),
    ];
    let (db, sum) = replay_tree(db, &records);
    let rows = table_rows(&db);
    let rows: Vec<(u8, &str)> = rows.iter().map(|(k, d)| (*k, d.as_str())).collect();
    assert_eq!(
        rows,
        [(1, "a"), (2, "b"), (3, "c"), (4, "d"), (5, "e"), (9, "i")]
    );
    assert!(
        sum.stale_pages.is_empty() && sum.unsupported.is_empty(),
        "{sum:?}"
    );
    // The root, the split page, the new one and the right sibling's links.
    assert_eq!(sum.changed_pages, 4);
}

/// A split whose new page lies absurdly far past the file (a hostile log) is
/// not made: the replay never holds memory sized by such a number, and says
/// which pages it left.
#[test]
fn a_page_far_past_the_files_end_is_not_made() {
    let root = page(1, &[pointer(&key(5), 6), pointer(&[], 7)]);
    let leaf6 = page(2, &[(key(1), b"a".to_vec()), (key(2), b"b".to_vec())]);
    let leaf7 = page(2, &[(key(9), b"i".to_vec())]);
    let db = dirty_tree(&[(5, root), (6, leaf6), (7, leaf7)]);
    let far = u32::MAX - 1;
    let records = vec![
        begin0(),
        macro_mark(11, 11),
        split2(5, 0, 0, 10, (0, 0, 0, 0, 0), (0, 0), &[]),
        split2(6, far, 7, 10, (1, 1, 1, 1, 2), (2, 2), &key(2)),
        macro_mark(12, 11),
        commit0(),
    ];
    let (db, sum) = replay_tree(db, &records);
    assert!(sum.stale_pages.contains(&far), "{sum:?}");
    // The tree reads as the file has it.
    assert_eq!(table_rows(&db).len(), 3);
}

#[test]
fn a_split_of_a_transaction_that_did_not_commit_still_splits_but_without_its_row() {
    let root = page(1, &[pointer(&key(5), 6), pointer(&[], 7)]);
    let leaf6 = page(
        2,
        &[
            (key(1), b"a".to_vec()),
            (key(2), b"b".to_vec()),
            (key(4), b"d".to_vec()),
            (key(5), b"e".to_vec()),
        ],
    );
    let leaf7 = page(2, &[(key(9), b"i".to_vec())]);
    let db = dirty_tree(&[(5, root), (6, leaf6), (7, leaf7)]);
    let records = vec![
        begin0(),
        macro_mark(11, 11),
        split2(5, 0, 0, 10, (0, 0, 0, 0, 0), (0, 0), &[]),
        split2(6, 8, 7, 10, (1, 1, 2, 3, 5), (2, 2), &key(3)),
        insert(6, 11, 10, 2, &key(3), b"c"),
        macro_mark(12, 11),
        // no commit
    ];
    let (db, sum) = replay_tree(db, &records);
    let keys: Vec<u8> = table_rows(&db).iter().map(|(k, _)| *k).collect();
    assert_eq!(keys, [1, 2, 4, 5, 9]);
    assert!(sum.stale_pages.is_empty(), "{sum:?}");
}

/// A `Merge2` record.
#[allow(clippy::too_many_arguments)]
fn merge2(
    pgno: u32,
    right: u32,
    left: u32,
    parent_before: u64,
    iline: u16,
    flags: u8,
    mergetype: u8,
    il_merge: u16,
) -> Vec<u8> {
    let mut r = vec![0u8; 96];
    r[0] = 63;
    r[1] = 1;
    r[4..8].copy_from_slice(&pgno.to_le_bytes());
    r[8..16].copy_from_slice(&11u64.to_le_bytes());
    r[16..24].copy_from_slice(&10u64.to_le_bytes());
    r[29..31].copy_from_slice(&iline.to_le_bytes());
    r[32..36].copy_from_slice(&right.to_le_bytes());
    r[36..44].copy_from_slice(&10u64.to_le_bytes());
    r[44..48].copy_from_slice(&left.to_le_bytes());
    r[48..56].copy_from_slice(&10u64.to_le_bytes());
    r[60..68].copy_from_slice(&parent_before.to_le_bytes());
    r[68..72].copy_from_slice(&5u32.to_le_bytes());
    r[72..76].copy_from_slice(&10u32.to_le_bytes());
    r[82..84].copy_from_slice(&il_merge.to_le_bytes());
    r[84] = flags;
    r[85] = mergetype;
    r
}

#[test]
fn a_page_merged_into_its_right_sibling_is_replayed() {
    let root = page(1, &[pointer(&key(2), 6), pointer(&[], 7)]);
    let leaf6 = page(2, &[(key(1), b"a".to_vec()), (key(2), b"b".to_vec())]);
    let leaf7 = page(2, &[(key(5), b"e".to_vec()), (key(6), b"f".to_vec())]);
    let db = dirty_tree(&[(5, root), (6, leaf6), (7, leaf7)]);
    let records = vec![
        begin0(),
        macro_mark(11, 11),
        // Page 5 loses its pointer to 6 (line 0); page 6 (full merge to the
        // right, emptied) goes into 7.
        merge2(5, 0, 0, 10, 0, 0x2, 2, 0),
        merge2(6, 7, 0, 10, 0, 0x4, 2, 0),
        macro_mark(12, 11),
        commit0(),
    ];
    let (db, sum) = replay_tree(db, &records);
    let keys: Vec<u8> = table_rows(&db).iter().map(|(k, _)| *k).collect();
    assert_eq!(keys, [1, 2, 5, 6]);
    assert!(sum.stale_pages.is_empty(), "{sum:?}");
}

/// Page by page, what the replay did against what the engine did: a page
/// both changed must hold the same (nodes, header fields, prefix), whatever
/// its layout.
fn compare_pages(plain: &Database, replayed: &Database, oracle_path: &str) {
    let oracle = Database::open(Arc::new(
        FileDataSource::open(std::path::Path::new(oracle_path)).unwrap(),
    ))
    .unwrap();
    let ps = plain.page_size;
    let (mut same, mut ours_only, mut engine_only, mut different) =
        (0, Vec::new(), Vec::new(), Vec::new());
    let last = replayed.pages.max(oracle.pages);
    for n in 1..=last as u32 {
        let (base, ours, engine) = (plain.page(n), replayed.page(n), oracle.page(n));
        // The engine's recovery may cut the file short: the pages past its end.
        if engine.is_err() {
            same += 1;
            continue;
        }
        let l = |p: &Result<Vec<u8>, ForensicsError>| match p {
            Ok(b) => redo::logical(b, ps),
            Err(_) => "absent".into(),
        };
        let (lb, lr, lo) = (l(&base), l(&ours), l(&engine));
        if lr == lo {
            same += 1;
        } else if lo == lb {
            ours_only.push((n, lr, lo));
        } else if lr == lb {
            engine_only.push((n, lr, lo));
        } else {
            different.push((n, lr, lo));
        }
    }
    println!(
        "pages: {same} equal, {} changed by us only, {} by the engine only, {} changed differently",
        ours_only.len(),
        engine_only.len(),
        different.len()
    );
    if let Ok(dir) = std::env::var("FORENSICS_ESE_PAGES") {
        for (n, lr, lo) in ours_only.iter().chain(&engine_only).chain(&different) {
            let _ = std::fs::write(format!("{dir}/{n}.ours"), lr);
            let _ = std::fs::write(format!("{dir}/{n}.engine"), lo);
        }
    }
    for (what, list) in [
        ("ours only", &ours_only),
        ("engine only", &engine_only),
        ("different", &different),
    ] {
        for (n, lr, lo) in list.iter().take(3) {
            // From a little before where the two part.
            let at = lr
                .chars()
                .zip(lo.chars())
                .position(|(a, b)| a != b)
                .unwrap_or(0);
            let cut = |s: &String| {
                s.chars()
                    .skip(at.saturating_sub(100))
                    .take(260)
                    .collect::<String>()
            };
            println!(
                "  {what} page {n}\n    ours:   {}\n    engine: {}",
                cut(lr),
                cut(lo)
            );
        }
    }
}

/// A log of Windows 7 and before (512-byte sectors, the records in the one
/// flush that opens with an `LRCHECKSUM`), `sum` added to the checksum to
/// damage it.
fn legacy_log_of(records: &[Vec<u8>], sum: u32) -> Vec<u8> {
    let mut f = vec![0u8; 4096 + 512 * 4];
    f[4..8].copy_from_slice(&1i32.to_le_bytes());
    f[8..10].copy_from_slice(&512u16.to_le_bytes());
    f[10..12].copy_from_slice(&8u16.to_le_bytes());
    f[32..36].copy_from_slice(&7u32.to_le_bytes());
    f[44..72].copy_from_slice(&SIGN);
    let body: Vec<u8> = records.concat();
    assert!(body.len() <= 490);
    let c = 4096;
    f[c] = 42;
    f[c + 5..c + 9].copy_from_slice(&(body.len() as u32).to_le_bytes());
    f[c + 21] = 0xD1;
    f[c + 22..c + 22 + body.len()].copy_from_slice(&body);
    // The engine's checksum: the words xor-ed from its seed, then its fields.
    let mut x = 0xFEED_BEAFu32;
    for w in body.chunks(4) {
        let mut b = [0u8; 4];
        b[..w.len()].copy_from_slice(w);
        x ^= u32::from_le_bytes(b);
    }
    x ^= (body.len() as u32) ^ 0xD1 ^ 1;
    f[c + 13..c + 17].copy_from_slice(&(x.wrapping_add(sum)).to_le_bytes());
    f
}

fn replay_log(db: Vec<u8>, log: Vec<u8>) -> (Database, ReplaySummary) {
    let log: Arc<dyn DataSource> = Arc::new(BytesSource::new(log));
    let siblings = |name: &str| (name == "edb.log").then(|| log.clone());
    let db = Database::open_with_logs(Arc::new(BytesSource::new(db)), &siblings).unwrap();
    let sum = db.replayed().expect("a replay").clone();
    (db, sum)
}

#[test]
fn a_log_of_windows_7_is_replayed() {
    let records = [begin0(), insert(5, 11, 10, 1, &key(2), b"two"), commit0()].to_vec();
    let (db, sum) = replay_log(
        dirty(&[(1, "one"), (3, "three")], 10),
        legacy_log_of(&records, 0),
    );
    assert_eq!(
        table_rows(&db),
        [
            (1, "one".to_string()),
            (2, "two".to_string()),
            (3, "three".to_string())
        ]
    );
    assert_eq!(sum.applied, 1);
}

#[test]
fn a_flush_cut_short_by_the_crash_is_not_replayed() {
    let records = [begin0(), insert(5, 11, 10, 1, &key(2), b"two"), commit0()].to_vec();
    // The checksum does not add up: the flush was never whole.
    let log: Arc<dyn DataSource> = Arc::new(BytesSource::new(legacy_log_of(&records, 1)));
    let siblings = |name: &str| (name == "edb.log").then(|| log.clone());
    let db = Database::open_with_logs(
        Arc::new(BytesSource::new(dirty(&[(1, "one")], 10))),
        &siblings,
    )
    .unwrap();
    // Nothing was replayed, and the log says it was cut short.
    let sum = db.replayed().expect("a replay");
    assert!(!sum.complete && sum.applied == 0);
    assert_eq!(table_rows(&db), [(1, "one".to_string())]);
}

#[test]
fn a_rolled_back_insert_leaves_no_row_and_the_lines_still_count() {
    let rollback = vec![7, 1, 0, 1];
    let (db, sum) = replay_log(
        dirty(&[(1, "one"), (3, "three")], 10),
        log_of(&[
            begin0(),
            insert(5, 11, 10, 1, &key(2), b"two"),
            rollback,
            // a cleaner removes the node it left, by its line (not versioned)
            {
                let mut cleaner = node(35, 5, 12, 11, 1, &[]);
                cleaner[31] = 0;
                cleaner
            },
        ]),
    );
    assert_eq!(
        table_rows(&db),
        [(1, "one".to_string()), (3, "three".to_string())]
    );
    assert!(sum.stale_pages.is_empty(), "{sum:?}");
}

#[test]
fn a_tree_made_by_the_log_takes_the_rows_that_follow() {
    // CreateSingleExtentFDP of page 8 (past the file's end), a row in it.
    let mut create = vec![0u8; 48];
    create[0] = 25;
    create[1] = 1;
    create[3] = 1;
    create[4..8].copy_from_slice(&8u32.to_le_bytes());
    create[8..16].copy_from_slice(&11u64.to_le_bytes());
    create[28] = 1;
    create[31] = 0x04;
    create[32..36].copy_from_slice(&10u32.to_le_bytes());
    create[36..40].copy_from_slice(&5u32.to_le_bytes());
    create[40..44].copy_from_slice(&4u32.to_le_bytes());
    let (db, sum) = replay_log(
        dirty(&[(1, "one")], 10),
        log_of(&[
            begin0(),
            create,
            insert(8, 12, 11, 0, &key(7), b"seven"),
            commit0(),
        ]),
    );
    let mut rows = Vec::new();
    db.walk_for_test(8, &mut |k, d| {
        rows.push((k[3], String::from_utf8_lossy(d).into_owned()));
        true
    });
    assert_eq!(rows, [(7, "seven".to_string())]);
    assert!(
        sum.stale_pages.is_empty() && sum.unsupported.is_empty(),
        "{sum:?}"
    );
}
