use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;

fn database(rows: usize, blob: usize) -> (Database, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA page_size = 1024; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, b BLOB);",
    )
    .unwrap();
    for i in 1..=rows {
        con.execute(
            "INSERT INTO t VALUES (?1, ?2, ?3)",
            rusqlite::params![i as i64, format!("row {i}"), vec![7u8; blob]],
        )
        .unwrap();
    }
    drop(con);
    let bytes = std::fs::read(path).unwrap();
    let db = Database::open(Arc::new(BytesSource::new(bytes.clone())), None).unwrap();
    (db, bytes)
}

#[test]
fn the_cells_of_a_leaf_page_read_from_its_bytes_alone() {
    let (db, bytes) = database(300, 8);
    let t = db.table("t").unwrap().unwrap();
    let pages = db.owned_pages(t.root);
    // A tree of several levels: the root is interior, the others are leaves.
    assert!(pages.len() > 3);
    assert_eq!(pages[0], t.root);
    assert_eq!(pages.len(), {
        let (a, b) = db.tree_pages(t.root);
        a.len() + b.len()
    });
    let ps = db.page_size();
    let mut total = 0;
    for n in &pages {
        let page = &bytes[(*n as usize - 1) * ps..*n as usize * ps];
        let leaf = db.leaf_cells(page, *n);
        total += leaf.rows.len();
        assert_eq!(leaf.unread, 0);
    }
    assert_eq!(total, 300);
    // Without the file at all: the same cells.
    let alone = Database::detached(ps);
    let n = *pages.last().unwrap();
    let page = &bytes[(n as usize - 1) * ps..n as usize * ps];
    let cells = alone.leaf_cells(page, n);
    assert_eq!(cells.rows, db.leaf_cells(page, n).rows);
    assert_eq!(
        cells.rows[0].1[1],
        Value::Text(format!("row {}", cells.rows[0].0))
    );
    assert_eq!(alone.page_kind(page, n), PageKind::TableLeaf);
    assert_eq!(
        alone.page_kind(
            &bytes[(t.root as usize - 1) * ps..t.root as usize * ps],
            t.root
        ),
        PageKind::TableInterior
    );
}

#[test]
fn a_cell_that_spills_to_overflow_pages_is_counted_not_read() {
    let (db, bytes) = database(5, 3000);
    let t = db.table("t").unwrap().unwrap();
    let ps = db.page_size();
    let (mut read, mut unread) = (0, 0);
    for n in db.owned_pages(t.root) {
        let cells = db.leaf_cells(&bytes[(n as usize - 1) * ps..n as usize * ps], n);
        read += cells.rows.len();
        unread += cells.unread;
    }
    // Each row is a cell whose payload spills over: counted, never read from a page alone.
    assert_eq!((read, unread), (0, 5));
}

#[test]
fn damaged_pages_never_panic() {
    let (db, bytes) = database(120, 8);
    let ps = db.page_size();
    let leaf = db.owned_pages(db.table("t").unwrap().unwrap().root)[1];
    let good = bytes[(leaf as usize - 1) * ps..leaf as usize * ps].to_vec();
    for n in 0..good.len() {
        let mut cut = good.clone();
        cut.truncate(n);
        let _ = db.leaf_cells(&cut, leaf);
        let _ = db.page_kind(&cut, leaf);
    }
    // Random-looking damage.
    let mut seed = 0x9e37_79b9u32;
    for _ in 0..500 {
        let mut page = good.clone();
        for _ in 0..8 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            page[seed as usize % ps] = (seed >> 24) as u8;
        }
        let _ = db.leaf_cells(&page, leaf);
    }
    assert!(db.leaf_cells(&[], 1).rows.is_empty());
    assert!(Database::detached(4096).owned_pages(1).is_empty());
}
