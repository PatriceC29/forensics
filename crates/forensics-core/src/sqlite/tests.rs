//! Databases made by SQLite itself (through `rusqlite`, test data only) and
//! read back by this reader: rowid and WITHOUT ROWID tables deep enough to
//! have interior pages, values that overflow, every storage class, and a
//! write-ahead log holding changes the main file doesn't.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;

fn open_file(path: &Path) -> Arc<dyn DataSource> {
    Arc::new(FileDataSource::open(path).unwrap())
}

fn read_all(db: &Database, name: &str) -> Vec<(Option<i64>, Vec<Value>)> {
    let t = db
        .table(name)
        .unwrap()
        .unwrap_or_else(|| panic!("no table {name}"));
    let mut rows = Vec::new();
    db.scan(t.root, &mut |id, v| {
        rows.push((id, v));
        true
    })
    .unwrap();
    rows
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn rowid_tables_with_overflow_and_every_value_type_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, data BLOB, n REAL, big INTEGER);",
    )
    .unwrap();
    let mut expected = BTreeMap::new();
    for i in 1..=3000i64 {
        let name = format!("row {i} é");
        // A third of the blobs overflow the page (4096), a few by many pages.
        let blob = match i % 3 {
            0 => noise(i as u64, 9000 + (i as usize % 7) * 5000),
            1 => noise(i as u64, 30),
            _ => Vec::new(),
        };
        let n = i as f64 / 7.0;
        let big = i * 1_000_000_007 - if i % 2 == 0 { 5_000_000_000_000 } else { 0 };
        con.execute(
            "INSERT INTO t VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![i, name, blob, n, big],
        )
        .unwrap();
        expected.insert(i, (name, blob, n, big));
    }
    con.execute("INSERT INTO t VALUES (9999, NULL, NULL, NULL, NULL)", [])
        .unwrap();
    drop(con);
    let db = Database::open(open_file(&path), None).unwrap();
    let rows = read_all(&db, "t");
    assert_eq!(rows.len(), 3001);
    for (id, v) in &rows {
        let id = id.unwrap();
        if id == 9999 {
            assert_eq!(
                &v[1..],
                [Value::Null, Value::Null, Value::Null, Value::Null]
            );
            continue;
        }
        let (name, blob, n, big) = &expected[&id];
        assert_eq!(v[0], Value::Null, "the INTEGER PRIMARY KEY is the rowid");
        assert_eq!(v[1], Value::Text(name.clone()));
        assert_eq!(v[2], Value::Blob(blob.clone()), "row {id}");
        assert_eq!(v[3].as_f64(), Some(*n));
        assert_eq!(v[4], Value::Int(*big));
    }
    // In rowid order.
    assert!(rows.windows(2).all(|w| w[0].0 < w[1].0));
}

/// A comma or a parenthesis inside a quoted default or name is no column
/// boundary; a definition with its parentheses the wrong way round is no
/// panic.
#[test]
fn quoted_commas_and_parentheses_split_no_column() {
    assert_eq!(
        table_columns("CREATE TABLE t(a TEXT DEFAULT ',', [x,)] INT, b INTEGER CHECK (b > 0))"),
        ["a", "x,)", "b"]
    );
    assert!(table_columns("CREATE TABLE t)(").is_empty());
    assert!(table_columns("CREATE TABLE t(a TEXT DEFAULT ')'").is_empty());
}

/// A `WITHOUT ROWID` table stores its key first: a key declared after the other
/// columns still names its own values.
#[test]
fn a_without_rowid_tables_columns_name_their_own_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE t (body TEXT, id INTEGER PRIMARY KEY) WITHOUT ROWID;
         INSERT INTO t VALUES ('preuve', 42);
         CREATE TABLE u (a TEXT, b TEXT, c INTEGER, \"d\" TEXT,
           CONSTRAINT pk PRIMARY KEY (c, [a] COLLATE NOCASE DESC)) WITHOUT ROWID;
         INSERT INTO u VALUES ('x', 'y', 7, 'z');",
    )
    .unwrap();
    drop(con);
    let db = Database::open(open_file(&path), None).unwrap();
    let t = crate::sqlite::rows::table_rows_keyed(&db, "t", None);
    assert_eq!(
        crate::sqlite::rows::text(&t[0], "body").as_deref(),
        Some("preuve")
    );
    assert_eq!(crate::sqlite::rows::int(&t[0], "id"), Some(42));
    let u = crate::sqlite::rows::table_rows_keyed(&db, "u", None);
    for (col, want) in [("a", "x"), ("b", "y"), ("d", "z")] {
        assert_eq!(
            crate::sqlite::rows::text(&u[0], col).as_deref(),
            Some(want),
            "{col}"
        );
    }
    assert_eq!(crate::sqlite::rows::int(&u[0], "c"), Some(7));
}

#[test]
fn without_rowid_tables_are_read_as_index_trees() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE p (w INTEGER NOT NULL, c INTEGER NOT NULL, v BLOB NOT NULL, PRIMARY KEY (w, c)) WITHOUT ROWID;")
        .unwrap();
    for w in 1..=400i64 {
        for c in 1..=5i64 {
            con.execute(
                "INSERT INTO p VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    w,
                    c * 10,
                    noise((w * 31 + c) as u64, 20 + (c as usize) * 40)
                ],
            )
            .unwrap();
        }
    }
    drop(con);
    let db = Database::open(open_file(&path), None).unwrap();
    let rows = read_all(&db, "p");
    assert_eq!(rows.len(), 2000);
    assert!(rows.iter().all(|(id, _)| id.is_none()));
    let first = &rows[0].1;
    assert_eq!((&first[0], &first[1]), (&Value::Int(1), &Value::Int(10)));
    let key = |r: &Vec<Value>| (r[0].as_int().unwrap(), r[1].as_int().unwrap());
    assert!(rows.windows(2).all(|w| key(&w[0].1) < key(&w[1].1)));
    assert_eq!(rows[1999].1[2].as_blob().unwrap().len(), 220);
}

/// The log holds committed changes the main file lacks: they are applied;
/// a frame of a transaction that never committed is not.
#[test]
fn the_write_ahead_log_is_applied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);")
        .unwrap();
    for i in 1..=200 {
        con.execute(
            "INSERT INTO t VALUES (?1, ?2)",
            rusqlite::params![i, format!("old {i}")],
        )
        .unwrap();
    }
    con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    // After the checkpoint: changes only the log has.
    con.execute("UPDATE t SET v = 'updated' WHERE id = 5", [])
        .unwrap();
    for i in 201..=900 {
        con.execute(
            "INSERT INTO t VALUES (?1, ?2)",
            rusqlite::params![i, format!("new {i}")],
        )
        .unwrap();
    }
    // Copy while the connection is open: the main file as it is, and the log.
    let copy = dir.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(&path, copy.join("c.db")).unwrap();
    std::fs::copy(dir.path().join("c.db-wal"), copy.join("c.db-wal")).unwrap();
    drop(con);

    let main_only = Database::open(open_file(&copy.join("c.db")), None).unwrap();
    assert_eq!(read_all(&main_only, "t").len(), 200);
    let with_wal = Database::open(
        open_file(&copy.join("c.db")),
        Some(open_file(&copy.join("c.db-wal"))),
    )
    .unwrap();
    assert!(with_wal.has_wal());
    let rows = read_all(&with_wal, "t");
    assert_eq!(rows.len(), 900);
    assert_eq!(rows[4].1[1], Value::Text("updated".into()));
    assert_eq!(rows[899].1[1], Value::Text("new 900".into()));

    // A log cut in the middle of a frame still gives the commits before it.
    let wal = std::fs::read(copy.join("c.db-wal")).unwrap();
    std::fs::write(copy.join("cut.db-wal"), &wal[..wal.len() - 3000]).unwrap();
    let cut = Database::open(
        open_file(&copy.join("c.db")),
        Some(open_file(&copy.join("cut.db-wal"))),
    )
    .unwrap();
    let n = read_all(&cut, "t").len();
    assert!((200..900).contains(&n), "{n}");
}

#[test]
fn objects_list_tables_with_their_sql() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("d.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE a (x INTEGER); CREATE INDEX ia ON a (x); CREATE VIEW v AS SELECT x FROM a;",
    )
    .unwrap();
    drop(con);
    let db = Database::open(open_file(&path), None).unwrap();
    let objs = db.objects().unwrap();
    let kinds: Vec<(&str, &str)> = objs
        .iter()
        .map(|o| (o.kind.as_str(), o.name.as_str()))
        .collect();
    assert_eq!(kinds, [("table", "a"), ("index", "ia"), ("view", "v")]);
    assert!(db
        .table("A")
        .unwrap()
        .unwrap()
        .sql
        .starts_with("CREATE TABLE a"));
}

/// Damage never panics: truncated and flipped databases end in an error or
/// in fewer rows.
#[test]
fn damaged_databases_never_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("e.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB);")
        .unwrap();
    for i in 0..400i64 {
        con.execute(
            "INSERT INTO t VALUES (?1, ?2)",
            rusqlite::params![i, noise(i as u64, 200 + (i as usize % 5) * 3000)],
        )
        .unwrap();
    }
    drop(con);
    let original = std::fs::read(&path).unwrap();
    let mut seed = 0x1234_5678_9ABC_DEF1u64;
    for round in 0..150 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let mut bytes = original.clone();
        if round % 3 == 0 {
            bytes.truncate((seed % bytes.len() as u64) as usize);
        } else {
            for k in 0..12 {
                let at = ((seed >> (k * 4)) % bytes.len() as u64) as usize;
                bytes[at] ^= 0xa5;
            }
        }
        let source: Arc<dyn DataSource> =
            Arc::new(crate::viewer::testing::MemorySource::new(bytes));
        if let Ok(db) = Database::open(source, None) {
            let _ = db.objects();
            if let Ok(Some(t)) = db.table("t") {
                let _ = db.scan(t.root, &mut |_, _| true);
            }
        }
    }
}

/// A database with rows inserted then deleted, written by the real SQLite:
/// what the carver finds is checked against what was deleted.
fn carve_db(
    columns: &str,
    insert: impl Fn(&rusqlite::Connection, i64),
    delete_sql: &str,
    rows: i64,
) -> (tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA secure_delete=OFF; PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=0;",
    )
    .unwrap();
    con.execute_batch(&format!("CREATE TABLE t ({columns});"))
        .unwrap();
    for i in 1..=rows {
        insert(&con, i);
    }
    con.execute_batch(delete_sql).unwrap();
    drop(con);
    let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    (dir, Database::open(src, None).unwrap())
}

fn text_of(v: &Value) -> Option<&str> {
    v.as_text()
}

#[test]
fn deleted_rows_are_recovered_from_free_blocks_and_gaps() {
    // Every third of 1 500 rows deleted: their cells sit in free blocks.
    let (_dir, db) = carve_db(
        "id INTEGER PRIMARY KEY, name TEXT, note TEXT, n INTEGER",
        |c, i| {
            c.execute(
                "INSERT INTO t VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    i,
                    format!("name-{i}"),
                    format!("a longer note for row {i}"),
                    i * 7
                ],
            )
            .unwrap();
        },
        "DELETE FROM t WHERE id % 3 = 0;",
        1500,
    );
    let table = db.table("t").unwrap().unwrap();
    let found = db.recover(&table).unwrap();
    let names: std::collections::HashSet<String> = found
        .iter()
        .filter_map(|r| r.values.get(1).and_then(text_of).map(str::to_string))
        .collect();
    let deleted: Vec<String> = (1..=1500)
        .filter(|i| i % 3 == 0)
        .map(|i| format!("name-{i}"))
        .collect();
    let got = deleted.iter().filter(|n| names.contains(*n)).count();
    // Nothing recovered is a live row, and most deleted rows come back.
    assert!(
        got * 100 >= deleted.len() * 90,
        "{got} of {} deleted rows recovered",
        deleted.len()
    );
    let live: std::collections::HashSet<String> = (1..=1500)
        .filter(|i| i % 3 != 0)
        .map(|i| format!("name-{i}"))
        .collect();
    assert!(
        names.iter().all(|n| !live.contains(n)),
        "a live row was reported deleted"
    );
    // Whole values are intact (the note and the number).
    let r = found
        .iter()
        .find(|r| r.values.get(1).and_then(text_of) == Some("name-30"))
        .unwrap();
    assert_eq!(r.values[2].as_text(), Some("a longer note for row 30"));
    assert_eq!(r.values[3].as_int(), Some(210));
}

#[test]
fn a_table_emptied_leaves_free_pages_that_are_read() {
    let (_dir, db) = carve_db(
        "id INTEGER PRIMARY KEY, name TEXT, body TEXT",
        |c, i| {
            c.execute(
                "INSERT INTO t VALUES (?1, ?2, ?3)",
                rusqlite::params![i, format!("n{i}"), "x".repeat(200)],
            )
            .unwrap();
        },
        "DELETE FROM t;",
        400,
    );
    let table = db.table("t").unwrap().unwrap();
    let found = db.recover(&table).unwrap();
    let names: std::collections::HashSet<&str> = found
        .iter()
        .filter_map(|r| r.values.get(1).and_then(text_of))
        .collect();
    let got = (1..=400)
        .filter(|i| names.contains(format!("n{i}").as_str()))
        .count();
    assert!(got >= 360, "{got} of 400 rows recovered");
}

#[test]
fn damaged_databases_never_panic_in_the_carver() {
    let (_dir, db) = carve_db(
        "id INTEGER PRIMARY KEY, a TEXT",
        |c, i| {
            c.execute(
                "INSERT INTO t VALUES (?1, ?2)",
                rusqlite::params![i, format!("v{i}")],
            )
            .unwrap();
        },
        "DELETE FROM t WHERE id % 2 = 0;",
        300,
    );
    let mut bytes = Vec::new();
    for n in 1..=db.page_count() {
        bytes.extend_from_slice(&db.page(n).unwrap());
    }
    let mut seed = 0x2545F491u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    for round in 0..60 {
        let mut f = bytes.clone();
        for _ in 0..1 + next() % 40 {
            let at = 100 + next() % (f.len() - 100);
            f[at] = next() as u8;
        }
        if round % 4 == 0 {
            f.truncate(next() % bytes.len());
        }
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(f));
        if let Ok(db) = Database::open(src, None) {
            if let Ok(Some(t)) = db.table("t") {
                let _ = db.recover(&t);
            }
        }
    }
}

#[test]
fn a_run_of_deleted_rows_with_varied_values_is_recovered() {
    // Consecutive deletions merge into one free block: only the first cell
    // lost its start. Strings of every length (two-byte serial types), NULLs,
    // blobs, reals.
    let (_dir, db) = carve_db(
        "id INTEGER PRIMARY KEY, who TEXT, what TEXT, w REAL, d BLOB",
        |c, i| {
            let what: Option<String> = (i % 5 != 0).then(|| "w".repeat((i as usize * 7) % 90 + 1));
            c.execute(
                "INSERT INTO t VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    i,
                    format!("user{i}@example.org"),
                    what,
                    i as f64 / 4.0,
                    vec![i as u8; (i % 9) as usize]
                ],
            )
            .unwrap();
        },
        "DELETE FROM t WHERE id BETWEEN 200 AND 700;",
        900,
    );
    let table = db.table("t").unwrap().unwrap();
    let found = db.recover(&table).unwrap();
    let who: std::collections::HashSet<String> = found
        .iter()
        .filter_map(|r| r.values.get(1).and_then(text_of).map(str::to_string))
        .collect();
    let got = (200..=700)
        .filter(|i| who.contains(&format!("user{i}@example.org")))
        .count();
    // What SQLite zeroes when it frees cells at the start of the content area
    // (and on pages it empties) is gone: about three quarters come back.
    assert!(got * 100 >= 501 * 70, "{got} of 501 recovered");
    assert!(
        (1..200)
            .chain(701..=900)
            .all(|i| !who.contains(&format!("user{i}@example.org"))),
        "a live row was reported deleted"
    );
}

/// `FORENSICS_SQLITE_DIR=<folder of databases>`: the deleted rows carved from
/// each table of each database, with a few examples.
#[test]
#[ignore]
fn real_recovered_rows() {
    let dir = std::env::var("FORENSICS_SQLITE_DIR").expect("FORENSICS_SQLITE_DIR");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&e.path()).unwrap());
        let Ok(db) = Database::open(src, None) else {
            continue;
        };
        println!("== {:?} ({} pages)", e.file_name(), db.page_count());
        for t in db
            .objects()
            .unwrap()
            .into_iter()
            .filter(|o| o.kind == "table")
        {
            let started = std::time::Instant::now();
            let Ok(found) = db.recover(&t) else { continue };
            if found.is_empty() {
                continue;
            }
            let mut by: BTreeMap<&str, usize> = BTreeMap::new();
            for r in &found {
                *by.entry(r.origin).or_default() += 1;
            }
            println!(
                "  {}: {} recovered {by:?} in {:?}",
                t.name,
                found.len(),
                started.elapsed()
            );
            for r in found.iter().take(3) {
                let vals: Vec<String> = r
                    .values
                    .iter()
                    .take(6)
                    .map(|v| format!("{v:?}").chars().take(50).collect())
                    .collect();
                println!(
                    "      p{} +{} rowid {:?} {}",
                    r.page,
                    r.offset,
                    r.rowid,
                    vals.join(" | ")
                );
            }
        }
    }
}

#[test]
fn table_constraints_are_not_columns() {
    let sql = "CREATE TABLE [N]([Order] INTEGER NOT NULL PRIMARY KEY, [Id] INTEGER NOT NULL, [H] INTEGER CONSTRAINT[X] REFERENCES[H]([R]) ON DELETE CASCADE, [T] TEXT, UNIQUE([Id]) ON CONFLICT REPLACE, PRIMARY KEY ([Id]), CHECK(Id>0), FOREIGN KEY([H]) REFERENCES H(R))";
    assert_eq!(table_columns(sql), ["Order", "Id", "H", "T"]);
}

#[test]
fn a_file_cut_inside_its_header_is_refused_not_panicked_on() {
    use crate::datasource::memory::BytesSource;
    // The magic and a page size, then nothing: `read_range` stops at the end of the file.
    let mut head = b"SQLite format 3\0".to_vec();
    head.extend([0x10, 0x00, 1, 1]);
    for n in 0..100 {
        let bytes: Vec<u8> = head.iter().copied().cycle().take(n).collect();
        assert!(
            Database::open(Arc::new(BytesSource::new(bytes)), None).is_err(),
            "{n} bytes"
        );
    }
}

#[test]
fn virtual_generated_columns_are_not_in_the_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE m (id INTEGER PRIMARY KEY, a TEXT,
           v INTEGER GENERATED ALWAYS AS (length(a)), b TEXT,
           s INTEGER GENERATED ALWAYS AS (length(b)) STORED,
           w TEXT AS (a || b), c TEXT);
         INSERT INTO m (a, b, c) VALUES ('one', 'three', 'last');",
    )
    .unwrap();
    drop(con);
    let sql = "CREATE TABLE m (id INTEGER PRIMARY KEY, a TEXT,
           v INTEGER GENERATED ALWAYS AS (length(a)), b TEXT,
           s INTEGER GENERATED ALWAYS AS (length(b)) STORED,
           w TEXT AS (a || b), c TEXT)";
    assert_eq!(table_columns(sql), ["id", "a", "b", "s", "c"]);
    let db = Database::open(open_file(&path), None).unwrap();
    let rows = read_all(&db, "m");
    assert_eq!(rows[0].1[3].as_int(), Some(5));
    assert_eq!(text_of(&rows[0].1[4]), Some("last"));
}

#[test]
fn comments_inside_a_definition_are_not_columns() {
    let sql = "CREATE TABLE m (
        id TEXT NOT NULL REFERENCES t(id), -- a, b (c)
        n INTEGER NOT NULL, /* one, two (three */
        note TEXT DEFAULT '-- kept', -- tail
        z INTEGER
    ) STRICT";
    assert_eq!(table_columns(sql), ["id", "n", "note", "z"]);
}

/// A deleted row whose text a live row also has is still a deleted row: told
/// apart by its rowid when its page kept it, never dropped as a stale copy.
#[test]
fn a_deleted_row_with_a_live_rows_text_is_recovered_by_its_rowid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("d.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA secure_delete=OFF; PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=0;
         CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);",
    )
    .unwrap();
    let body = format!("le même texte {}", "x".repeat(600));
    for id in 1..=60i64 {
        con.execute("INSERT INTO t VALUES (?1, ?2)", rusqlite::params![id, body])
            .unwrap();
    }
    con.execute("DELETE FROM t WHERE id > 1", []).unwrap();
    drop(con);
    let db = Database::open(open_file(&path), None).unwrap();
    let table = db.table("t").unwrap().unwrap();
    let gone = db.recover(&table).unwrap();
    let ids: Vec<i64> = gone.iter().filter_map(|r| r.rowid).collect();
    assert!(ids.iter().any(|&id| id > 1), "{ids:?}");
    assert!(!ids.contains(&1), "the live row is no deleted one: {ids:?}");
}

/// Frames a transaction wrote without committing it (its pages spilled into the
/// log, then rolled back or cut short) are no state of the base: never a
/// "deleted" row of its history.
#[test]
fn frames_never_committed_are_not_history() {
    use crate::datasource::memory::BytesSource;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=2;
         CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
         INSERT INTO t VALUES (1, 'committed');",
    )
    .unwrap();
    con.execute_batch("BEGIN").unwrap();
    con.execute("INSERT INTO t VALUES (2, 'never committed')", [])
        .unwrap();
    // Enough to spill the transaction's pages into the log before its commit.
    for i in 3..400 {
        con.execute(
            "INSERT INTO t VALUES (?1, ?2)",
            rusqlite::params![i, "x".repeat(900)],
        )
        .unwrap();
    }
    let main = std::fs::read(&path).unwrap();
    let wal = std::fs::read(format!("{}-wal", path.display())).unwrap();
    con.execute_batch("ROLLBACK").unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(main)),
        Some(Arc::new(BytesSource::new(wal)) as Arc<dyn DataSource>),
    )
    .unwrap();
    let table = db.table("t").unwrap().unwrap();
    let history = db.recover_history(&table).unwrap();
    let said: Vec<String> = history.iter().map(|r| format!("{:?}", r.values)).collect();
    assert!(
        !said.iter().any(|s| s.contains("never committed")),
        "{said:?}"
    );
}

/// A row the log held before its newest frames (deleted since, or rewritten) comes back from the log's history.
#[test]
fn the_logs_earlier_frames_give_back_a_deleted_row() {
    use crate::datasource::memory::BytesSource;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.pragma_update(None, "journal_mode", "WAL").unwrap();
    con.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    con.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);")
        .unwrap();
    // Checkpointed: the table exists in the main file, the log starts empty.
    con.pragma_update(None, "wal_checkpoint", "TRUNCATE").ok();
    con.execute("INSERT INTO t VALUES (1, 'a message that stays')", [])
        .unwrap();
    con.execute("INSERT INTO t VALUES (2, 'a message that goes')", [])
        .unwrap();
    con.execute("DELETE FROM t WHERE id = 2", []).unwrap();
    con.execute("INSERT INTO t VALUES (3, 'a later one')", [])
        .unwrap();
    let main = std::fs::read(&path).unwrap();
    let wal = std::fs::read(format!("{}-wal", path.display())).unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(main)),
        Some(Arc::new(BytesSource::new(wal)) as Arc<dyn DataSource>),
    )
    .unwrap();
    let table = db.table("t").unwrap().unwrap();
    let history = db.recover_history(&table).unwrap();
    let said: Vec<String> = history.iter().map(|r| format!("{:?}", r.values)).collect();
    assert!(
        said.iter().any(|s| s.contains("a message that goes")),
        "{said:?}"
    );
    // A database with no log has no history.
    let plain = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap_or_default())),
        None,
    );
    if let Ok(plain) = plain {
        assert!(plain.recover_history(&table).unwrap().is_empty());
    }
}

/// A damaged page takes its own rows with it, no more: the rest of the table is
/// read, and what is missing is said.
#[test]
fn a_damaged_page_loses_its_rows_only_and_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE calls (id INTEGER PRIMARY KEY, number TEXT);
         CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
         INSERT INTO notes (body) VALUES ('kept');",
    )
    .unwrap();
    for i in 1..=2_000i64 {
        con.execute(
            "INSERT INTO calls VALUES (?1, ?2)",
            rusqlite::params![i, format!("number {i} of an invented list of calls")],
        )
        .unwrap();
    }
    let leaves: Vec<u32> = con
        .prepare("SELECT pageno FROM dbstat WHERE name = 'calls' AND pagetype = 'leaf'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(con);
    let whole = std::fs::read(&path).unwrap();
    let read = |bytes: Vec<u8>, table: &str| {
        let db = Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(bytes)),
            None,
        )
        .unwrap();
        crate::job::noting_left_out(|| rows::table_rows_keyed(&db, table, Some("id")).len())
    };
    assert_eq!(read(whole.clone(), "calls"), (2_000, vec![]));

    // One leaf in the middle is overwritten: a disk's bad sector.
    let mut bytes = whole.clone();
    let at = (leaves[leaves.len() / 2] as usize - 1) * 4096;
    bytes[at..at + 4096].fill(0);
    let (n, said) = read(bytes.clone(), "calls");
    assert!(
        (1_800..2_000).contains(&n),
        "{n} rows of {} leaves",
        leaves.len()
    );
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("calls: 1 unreadable pages or rows, the first: "),
        "{said:?}"
    );
    // The other table has nothing to say.
    assert_eq!(read(bytes, "notes"), (1, vec![]));

    // One row's pointer goes nowhere: that row only.
    let mut bytes = whole.clone();
    let at = (leaves[0] as usize - 1) * 4096;
    bytes[at + 8..at + 10].fill(0xFF);
    let (n, said) = read(bytes, "calls");
    assert_eq!((n, said.len()), (1_999, 1), "{said:?}");

    // A page met twice ends there: its rows are not read again.
    let mut bytes = whole;
    let root = whole_root(&bytes, "calls");
    let first = root * 4096 + 12;
    let cell = u16::from_be_bytes([bytes[first], bytes[first + 1]]) as usize;
    let second = u16::from_be_bytes([bytes[first + 2], bytes[first + 3]]) as usize;
    let child: Vec<u8> = bytes[root * 4096 + cell..root * 4096 + cell + 4].to_vec();
    bytes[root * 4096 + second..root * 4096 + second + 4].copy_from_slice(&child);
    let (n, said) = read(bytes, "calls");
    assert!(
        n < 2_000 && said.len() == 1 && said[0].contains("looping"),
        "{n} {said:?}"
    );
}

/// The page of `table`'s root, from 0.
fn whole_root(bytes: &[u8], table: &str) -> usize {
    let db = Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(bytes.to_vec())),
        None,
    )
    .unwrap();
    db.table(table).unwrap().unwrap().root as usize - 1
}

#[test]
fn a_table_cut_at_a_limit_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("l.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (1), (2), (3);")
        .unwrap();
    drop(con);
    let db = Database::open(open_file(&path), None).unwrap();
    let up_to = |n| crate::job::noting_left_out(|| rows::table_rows_up_to(&db, "t", None, n).len());
    assert_eq!(up_to(3), (3, vec![]));
    assert_eq!(
        up_to(2),
        (2, vec!["t: only its first 2 rows were read".to_string()])
    );
}
