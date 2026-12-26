//! SQLite databases in the file viewer: a list of the schema, the tables and
//! the views, and the rows of the one chosen (one page per entry), read by the
//! hand-written reader
//! (`crate::sqlite`) -- never the C library, which can replay or checkpoint a
//! journal, a write, on evidence. The write-ahead log beside a database is
//! not applied here (the viewer is given the file alone; the artefact
//! readers do apply it). Deleted records are carved from the free blocks,
//! the unallocated space and the free pages (`sqlite::carve`) and listed after
//! each table's rows, marked `†`. A view is a stored `SELECT`: the reader has no
//! SQL engine (and the C library never touches evidence), so a view shows its
//! definition, not rows.

use std::sync::Arc;

use super::{DatabaseObject, ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::job::noting_left_out;
use crate::sqlite::{table_columns, Database, Value};

/// Rows shown per table (the rest are counted).
const MAX_ROWS: usize = 5_000;
/// Rows counted at most (a huge table must not be walked to its end for a count).
const MAX_COUNT: usize = 5_000_000;
/// Characters of a text value shown.
const MAX_TEXT: usize = 500;
const SCHEMA_PAGE: &str = "sqlite_master";
/// Empty tables searched for deleted rows (to list them grey) at most.
const MAX_EMPTY_SEARCHES: usize = 32;
/// Characters of a view's definition shown.
const MAX_VIEW_SQL: usize = 20_000;

pub(super) fn cell(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Int(i) => i.to_string(),
        Value::Real(r) => r.to_string(),
        Value::Text(t) => {
            let mut s: String = t.chars().take(MAX_TEXT).collect();
            if t.chars().count() > MAX_TEXT {
                s.push('…');
            }
            s
        }
        Value::Blob(b) => {
            let head: String = b.iter().take(16).map(|x| format!("{x:02x}")).collect();
            format!(
                "<blob {} bytes{}{}>",
                b.len(),
                if head.is_empty() { "" } else { ": " },
                head
            )
        }
    }
}

pub struct SqliteViewer;

impl ViewerProvider for SqliteViewer {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(b"SQLite format 3\0")
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        // Its write-ahead log, when the file is one of a volume: the rows only
        // the log holds are part of the database.
        let wal = options.siblings.open(&format!("{name}-wal"));
        let Ok(db) = Database::open(source.clone(), wal) else {
            return Ok(None);
        };
        let Ok(objects) = db.objects() else {
            return Ok(None);
        };
        // The tables, then the views, each by name.
        let mut listed: Vec<_> = objects
            .iter()
            .filter(|o| {
                matches!(o.kind.as_str(), "table" | "view") && !o.name.starts_with("sqlite_")
            })
            .collect();
        listed.sort_by_key(|o| (o.kind == "view", o.name.to_lowercase()));
        let mut list = vec![DatabaseObject {
            name: SCHEMA_PAGE.to_string(),
            kind: "schema",
            empty: false,
        }];
        // A table is empty when it has no row and nothing deleted can be recovered from
        // it; the search for deleted rows walks the free pages, so it is made for a few
        // tables only (the rest of the empty ones are told empty by their live rows).
        let mut searches = MAX_EMPTY_SEARCHES;
        for o in &listed {
            let is_view = o.kind == "view";
            let empty = !is_view && {
                let mut any = false;
                let (walked, left_out) = noting_left_out(|| {
                    db.scan(o.root, &mut |_, _| {
                        any = true;
                        false
                    })
                });
                walked.is_ok() && left_out.is_empty() && !any && {
                    let search = searches > 0;
                    searches = searches.saturating_sub(1);
                    !search || db.recover(o).map_or(true, |gone| gone.is_empty())
                }
            };
            list.push(DatabaseObject {
                name: o.name.clone(),
                kind: if is_view { "view" } else { "table" },
                empty,
            });
        }
        let page = (options.page as usize).min(list.len() - 1);

        // Where the rows that are gone start, and what is said of them.
        let mut deleted_from = None;
        let mut deleted_note = None;
        // The columns the view adds to the table's own.
        let mut derived: Vec<usize> = Vec::new();
        let rows = if page == 0 {
            let mut rows = vec![vec![
                "type".to_string(),
                "name".into(),
                "table".into(),
                "sql".into(),
            ]];
            for o in &objects {
                rows.push(vec![
                    o.kind.clone(),
                    o.name.clone(),
                    o.table.clone(),
                    o.sql.chars().take(MAX_TEXT).collect(),
                ]);
            }
            rows
        } else if listed[page - 1].kind == "view" {
            let v = listed[page - 1];
            vec![
                vec!["name".to_string(), "sql".into()],
                vec![v.name.clone(), v.sql.chars().take(MAX_VIEW_SQL).collect()],
            ]
        } else {
            let t = listed[page - 1];
            let cols = table_columns(&t.sql);
            let mut rows: Vec<Vec<String>> = Vec::new();
            let mut total = 0usize;
            let mut has_rowid = false;
            let (walked, left_out) = noting_left_out(|| {
                db.scan(t.root, &mut |rowid, values| {
                    total += 1;
                    if rows.len() < MAX_ROWS {
                        let mut r = Vec::with_capacity(values.len() + 1);
                        if let Some(id) = rowid {
                            has_rowid = true;
                            r.push(id.to_string());
                        }
                        r.extend(values.iter().map(cell));
                        rows.push(r);
                    }
                    total < MAX_COUNT
                })
            });
            let mut header: Vec<String> = Vec::new();
            if has_rowid {
                header.push("rowid".into());
                derived.push(0);
            }
            header.extend(cols);
            let width = rows
                .iter()
                .map(Vec::len)
                .max()
                .unwrap_or(0)
                .max(header.len());
            header.resize(width, String::new());
            rows.insert(0, header);
            if total > MAX_ROWS {
                rows.push(vec![format!(
                    "… {} more rows not shown ({} in all)",
                    total - MAX_ROWS,
                    total
                )]);
            }
            if let Err(e) = walked {
                rows.push(vec![format!("… table read stopped: {e}")]);
            }
            for what in left_out {
                rows.push(vec![format!("… not all of it could be read: {what}")]);
            }
            // What was deleted and is still in the file (free blocks, unallocated
            // space, free pages), after the rows that are there.
            if let Ok(gone) = db.recover(t) {
                if !gone.is_empty() {
                    deleted_from = Some(rows.len());
                    deleted_note = Some(format!(
                        "† {} deleted rows recovered (free blocks, unallocated space, free pages): what the file once held, not what it says now",
                        gone.len()
                    ));
                    // A last column says how each was found and how far it can be believed.
                    let shown: Vec<_> = gone.iter().take(MAX_ROWS).collect();
                    let at = shown
                        .iter()
                        .map(|r| 1 + r.values.len())
                        .chain(rows.first().map(Vec::len))
                        .max()
                        .unwrap_or(0);
                    for r in shown {
                        let mut row = vec![match r.rowid {
                            Some(id) => format!("† {id}"),
                            None => "† ?".to_string(),
                        }];
                        row.extend(r.values.iter().map(cell));
                        row.resize(at, String::new());
                        row.push(format!("{} ({})", r.confidence.label(), r.origin));
                        rows.push(row);
                    }
                    if let Some(header) = rows.first_mut() {
                        header.resize(at, String::new());
                        derived.push(header.len());
                        header.push("recovery".into());
                    }
                    if gone.len() > MAX_ROWS {
                        rows.push(vec![format!(
                            "… {} more recovered rows not shown",
                            gone.len() - MAX_ROWS
                        )]);
                    }
                }
            }
            rows
        };
        let pages = list.len() as u32;
        Ok(Some(ViewerOutput::content(
            "sqlite",
            ViewerContent::Database {
                objects: list,
                rows,
                deleted_from,
                deleted_note,
                derived_columns: derived,
            },
            page as u32,
            pages,
            Vec::new(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::file_source::FileDataSource;

    fn sheet(db: &Arc<dyn DataSource>, page: u32) -> (Vec<String>, Vec<Vec<String>>) {
        let (objects, rows) = database(db, page);
        (objects.into_iter().map(|o| o.name).collect(), rows)
    }

    fn database(db: &Arc<dyn DataSource>, page: u32) -> (Vec<DatabaseObject>, Vec<Vec<String>>) {
        let out = SqliteViewer
            .render(
                db,
                "x.db",
                &ViewOptions {
                    page,
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        match out.content.unwrap() {
            ViewerContent::Database { objects, rows, .. } => (objects, rows),
            _ => panic!("not a database"),
        }
    }

    /// Page 0 is the schema, then one page per table (sorted), a header row
    /// of the column names first, blobs abridged, long tables cut and counted.
    #[test]
    fn schema_then_one_page_per_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(
            "CREATE TABLE zeta (id INTEGER PRIMARY KEY, name TEXT, data BLOB);
             CREATE TABLE alpha (k TEXT, v INTEGER);
             CREATE INDEX idx_v ON alpha(v);
             CREATE VIEW big AS SELECT k FROM alpha WHERE v > 0;
             INSERT INTO alpha VALUES ('a', 1), ('b', NULL);",
        )
        .unwrap();
        for i in 0..(MAX_ROWS + 10) {
            con.execute(
                "INSERT INTO zeta (name, data) VALUES (?1, ?2)",
                rusqlite::params![format!("n{i}"), vec![0xABu8; 40]],
            )
            .unwrap();
        }
        drop(con);
        let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        assert!(SqliteViewer.accepts(&std::fs::read(&path).unwrap()[..16], "x.db"));

        let (names, schema) = sheet(&src, 0);
        // The tables, then the views.
        assert_eq!(names, ["sqlite_master", "alpha", "zeta", "big"]);
        let (objects, _) = database(&src, 0);
        let kinds: Vec<_> = objects.iter().map(|o| o.kind).collect();
        assert_eq!(kinds, ["schema", "table", "table", "view"]);
        assert!(schema.iter().any(|r| r[0] == "index" && r[1] == "idx_v"));

        let (_, alpha) = sheet(&src, 1);
        assert_eq!(alpha[0], ["rowid", "k", "v"]);
        assert_eq!(alpha[1][1..], ["a", "1"]);
        assert_eq!(alpha[2][2], "NULL");

        let (_, zeta) = sheet(&src, 2);
        assert_eq!(zeta[0], ["rowid", "id", "name", "data"]);
        assert!(zeta[1][3].starts_with("<blob 40 bytes: abab"));
        // The header, the rows shown, and the note on the rest.
        assert_eq!(zeta.len(), 1 + MAX_ROWS + 1);
        assert!(zeta.last().unwrap()[0].contains("10 more rows"));

        // A view shows its definition: the reader runs no SQL.
        let (_, big) = sheet(&src, 3);
        assert_eq!(big[0], ["name", "sql"]);
        assert_eq!(big[1][0], "big");
        assert!(big[1][1].contains("SELECT k FROM alpha"));
    }

    /// What only the write-ahead log holds is part of the database, when the
    /// viewer can open the log beside the file.
    #[test]
    fn rows_only_the_write_ahead_log_holds_are_shown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);",
        )
        .unwrap();
        for i in 1..=100 {
            con.execute("INSERT INTO t VALUES (?1, 'old')", [i])
                .unwrap();
        }
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        for i in 101..=150 {
            con.execute("INSERT INTO t VALUES (?1, 'only in the log')", [i])
                .unwrap();
        }
        let copy = dir.path().join("copy");
        std::fs::create_dir(&copy).unwrap();
        std::fs::copy(&path, copy.join("w.db")).unwrap();
        std::fs::copy(dir.path().join("w.db-wal"), copy.join("w.db-wal")).unwrap();
        drop(con);
        let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&copy.join("w.db")).unwrap());
        let rows = |siblings: super::super::Siblings| {
            let out = SqliteViewer
                .render(
                    &src,
                    "w.db",
                    &ViewOptions {
                        page: 1,
                        siblings,
                        ..Default::default()
                    },
                )
                .unwrap()
                .unwrap();
            match out.content.unwrap() {
                ViewerContent::Database { rows, .. } => rows.len() - 1,
                _ => panic!("not a database"),
            }
        };
        // The file alone: what the last checkpoint wrote.
        assert_eq!(rows(super::super::Siblings::default()), 100);
        // With the log opened beside it (by the file's name and `-wal`).
        let dir_of_copy = copy.clone();
        let with_log = super::super::Siblings::new(move |name| {
            FileDataSource::open(&dir_of_copy.join(name))
                .ok()
                .map(|f| Arc::new(f) as Arc<dyn DataSource>)
        });
        assert_eq!(rows(with_log), 150);
    }

    #[test]
    fn deleted_rows_follow_the_live_ones_marked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(
            "PRAGMA secure_delete=OFF; CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT);",
        )
        .unwrap();
        for i in 1..=300 {
            con.execute(
                "INSERT INTO t VALUES (?1, ?2)",
                rusqlite::params![i, format!("visited-{i}.example.org")],
            )
            .unwrap();
        }
        // A few rows only: a page left under two thirds full is rebuilt by SQLite,
        // and the cells it freed with it.
        con.execute_batch("DELETE FROM t WHERE id IN (4, 8, 12, 16, 20, 24);")
            .unwrap();
        drop(con);
        let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        let ViewerContent::Database {
            rows,
            deleted_from,
            deleted_note,
            derived_columns,
            ..
        } = SqliteViewer
            .render(
                &src,
                "x.db",
                &ViewOptions {
                    page: 1,
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap()
            .content
            .unwrap()
        else {
            panic!("not a database")
        };
        // The view is told where they start, and what they are, apart from the rows.
        let from = deleted_from.unwrap();
        assert!(deleted_note.unwrap().contains("6 deleted rows recovered"));
        assert!(rows
            .iter()
            .all(|r| !r[0].contains("deleted rows recovered")));
        let live: Vec<_> = rows[1..from].iter().map(|r| r[2].clone()).collect();
        assert!(live.contains(&"visited-1.example.org".to_string()));
        assert!(!live.contains(&"visited-4.example.org".to_string()));
        let gone: Vec<_> = rows[from..].iter().map(|r| r[2].clone()).collect();
        assert!(gone.contains(&"visited-4.example.org".to_string()));
        assert!(rows[from][0].starts_with('†'));
        // The header names the last column; each recovered row says how it was found.
        assert_eq!(rows[0].last().map(String::as_str), Some("recovery"));
        // The rowid and the recovery column are the view's own, the table's are not.
        assert_eq!(derived_columns, [0, rows[0].len() - 1]);
        let last = rows[from].last().unwrap();
        assert!(
            last.starts_with("high (") || last.starts_with("medium (") || last.starts_with("low (")
        );
    }

    /// A table with no row is listed apart; one whose rows were all deleted is not empty:
    /// they can be recovered.
    #[test]
    fn empty_tables_are_told_in_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("e.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(
            "PRAGMA secure_delete = OFF;
             CREATE TABLE never (id INTEGER PRIMARY KEY, v TEXT);
             CREATE TABLE full (id INTEGER PRIMARY KEY, v TEXT);
             CREATE TABLE emptied (id INTEGER PRIMARY KEY, v TEXT);
             CREATE VIEW v AS SELECT id FROM full;",
        )
        .unwrap();
        for i in 1..=200 {
            con.execute(
                "INSERT INTO full VALUES (?1, ?2)",
                rusqlite::params![i, format!("row number {i}")],
            )
            .unwrap();
            con.execute(
                "INSERT INTO emptied VALUES (?1, ?2)",
                rusqlite::params![i, format!("visited-{i}.example.org")],
            )
            .unwrap();
        }
        con.execute_batch("DELETE FROM emptied;").unwrap();
        drop(con);
        let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        let (objects, _) = database(&src, 0);
        let state: Vec<(&str, bool)> = objects.iter().map(|o| (o.name.as_str(), o.empty)).collect();
        // Empty: `never`. Not: the schema, `full`, the view, and `emptied` (its rows are in the free pages).
        assert!(state.contains(&("never", true)));
        assert!(state.contains(&("full", false)));
        assert!(state.contains(&("v", false)));
        assert!(state.contains(&("sqlite_master", false)));
        assert!(state.contains(&("emptied", false)));
    }

    #[test]
    fn what_is_not_a_database_declines() {
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            b"SQLite format 3\0junk".to_vec(),
        ));
        assert!(SqliteViewer
            .render(&src, "x.db", &ViewOptions::default())
            .unwrap()
            .is_none());
    }
}
