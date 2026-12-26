use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::memory::BytesSource;
use crate::viewer::Siblings;

fn src(bytes: Vec<u8>) -> Arc<dyn DataSource> {
    Arc::new(BytesSource::new(bytes))
}

fn content(out: ViewerOutput) -> (Vec<DatabaseObject>, Vec<Vec<String>>, Option<usize>) {
    match out.content.unwrap() {
        ViewerContent::Database {
            objects,
            rows,
            deleted_from,
            deleted_note,
            derived_columns: _,
        } => {
            // The note is said apart from the rows, and only with them.
            assert_eq!(deleted_from.is_some(), deleted_note.is_some());
            assert!(rows.iter().all(|r| !r[0].starts_with("† ")));
            (objects, rows, deleted_from)
        }
        _ => panic!("not a database"),
    }
}

fn value<'a>(rows: &'a [Vec<String>], field: &str) -> &'a str {
    rows.iter()
        .find(|r| r[0] == field)
        .map(|r| r[1].as_str())
        .unwrap_or_else(|| panic!("no {field}"))
}

fn folder(files: &[(&str, &Path)]) -> Siblings {
    let files: Vec<(String, std::path::PathBuf)> = files
        .iter()
        .map(|(n, p)| (n.to_string(), p.to_path_buf()))
        .collect();
    Siblings::new(move |name| {
        let path = files.iter().find(|(n, _)| n == name)?.1.clone();
        FileDataSource::open(&path)
            .ok()
            .map(|f| Arc::new(f) as Arc<dyn DataSource>)
    })
}

use std::path::Path;

/// A database whose log holds several versions of its pages: the rows of the first
/// round are rewritten in the second, then a third transaction is left uncommitted.
fn logged(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let path = dir.join("w.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA page_size = 1024; PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);",
    )
    .unwrap();
    for i in 1..=20 {
        con.execute(
            "INSERT INTO notes VALUES (?1, ?2)",
            rusqlite::params![i, format!("first version {i}")],
        )
        .unwrap();
    }
    con.execute_batch(
        "UPDATE notes SET body = 'second version' WHERE id <= 5; DELETE FROM notes WHERE id = 20;",
    )
    .unwrap();
    let copy = dir.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(&path, copy.join("w.db")).unwrap();
    std::fs::copy(dir.join("w.db-wal"), copy.join("w.db-wal")).unwrap();
    drop(con);
    (copy.join("w.db"), copy.join("w.db-wal"))
}

fn render_wal(wal: &Path, db: &Path, page: u32) -> ViewerOutput {
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(wal).unwrap());
    SqliteWalViewer
        .render(
            &source,
            "w.db-wal",
            &ViewOptions {
                page,
                siblings: folder(&[("w.db", db)]),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap()
}

#[test]
fn a_log_is_read_by_the_frames_the_transactions_and_the_rows_of_every_version() {
    let dir = tempfile::tempdir().unwrap();
    let (db, wal) = logged(dir.path());
    let head = std::fs::read(&wal).unwrap();
    assert!(SqliteWalViewer.accepts(&head[..16], "w.db-wal"));
    assert!(!SqliteWalViewer.accepts(b"SQLite format 3\0", "w.db"));

    let (objects, header, _) = content(render_wal(&wal, &db, 0));
    assert_eq!(objects[0].name, "header");
    assert_eq!(value(&header, "page size"), "1024");
    assert!(value(&header, "header checksum").contains("(valid)"));
    // The tables the frames hold are pages of their own.
    assert!(objects.iter().any(|o| o.name == "notes"));
    assert!(value(&header, "database beside").starts_with("w.db"));

    let (_, frames, _) = content(render_wal(&wal, &db, 1));
    assert_eq!(frames[0][0], "frame");
    let states: Vec<&str> = frames[1..].iter().map(|r| r[5].as_str()).collect();
    // The inserts one by one rewrite the same leaf: its older images are superseded.
    assert!(states.contains(&"current") && states.contains(&"superseded"));
    assert!(!states.contains(&"stale") && !states.contains(&"invalid"));
    let owners: Vec<&str> = frames[1..].iter().map(|r| r[7].as_str()).collect();
    assert!(owners.contains(&"notes"));
    assert!(frames.iter().any(|r| r[2].starts_with("commit (")));

    let (_, commits, _) = content(render_wal(&wal, &db, 2));
    assert_eq!(commits[0][0], "transaction");
    // CREATE TABLE, 20 inserts, the update, the delete.
    assert!(commits.len() > 20);

    // The rows: the current images first, the older ones after the note, marked.
    let at = objects.iter().position(|o| o.name == "notes").unwrap() as u32;
    let (_, rows, deleted_from) = content(render_wal(&wal, &db, at));
    assert_eq!(rows[0][..4], ["frame", "page", "state", "rowid"]);
    assert_eq!(rows[0][4..], ["id", "body"]);
    let from = deleted_from.unwrap();
    assert!(rows[1..from].iter().all(|r| r[2] == "current"));
    // The first version of the rows the update rewrote is in the older images.
    assert!(rows[from..].iter().any(|r| r[5] == "first version 3"));
    // And row 20, deleted by the last transaction, is in an older image too.
    assert!(rows[from..]
        .iter()
        .any(|r| r[3] == "20" && r[5] == "first version 20"));
    assert!(!rows[1..from].iter().any(|r| r[3] == "20"));
}

#[test]
fn frames_of_an_earlier_generation_and_a_broken_chain_are_told_apart() {
    let dir = tempfile::tempdir().unwrap();
    let (db, wal) = logged(dir.path());
    let good = std::fs::read(&wal).unwrap();
    let size = 24 + 1024;
    let frames = (good.len() - 32) / size;
    assert!(frames > 6);
    // The last frames' salts are another generation's; one frame's page is damaged.
    let mut bytes = good.clone();
    for i in (frames - 2)..frames {
        bytes[32 + i * size + 8] ^= 0xff;
    }
    bytes[32 + 3 * size + 24 + 100] ^= 0x55;
    let stale = dir.path().join("stale-wal");
    std::fs::write(&stale, &bytes).unwrap();
    let (_, header, _) = content(render_wal(&stale, &db, 0));
    assert_eq!(value(&header, "frames stale"), "2");
    // The damaged frame ends the chain: it and what follows, up to the stale ones, are invalid.
    let (_, listing, _) = content(render_wal(&stale, &db, 1));
    let states: Vec<&str> = listing[1..].iter().map(|r| r[5].as_str()).collect();
    assert_eq!(states[3], "invalid");
    assert!(states[4..frames - 2].iter().all(|s| *s == "invalid"));
    assert_eq!(&states[frames - 2..], ["stale", "stale"]);
    assert!(states[..3]
        .iter()
        .all(|s| *s == "superseded" || *s == "current"));
    // A header that does not add up, a cut frame: said, never a panic.
    let mut bytes = good.clone();
    bytes[24] ^= 1;
    let (_, header, _) = content(render_wal_bytes(bytes.clone()));
    assert!(value(&header, "header checksum").contains("does not match"));
    bytes.truncate(bytes.len() - 100);
    let (_, header, _) = content(render_wal_bytes(bytes));
    assert!(header
        .iter()
        .any(|r| r[0] == "bytes after the last whole frame"));
}

fn render_wal_bytes(bytes: Vec<u8>) -> ViewerOutput {
    SqliteWalViewer
        .render(&src(bytes), "x.db-wal", &ViewOptions::default())
        .unwrap()
        .unwrap()
}

#[test]
fn damaged_logs_and_journals_never_panic() {
    let dir = tempfile::tempdir().unwrap();
    let (_, wal) = logged(dir.path());
    let good = std::fs::read(&wal).unwrap();
    let mut seed = 0x1234_5678u32;
    for n in (0..good.len().min(4000)).step_by(37) {
        let _ = SqliteWalViewer.render(&src(good[..n].to_vec()), "x-wal", &ViewOptions::default());
    }
    for _ in 0..300 {
        let mut bytes = good.clone();
        for _ in 0..6 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = seed as usize % bytes.len();
            bytes[at] = (seed >> 24) as u8;
        }
        let _ = SqliteWalViewer.render(&src(bytes), "x-wal", &ViewOptions::default());
    }
    let mut journal = JOURNAL_MAGIC.to_vec();
    journal.resize(512, 0);
    journal.extend(vec![0xab; 5000]);
    for n in (0..journal.len()).step_by(61) {
        let _ = SqliteJournalViewer.render(
            &src(journal[..n].to_vec()),
            "x.db-journal",
            &ViewOptions::default(),
        );
    }
    for _ in 0..300 {
        let mut bytes = journal.clone();
        for _ in 0..6 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = seed as usize % bytes.len();
            bytes[at] = (seed >> 24) as u8;
        }
        let _ = SqliteJournalViewer.render(&src(bytes), "x.db-journal", &ViewOptions::default());
    }
}

/// A journal built as SQLite writes it: a header on the first sector, then records.
fn journal(pages: &[(u32, Vec<u8>)], page_size: usize, nonce: u32, zeroed: bool) -> Vec<u8> {
    let mut out = if zeroed {
        vec![0u8; 512]
    } else {
        JOURNAL_MAGIC.to_vec()
    };
    if !zeroed {
        out.extend((pages.len() as u32).to_be_bytes());
        out.extend(nonce.to_be_bytes());
        out.extend(6u32.to_be_bytes());
        out.extend(512u32.to_be_bytes());
        out.extend((page_size as u32).to_be_bytes());
        out.resize(512, 0);
    }
    for (n, page) in pages {
        out.extend(n.to_be_bytes());
        out.extend(page);
        out.extend(journal_checksum(nonce, page).to_be_bytes());
    }
    out
}

#[test]
fn a_journal_gives_the_rows_the_transaction_replaced_against_the_databases() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("j.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("PRAGMA page_size = 1024; PRAGMA journal_mode = DELETE; CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);").unwrap();
    for i in 1..=8 {
        con.execute(
            "INSERT INTO notes VALUES (?1, ?2)",
            rusqlite::params![i, format!("before {i}")],
        )
        .unwrap();
    }
    drop(con);
    // The database as it was, then a transaction changes row 2 and deletes row 3.
    let before = std::fs::read(&path).unwrap();
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "UPDATE notes SET body = 'after 2' WHERE id = 2; DELETE FROM notes WHERE id = 3;",
    )
    .unwrap();
    drop(con);
    let reader = Database::open(src(before.clone()), None).unwrap();
    let leaf = reader
        .owned_pages(reader.table("notes").unwrap().unwrap().root)
        .into_iter()
        .find(|n| {
            reader
                .leaf_cells(&before[(*n as usize - 1) * 1024..*n as usize * 1024], *n)
                .rows
                .len()
                > 1
        });
    let leaf = leaf.unwrap();
    let image = before[(leaf as usize - 1) * 1024..leaf as usize * 1024].to_vec();
    for zeroed in [false, true] {
        let bytes = journal(&[(leaf, image.clone())], 1024, 0xdead_beef, zeroed);
        let jpath = dir.path().join(if zeroed {
            "z.db-journal"
        } else {
            "h.db-journal"
        });
        std::fs::write(&jpath, &bytes).unwrap();
        assert!(SqliteJournalViewer.accepts(&bytes[..16], "x.db-journal"));
        let siblings = folder(&[("j.db", &path)]);
        let render = |page| {
            content(
                SqliteJournalViewer
                    .render(
                        &src(bytes.clone()),
                        "j.db-journal",
                        &ViewOptions {
                            page,
                            siblings: siblings.clone(),
                            ..Default::default()
                        },
                    )
                    .unwrap()
                    .unwrap(),
            )
        };
        let (objects, header, _) = render(0);
        assert_eq!(value(&header, "page size").split(' ').next(), Some("1024"));
        assert_eq!(value(&header, "pages in the journal"), "1");
        assert_eq!(value(&header, "header").starts_with("present"), !zeroed);
        if !zeroed {
            assert_eq!(value(&header, "checksums that do not match"), "0");
            assert!(value(&header, "segment 1").contains("deadbeef"));
        }
        let (_, pages, _) = render(1);
        assert_eq!(pages[1][2], leaf.to_string());
        assert_eq!(
            pages[1][4],
            if zeroed {
                "? (no header: no nonce)"
            } else {
                "yes"
            }
        );
        assert_eq!(pages[1][5], "table leaf");
        assert_eq!(pages[1][6], "notes");
        let at = objects.iter().position(|o| o.name == "notes").unwrap() as u32;
        let (_, rows, from) = render(at);
        assert_eq!(rows[0][..3], ["page", "state", "rowid"]);
        // The rows still as they were, then those the transaction changed or removed.
        let from = from.unwrap();
        assert!(rows[1..from].iter().all(|r| r[1] == "unchanged"));
        let later: Vec<(&str, &str)> = rows[from..]
            .iter()
            .map(|r| (r[2].as_str(), r[1].as_str()))
            .collect();
        assert!(later.contains(&("2", "changed since")));
        assert!(later.contains(&("3", "gone")));
        let row2 = rows[from..].iter().find(|r| r[2] == "2").unwrap();
        assert_eq!(row2[4], "before 2");
    }
    // A damaged record is said (the checksum), not trusted.
    let mut bytes = journal(&[(leaf, image)], 1024, 1, false);
    // A byte the checksum covers (every 200th from the page's end): the record no longer adds up.
    bytes[512 + 4 + 1024 - 200] ^= 1;
    let (_, header, _) = content(
        SqliteJournalViewer
            .render(&src(bytes), "j.db-journal", &ViewOptions::default())
            .unwrap()
            .unwrap(),
    );
    assert_eq!(value(&header, "checksums that do not match"), "1");
}

/// A journal a real SQLite left behind in `PERSIST` mode: the header zeroed, the pages kept.
#[test]
fn a_persisted_journal_of_a_real_sqlite_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("PRAGMA page_size = 1024; PRAGMA journal_mode = PERSIST; CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);").unwrap();
    for i in 1..=30 {
        con.execute(
            "INSERT INTO notes VALUES (?1, ?2)",
            rusqlite::params![i, format!("old text {i}")],
        )
        .unwrap();
    }
    con.execute("UPDATE notes SET body = 'new text' WHERE id < 10", [])
        .unwrap();
    let jpath = dir.path().join("p.db-journal");
    drop(con);
    let bytes = std::fs::read(&jpath).unwrap();
    assert!(
        bytes[..8].iter().all(|b| *b == 0),
        "PERSIST zeroes the header"
    );
    assert!(SqliteJournalViewer.accepts(&bytes[..16], "p.db-journal"));
    assert!(!SqliteJournalViewer.accepts(&bytes[..16], "p.db"));
    let siblings = folder(&[("p.db", &path)]);
    let out = SqliteJournalViewer
        .render(
            &src(bytes),
            "p.db-journal",
            &ViewOptions {
                page: 0,
                siblings: siblings.clone(),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
    let (objects, header, _) = content(out);
    assert_eq!(value(&header, "page size").split(' ').next(), Some("1024"));
    assert!(value(&header, "header").starts_with("zeroed"));
    assert!(
        value(&header, "pages in the journal")
            .parse::<usize>()
            .unwrap()
            >= 1
    );
    assert!(objects.iter().any(|o| o.name == "notes"));
}

/// A real log or journal (`FORENSICS_SQLITE_LOG`: its path; the database beside it is
/// found in the same folder by its name): its header, and how many frames and tables.
#[test]
#[ignore]
fn real_sqlite_log() {
    let Ok(path) = std::env::var("FORENSICS_SQLITE_LOG") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let dir = path.parent().unwrap().to_path_buf();
    let siblings = Siblings::new(move |n| {
        FileDataSource::open(&dir.join(n))
            .ok()
            .map(|f| Arc::new(f) as Arc<dyn DataSource>)
    });
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let viewer: &dyn ViewerProvider = if name.ends_with("-wal") {
        &SqliteWalViewer
    } else {
        &SqliteJournalViewer
    };
    let t = std::time::Instant::now();
    let out = viewer
        .render(
            &source,
            &name,
            &ViewOptions {
                siblings: siblings.clone(),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
    eprintln!("rendered in {:?}", t.elapsed());
    let (objects, header, _) = content(out);
    for r in &header {
        eprintln!("{:?}", r);
    }
    for (i, o) in objects.iter().enumerate().skip(2).take(12) {
        let out = viewer
            .render(
                &source,
                &name,
                &ViewOptions {
                    page: i as u32,
                    siblings: siblings.clone(),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        let (_, rows, from) = content(out);
        eprintln!("{}: {} rows, older from {from:?}", o.name, rows.len() - 1);
    }
}

/// A table whose rows were deleted by a transaction that is all the log holds: the
/// rows exist nowhere else but in the free space of the page images.
fn deleted_in_the_log(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let path = dir.join("d.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA page_size = 1024; PRAGMA secure_delete = OFF; PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE visits (id INTEGER PRIMARY KEY, url TEXT, hits INTEGER);",
    )
    .unwrap();
    for i in 1..=60 {
        con.execute(
            "INSERT INTO visits VALUES (?1, ?2, ?3)",
            rusqlite::params![i, format!("https://visited-{i}.example.org/page"), i * 3],
        )
        .unwrap();
    }
    con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    // A few rows from the middle of pages: their cells join the free blocks.
    con.execute_batch("DELETE FROM visits WHERE id IN (7, 19, 33, 47);")
        .unwrap();
    let copy = dir.join("copy-d");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(&path, copy.join("d.db")).unwrap();
    std::fs::copy(dir.join("d.db-wal"), copy.join("d.db-wal")).unwrap();
    drop(con);
    (copy.join("d.db"), copy.join("d.db-wal"))
}

#[test]
fn rows_deleted_by_the_transaction_are_recovered_from_the_free_space_of_the_logs_images() {
    let dir = tempfile::tempdir().unwrap();
    let (db, wal) = deleted_in_the_log(dir.path());
    let (objects, header, _) = content(render_wal(&wal, &db, 0));
    assert!(
        value(&header, "rows recovered from the free space of the images")
            .parse::<usize>()
            .unwrap()
            >= 3
    );
    let at = objects.iter().position(|o| o.name == "visits").unwrap() as u32;
    let (_, rows, from) = content(render_wal(&wal, &db, at));
    assert_eq!(rows[0][4..], ["id", "url", "hits"]);
    let from = from.unwrap();
    // What the images still say, then what was deleted from them.
    assert!(rows[1..from].iter().all(|r| r[2] == "current"));
    assert!(!rows[1..from].iter().any(|r| r[3] == "19" || r[3] == "33"));
    let gone: Vec<&Vec<String>> = rows[from..]
        .iter()
        .filter(|r| r[2].starts_with("deleted in this image"))
        .collect();
    assert!(gone
        .iter()
        .any(|r| r[5] == "https://visited-19.example.org/page" && r[6] == "57"));
    assert!(gone
        .iter()
        .any(|r| r[5] == "https://visited-33.example.org/page"));
    assert!(gone
        .iter()
        .all(|r| r[2].contains("freeblock") || r[2].contains("unallocated")));
    // Each says how far it can be believed.
    assert!(gone.iter().all(|r| r[2].contains(" confidence)")));
    // A free block's first cell has lost its first bytes (its rowid is `?`): never "high".
    assert!(gone
        .iter()
        .filter(|r| r[3] == "?")
        .all(|r| !r[2].contains("high confidence")));
    // The rows that are still there are not recovered a second time as deleted.
    assert!(!gone
        .iter()
        .any(|r| r[5] == "https://visited-8.example.org/page"));
}

#[test]
fn rows_deleted_before_the_transaction_are_recovered_from_a_journals_images() {
    let dir = tempfile::tempdir().unwrap();
    let (db, wal) = deleted_in_the_log(dir.path());
    // The database with its log applied: a page image with the deleted cells in its free space.
    let applied = Database::open(
        Arc::new(FileDataSource::open(&db).unwrap()),
        Some(Arc::new(FileDataSource::open(&wal).unwrap())),
    )
    .unwrap();
    let table = applied.table("visits").unwrap().unwrap();
    let ps = applied.page_size();
    let mut images = Vec::new();
    for n in applied.owned_pages(table.root) {
        let page = applied.page_bytes(n);
        if !applied.carve_cells(&page, n, &table).is_empty() {
            images.push((n, page));
        }
    }
    assert!(!images.is_empty());
    let bytes = journal(&images, ps, 7, false);
    let path = dir.path().join("d.db-journal");
    std::fs::write(&path, &bytes).unwrap();
    let siblings = folder(&[("d.db", &db)]);
    let render = |page| {
        content(
            SqliteJournalViewer
                .render(
                    &src(bytes.clone()),
                    "d.db-journal",
                    &ViewOptions {
                        page,
                        siblings: siblings.clone(),
                        ..Default::default()
                    },
                )
                .unwrap()
                .unwrap(),
        )
    };
    let (objects, header, _) = render(0);
    assert!(
        value(&header, "rows recovered from the free space of the images")
            .parse::<usize>()
            .unwrap()
            >= 3
    );
    let at = objects.iter().position(|o| o.name == "visits").unwrap() as u32;
    let (_, rows, from) = render(at);
    let from = from.unwrap();
    assert!(rows[from..].iter().any(
        |r| r[1].starts_with("deleted before") && r[4] == "https://visited-47.example.org/page"
    ));
}

#[test]
fn the_table_of_a_page_no_tree_has_any_more_is_guessed_by_its_columns_and_said() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA page_size = 1024; PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE visits (id INTEGER PRIMARY KEY, url TEXT, hits INTEGER);
         CREATE TABLE other (id INTEGER PRIMARY KEY, label TEXT);
         INSERT INTO other VALUES (1, 'kept');
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    for i in 1..=60 {
        con.execute(
            "INSERT INTO visits VALUES (?1, ?2, ?3)",
            rusqlite::params![i, format!("https://v{i}.example.org/"), i],
        )
        .unwrap();
    }
    // The leaves are freed, their images stay in the log.
    con.execute_batch("DELETE FROM visits;").unwrap();
    let copy = dir.path().join("copy-g");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(&path, copy.join("g.db")).unwrap();
    std::fs::copy(dir.path().join("g.db-wal"), copy.join("g.db-wal")).unwrap();
    drop(con);
    let (db, wal) = (copy.join("g.db"), copy.join("g.db-wal"));
    let (objects, header, _) = content(render_wal(&wal, &db, 0));
    assert!(
        value(&header, "frames whose table was guessed").starts_with(|c: char| c.is_ascii_digit())
    );
    let at = objects.iter().position(|o| o.name == "visits").unwrap() as u32;
    let (_, rows, _) = content(render_wal(&wal, &db, at));
    assert!(rows
        .iter()
        .any(|r| r[2].contains("(table guessed)") && r[5].starts_with("https://v")));
    // Two tables with the same width would not be told apart: none is chosen.
    assert!(!objects.iter().any(|o| o.name == "other"));
}

/// The columns a table page adds to the table's own are told to the interface.
#[test]
fn the_views_own_columns_are_told_apart_from_the_tables() {
    let dir = tempfile::tempdir().unwrap();
    let (db, wal) = logged(dir.path());
    let derived = |page: u32| match render_wal(&wal, &db, page).content.unwrap() {
        ViewerContent::Database {
            derived_columns,
            objects,
            ..
        } => (derived_columns, objects),
        _ => panic!("not a database"),
    };
    // The analysis pages are the view's altogether: nothing to tell apart.
    assert!(derived(0).0.is_empty() && derived(1).0.is_empty() && derived(2).0.is_empty());
    let (_, objects) = derived(0);
    let at = objects.iter().position(|o| o.name == "notes").unwrap() as u32;
    // frame, page, state, rowid are the view's; id and body are the table's.
    assert_eq!(derived(at).0, [0, 1, 2, 3]);
}
