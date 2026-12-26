//! A Windows Search index built with the real schema (`rusqlite`, test data
//! only) and read back; and, with `FORENSICS_WINSEARCH`, a real one.

use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;

const SCHEMA: &str = "
CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, UniqueKey TEXT NOT NULL UNIQUE, Name TEXT NOT NULL, PropertyId INTEGER NOT NULL, VariantType INTEGER NOT NULL, StorageType INTEGER NOT NULL, MaxSize INTEGER, Flags INTEGER NOT NULL);
CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER NOT NULL, ColumnId INTEGER NOT NULL, Value BLOB NOT NULL, PRIMARY KEY (WorkId, ColumnId)) WITHOUT ROWID;
INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES
 (33, 'a', 'System.ItemPathDisplay', 4448, 31, 1, NULL, 0),
 (39, 'b', 'System.ItemUrl', 33, 31, 1, NULL, 0),
 (93, 'c', 'System.FileOwner', 1, 31, 1, NULL, 0),
 (352, 'd', 'System.ThumbnailCacheId', 4682, 21, 1, NULL, 0),
 (445, 'e', 'System.Size', 13, 21, 1, NULL, 0),
 (450, 'f', 'System.DateModified', 15, 64, 1, NULL, 0),
 (566, 'g', 'System.ComputerName', 1, 31, 1, NULL, 0);
";

fn filetime_blob(unix: i64) -> Vec<u8> {
    (((unix + 11_644_473_600) * 10_000_000) as u64)
        .to_le_bytes()
        .to_vec()
}

#[test]
fn thumbnail_ids_are_linked_to_their_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Windows.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(SCHEMA).unwrap();
    let put = |work: i64, col: i64, v: rusqlite::types::Value| {
        con.execute(
            "INSERT INTO SystemIndex_1_PropertyStore VALUES (?1, ?2, ?3)",
            rusqlite::params![work, col, v],
        )
        .unwrap();
    };
    use rusqlite::types::Value as V;
    // Item 7: a picture with everything.
    put(
        7,
        33,
        V::Text("C:\\Utilisateurs\\ada\\Images\\vacances.jpg".into()),
    );
    put(
        7,
        39,
        V::Text("file:C:/Users/ada/Images/vacances.jpg".into()),
    );
    put(7, 93, V::Text("PC\\ada".into()));
    put(
        7,
        352,
        V::Blob(vec![0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]),
    );
    put(7, 445, V::Blob(4450u64.to_le_bytes().to_vec()));
    put(7, 450, V::Blob(filetime_blob(1_772_352_000)));
    put(7, 566, V::Text("PC".into()));
    // Item 8: no thumbnail cache id -- not listed.
    put(8, 39, V::Text("file:C:/Users/ada/notes.txt".into()));
    // Item 9: only an id and a url.
    put(9, 39, V::Text("file:C:/Windows/notepad.exe".into()));
    put(9, 352, V::Blob(vec![0, 1, 2, 3, 4, 5, 6, 7]));
    drop(con);
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let db = Database::open(source, None).unwrap();
    assert!(is_index(&db));
    let items = thumbnail_items(&db).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].cache_id, "fedcba9876543210");
    assert_eq!(
        items[0].path.as_deref(),
        Some("C:/Users/ada/Images/vacances.jpg")
    );
    assert_eq!(
        items[0].display_path.as_deref(),
        Some("C:\\Utilisateurs\\ada\\Images\\vacances.jpg")
    );
    assert_eq!(items[0].size, Some(4450));
    assert_eq!(items[0].modified.as_deref(), Some("2026-03-01 08:00:00"));
    assert_eq!(items[0].owner.as_deref(), Some("PC\\ada"));
    assert_eq!(items[0].computer.as_deref(), Some("PC"));
    assert_eq!(items[1].cache_id, "0001020304050607");
    assert_eq!(items[1].path.as_deref(), Some("C:/Windows/notepad.exe"));
    assert_eq!(items[1].size, None);
}

/// Any other database isn't an index.
#[test]
fn another_database_is_not_an_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE t (a);").unwrap();
    drop(con);
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(!is_index(&Database::open(source, None).unwrap()));
}

/// A real index (`FORENSICS_WINSEARCH=<Windows.db>`, its `-wal` beside it).
#[test]
#[ignore]
fn a_real_index_is_read() {
    let p = std::path::PathBuf::from(std::env::var("FORENSICS_WINSEARCH").unwrap());
    let wal = p.with_file_name(format!("{}-wal", p.file_name().unwrap().to_string_lossy()));
    let wal: Option<Arc<dyn DataSource>> = wal
        .exists()
        .then(|| Arc::new(FileDataSource::open(&wal).unwrap()) as Arc<dyn DataSource>);
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&p).unwrap());
    let started = std::time::Instant::now();
    let db = Database::open(source, wal).unwrap();
    assert!(is_index(&db));
    let items = thumbnail_items(&db).unwrap();
    println!(
        "{} items with a thumbnail id in {:?} (wal: {})",
        items.len(),
        started.elapsed(),
        db.has_wal()
    );
    for i in items.iter().step_by(items.len().max(10) / 10).take(8) {
        println!(
            "  {} {:?} {:?} {:?}",
            i.cache_id, i.path, i.size, i.modified
        );
    }
}

/// A real `Windows.edb` (`FORENSICS_WINSEARCH_EDB`): the items with a
/// thumbnail cache id and what the index knew of them.
#[test]
#[ignore = "needs a real Windows.edb"]
fn real_windows_edb_gives_its_thumbnail_ids() {
    let Ok(path) = std::env::var("FORENSICS_WINSEARCH_EDB") else {
        return;
    };
    let src = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = crate::ese::Database::open(src).unwrap();
    assert!(is_ese_index(&db));
    let items = thumbnail_items_ese(&db).unwrap();
    println!("{} items", items.len());
    for i in items.iter().take(8) {
        println!("{i:?}");
    }
    println!(
        "with size {}, modified {}, owner {}",
        items.iter().filter(|i| i.size.is_some()).count(),
        items.iter().filter(|i| i.modified.is_some()).count(),
        items.iter().filter(|i| i.owner.is_some()).count()
    );
    assert!(!items.is_empty());
    assert!(items
        .iter()
        .any(|i| i.path.as_deref().is_some_and(|p| p.starts_with("C:/"))));
}

/// Which properties of a real `Windows.edb` (`FORENSICS_WINSEARCH_EDB`) are
/// filled, and how often.
#[test]
#[ignore]
fn real_windows_edb_properties() {
    let Ok(path) = std::env::var("FORENSICS_WINSEARCH_EDB") else {
        return;
    };
    let src = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = crate::ese::Database::open(src).unwrap();
    let t = db.table("SystemIndex_PropertyStore").unwrap();
    let mut filled = vec![0usize; t.columns.len()];
    let mut rows = 0usize;
    db.scan(t, &mut |row| {
        rows += 1;
        for (i, v) in row.iter().enumerate() {
            if v.is_some() {
                filled[i] += 1;
            }
        }
        true
    })
    .unwrap();
    println!("{rows} rows, {} columns", t.columns.len());
    for (c, n) in t.columns.iter().zip(&filled) {
        if *n > 0 {
            println!("{n:8} type {:2} {}", c.ctype, c.name);
        }
    }
}
