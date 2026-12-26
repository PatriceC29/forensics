use super::*;
use crate::case::Case;
use std::collections::BTreeMap;

/// A closed case whose largest part was deleted: free pages to give back.
fn half_empty_case(dir: &Path) -> PathBuf {
    let case = Case::create(dir, "TEST-COMPACT", &BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch(
            "CREATE TABLE filler (x BLOB);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 40000)
             INSERT INTO filler SELECT randomblob(2000) FROM c;
             INSERT INTO case_field (name, value) VALUES ('kept', 'yes');",
        )
        .unwrap();
    let mut case = case;
    case.save().unwrap();
    case.connection()
        .execute_batch("DELETE FROM filler")
        .unwrap();
    case.close(true).unwrap();
    path
}

#[test]
fn a_compacted_case_gives_back_its_free_pages_and_keeps_everything_else() {
    let dir = tempfile::tempdir().unwrap();
    let path = half_empty_case(dir.path());
    let found = room(&path).unwrap();
    assert!(found.proposed(), "{found:?}");

    let stages = std::sync::Mutex::new(Vec::new());
    let done = compact(&path, &AtomicBool::new(false), &|stage, _, _| {
        stages.lock().unwrap().push(stage)
    })
    .unwrap();
    assert!(done.after_bytes * 4 < done.before_bytes, "{done:?}");
    assert!(stages.lock().unwrap().contains(&Stage::Copy));
    assert!(!copy_path(&path).exists());

    let after = room(&path).unwrap();
    assert_eq!(after.free_bytes, 0);
    assert!(!after.proposed());
    let case = Case::open(&path).unwrap();
    let conn = case.connection();
    let page: i64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    let kept: String = conn
        .query_row(
            "SELECT value FROM case_field WHERE name = 'kept'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        (page, mode.as_str(), kept.as_str()),
        (PAGE_SIZE, "wal", "yes")
    );
    assert_eq!(case.reference(), "TEST-COMPACT");
    case.close(false).unwrap();
}

#[test]
fn a_cancelled_compaction_leaves_the_case_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = half_empty_case(dir.path());
    let before = fs::read(&path).unwrap();
    let err = compact(&path, &AtomicBool::new(true), &|_, _, _| {}).unwrap_err();
    assert!(
        matches!(&err, CaseError::Io(e) if e.kind() == std::io::ErrorKind::Interrupted),
        "{err}"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!copy_path(&path).exists());
    Case::open(&path).unwrap().close(false).unwrap();
}

#[test]
fn a_case_in_use_is_not_compacted() {
    let dir = tempfile::tempdir().unwrap();
    let path = half_empty_case(dir.path());
    let case = Case::open(&path).unwrap();
    // The session's transaction holds a read of the WAL: it cannot be emptied.
    case.connection()
        .execute(
            "INSERT INTO case_field (name, value) VALUES ('pending', '1')",
            [],
        )
        .unwrap();
    assert!(compact(&path, &AtomicBool::new(false), &|_, _, _| {}).is_err());
    assert!(!copy_path(&path).exists());
    case.close(true).unwrap();
    Case::open(&path).unwrap().close(false).unwrap();
}

/// Another instance has the case open and is idle -- just opened, or everything
/// saved: compacted, its next save would go into the replaced file.
#[test]
fn a_case_open_and_idle_elsewhere_is_not_compacted() {
    let dir = tempfile::tempdir().unwrap();
    let path = half_empty_case(dir.path());
    let add = |case: &Case, name: &str| {
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES (?1, '1')",
                [name],
            )
            .unwrap();
    };
    let mut case = Case::open(&path).unwrap();
    let err = compact(&path, &AtomicBool::new(false), &|_, _, _| {}).unwrap_err();
    assert!(is_locked(&err), "{err}");
    add(&case, "first");
    case.save().unwrap();
    let err = compact(&path, &AtomicBool::new(false), &|_, _, _| {}).unwrap_err();
    assert!(is_locked(&err), "{err}");
    add(&case, "second");
    case.close(true).unwrap();
    let case = Case::open(&path).unwrap();
    let saved: i64 = case
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM case_field WHERE name IN ('first', 'second')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(saved, 2);
    case.close(false).unwrap();
}

/// Nobody writes to the case while its copy is made and checked.
#[test]
fn a_case_being_compacted_cannot_be_written_to() {
    let dir = tempfile::tempdir().unwrap();
    let path = half_empty_case(dir.path());
    let refused = std::sync::Mutex::new(Vec::new());
    compact(&path, &AtomicBool::new(false), &|stage, _, _| {
        if stage != Stage::Checkpoint {
            let other = Connection::open(&path).unwrap();
            other.busy_timeout(Duration::ZERO).unwrap();
            let written =
                other.execute("INSERT INTO case_field (name, value) VALUES ('x', '1')", []);
            refused.lock().unwrap().push((stage, written.is_err()));
        }
    })
    .unwrap();
    let refused = refused.into_inner().unwrap();
    assert!(refused.iter().any(|(s, _)| *s == Stage::Copy));
    assert!(refused.iter().any(|(s, _)| *s == Stage::Check));
    assert!(refused.iter().all(|(_, r)| *r), "{refused:?}");
    // Opened again at once, while the replaced file is still held.
    let t = std::time::Instant::now();
    Case::open(&path).unwrap().close(false).unwrap();
    assert!(t.elapsed() < BUSY_TIMEOUT);
}

/// The replaced file, held a while after the rename, is let go without touching
/// what the case opened since has written (its WAL has the same name).
#[test]
fn letting_go_of_the_replaced_file_leaves_the_new_case_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = half_empty_case(dir.path());
    compact(&path, &AtomicBool::new(false), &|_, _, _| {}).unwrap();
    let mut case = Case::open(&path).unwrap();
    // A reader keeps what is saved in the WAL.
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM case_field;")
        .unwrap();
    case.connection()
        .execute(
            "INSERT INTO case_field (name, value) VALUES ('since', '1')",
            [],
        )
        .unwrap();
    case.save().unwrap();
    let wal = case.wal_bytes();
    assert!(wal > 0);
    std::thread::sleep(BUSY_TIMEOUT + Duration::from_secs(2));
    assert_eq!(case.wal_bytes(), wal);
    drop(reader);
    case.close(true).unwrap();
    let case = Case::open(&path).unwrap();
    let since: String = case
        .connection()
        .query_row(
            "SELECT value FROM case_field WHERE name = 'since'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(since, "1");
    case.close(false).unwrap();
}

/// `FORENSICS_COMPACT_COPY`: a *copy* of a real case, compacted in place.
#[test]
#[ignore]
fn real_compaction() {
    let Ok(path) = std::env::var("FORENSICS_COMPACT_COPY") else {
        return;
    };
    let path = PathBuf::from(path);
    if std::env::var_os("FORENSICS_COMPACT_OPEN").is_some() {
        // Opened (migrated) and closed first.
        let t = std::time::Instant::now();
        Case::open(&path).unwrap().close(true).unwrap();
        println!("opened and closed in {:?}", t.elapsed());
    }
    println!("before: {:?}", room(&path).unwrap());
    let t = std::time::Instant::now();
    let done = compact(&path, &AtomicBool::new(false), &|stage, done, total| {
        println!(
            "{:>6.1}s {stage:?} {done}/{total}",
            t.elapsed().as_secs_f64()
        )
    })
    .unwrap();
    println!(
        "{done:?} in {:?}; after: {:?}",
        t.elapsed(),
        room(&path).unwrap()
    );
}
