use super::*;
use crate::case::{file_refs, fulltext, hosts, raw_search, sources, timeline, windows_artifacts};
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

/// A source removed by a version that only hid it: what it left goes with the free
/// pages, the words and the dates indexed too, and nothing of the other source.
#[test]
fn compacting_erases_what_removed_sources_left() {
    let (_dir, case, removed, file) = crate::case::mail::tests::case_with_file();
    let path = case.path().to_path_buf();
    let conn = case.connection();
    let source = sources::NewSource {
        host_id: hosts::create_host(conn, "PC").unwrap(),
        display_name: "E:",
        backend_kind: "partition",
        ..Default::default()
    };
    let kept = sources::add_source(conn, &source).unwrap();
    let kept_file = file_refs::NewFile {
        address: "a".into(),
        name: "a.txt".into(),
        path: "/a.txt".into(),
        ..Default::default()
    };
    file_refs::upsert_files(conn, kept, None, &[kept_file]).unwrap();
    let artifact = windows_artifacts::NewArtifact {
        kind: "prefetch".into(),
        ..Default::default()
    };
    Index::open(&path).unwrap();
    let dates = Connection::open(timeline::file_of(&path)).unwrap();
    for (source_id, file_id, n) in [(removed, file, 3), (kept, conn.last_insert_rowid(), 2)] {
        windows_artifacts::insert(conn, source_id, &vec![artifact.clone(); n]).unwrap();
        let doc = fulltext::NewDoc {
            source_id,
            kind: fulltext::Kind::File,
            file_id,
            reference: String::new(),
            title: "word".into(),
            people: String::new(),
            body: String::new(),
            files: String::new(),
            stored_text: None,
            seam: 0,
        };
        fulltext::add(conn, &[doc]).unwrap();
        let covered = "INSERT INTO coverage VALUES (?1, 'file', '', '', '', 1, 0, 0)";
        dates.execute(covered, [source_id]).unwrap();
        fs::create_dir_all(scan_cache::folder_of(&path, source_id)).unwrap();
    }
    drop(dates);
    assert_eq!(room(&path).unwrap().removed_rows, 0);
    sources::soft_delete(conn, removed).unwrap();
    case.close(true).unwrap();
    // The words of both in one segment, as many a merge leaves them.
    let index = tantivy::Index::open_in_dir(words::folder_of(&path)).unwrap();
    let segments = || -> Vec<(u32, u32)> {
        let metas = index.searchable_segment_metas().unwrap();
        let counts = metas.iter().map(|s| (s.max_doc(), s.num_deleted_docs()));
        counts.collect()
    };
    let ids = index.searchable_segment_ids().unwrap();
    let mut writer: tantivy::IndexWriter = index.writer_with_num_threads(1, 20_000_000).unwrap();
    writer.merge(&ids).wait().unwrap();
    drop(writer);
    assert_eq!(segments(), [(2, 0)]);

    let found = room(&path).unwrap();
    assert_eq!(
        found.removed_rows, 5,
        "its file, three artefacts and one text"
    );
    assert!(!found.proposed());
    let removed_rows = PROPOSE_MIN_ROWS;
    assert!(Room {
        removed_rows,
        ..found
    }
    .proposed());

    // Stopped, what is erased stays so.
    let stop = AtomicBool::new(false);
    compact(&path, &stop, &|_, done, _| {
        stop.store(done > 0, Ordering::Relaxed)
    })
    .unwrap_err();
    let left = room(&path).unwrap().removed_rows;
    assert!(0 < left && left < 5, "{left}");

    let erased = AtomicBool::new(false);
    compact(&path, &AtomicBool::new(false), &|stage, done, total| {
        if (stage, done, total) == (Stage::Erase, left, left) {
            erased.store(true, Ordering::Relaxed);
        }
    })
    .unwrap();
    assert!(erased.into_inner());
    assert_eq!(room(&path).unwrap().removed_rows, 0);
    assert_eq!(segments(), [(1, 0)]);
    let scanned = |id| scan_cache::folder_of(&path, id).exists();
    assert_eq!((scanned(removed), scanned(kept)), (false, true));
    let ask = |conn: &Connection, what: &str| -> i64 {
        let sql = format!("SELECT {what}");
        conn.query_row(&sql, [], |r| r.get(0)).unwrap()
    };
    let dates = Connection::open(timeline::file_of(&path)).unwrap();
    assert_eq!(ask(&dates, "SUM(source) FROM coverage"), kept);
    let case = Case::open(&path).unwrap();
    for table in ["file_ref", "windows_artifact", "fulltext_doc"] {
        let of = format!("COUNT(*) FROM {table} WHERE source_id");
        assert_eq!(ask(case.connection(), &format!("{of} = {removed}")), 0);
        assert!(ask(case.connection(), &format!("{of} = {kept}")) > 0);
    }
    let journal = case.journal_entries().unwrap();
    assert!(journal.iter().any(|e| e.event == "removed_sources_purged"));
    case.close(false).unwrap();
}

/// A disk never inventoried has no file nor artefact to count: what a search found in it
/// goes all the same.
#[test]
fn compacting_erases_what_was_found_in_a_removed_disk() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "TEST-HITS", &BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    let conn = case.connection();
    let source = sources::NewSource {
        host_id: hosts::create_host(conn, "PC").unwrap(),
        display_name: "disk.dd",
        backend_kind: "image_raw",
        ..Default::default()
    };
    let disk = sources::add_source(conn, &source).unwrap();
    let search = raw_search::NewRawSearch {
        query: "word",
        kind: "text",
        case_sensitive: false,
        encodings: "utf8",
        sources: "disk.dd",
    };
    let search = raw_search::create(conn, &search).unwrap();
    let hit = raw_search::NewRawHit {
        source_id: disk,
        offset: 0,
        length: 4,
        encodings: "utf8".into(),
        context: b"word".to_vec(),
        context_start: 0,
        volume_id: None,
        file_id: None,
        file_offset: None,
        place: raw_search::Place::Outside,
        decrypted: false,
    };
    raw_search::add_hits(conn, search, &[hit]).unwrap();
    sources::soft_delete(conn, disk).unwrap();
    case.close(true).unwrap();

    assert_eq!(room(&path).unwrap().removed_rows, 0);
    compact(&path, &AtomicBool::new(false), &|_, _, _| ()).unwrap();
    let case = Case::open(&path).unwrap();
    let left = raw_search::hit_count(case.connection(), search).unwrap();
    assert_eq!(left, 0);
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

/// `FORENSICS_COMPACT_COPY`: a *copy* of a real case, compacted in place. What removed
/// sources left is erased two rows at a time, as in every test: far slower than the application.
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
    let said = std::sync::Mutex::new((None, 0));
    let done = compact(&path, &AtomicBool::new(false), &|stage, done, total| {
        let (mut last, s) = (said.lock().unwrap(), t.elapsed().as_secs());
        if last.0 != Some(stage) || s >= last.1 + 15 {
            *last = (Some(stage), s);
            println!("{s:>6} s {stage:?} {done}/{total}");
        }
    })
    .unwrap();
    println!(
        "{done:?} in {:?}; after: {:?}",
        t.elapsed(),
        room(&path).unwrap()
    );
}
