//! What file carving found in a source (`forensics_core::carving`): one row a
//! file (where it starts, how long, what it is) and one row a run (when, how
//! many, whether the source had unreadable areas or the scan stopped at its
//! cap). A run **replaces** the previous one of the same source: an old result
//! is not history worth keeping, and a file's place is its identity, so the
//! tags kept on a carved file (by its address `carve:<offset>:<size>`) survive a
//! re-run. Schema v55.

use rusqlite::{params, Connection, OptionalExtension};

use super::CaseError;
use crate::filesystem::carved::CarvedFile;

/// What a run says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub scanned_on: String,
    pub files: u64,
    pub unreadable: u64,
    pub truncated: bool,
}

/// Replaces the carving of `source_id` by `files`, all or nothing.
pub fn replace(
    conn: &Connection,
    source_id: i64,
    files: &[CarvedFile],
    unreadable: u64,
    truncated: bool,
) -> Result<(), CaseError> {
    conn.execute_batch("SAVEPOINT carving_replace")?;
    let result = (|| -> Result<(), CaseError> {
        conn.execute("DELETE FROM carved_file WHERE source_id = ?1", [source_id])?;
        let mut insert = conn.prepare(
            "INSERT OR REPLACE INTO carved_file (source_id, offset, size, kind, extension)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for f in files {
            insert.execute(params![
                source_id,
                f.offset as i64,
                f.size as i64,
                f.kind,
                f.extension
            ])?;
        }
        // What the file table holds of the previous run and this one no longer
        // found (fewer formats asked for): out of the views and treatments,
        // as a file gone -- the elements inside it too. Never one the
        // examiner tagged or noted: it stays, and still opens by its address.
        // The next inventory brings back any this run found again. The addresses found
        // are listed once: looked for again for each file, 2 000 took 2 s and 4 000, 8 s.
        conn.execute(
            "UPDATE file_ref SET deleted_on = ?2
             WHERE source_id = ?1 AND deleted_on IS NULL
               AND address LIKE 'carve:%' AND address NOT LIKE 'carve:dir:%'
               AND CASE WHEN instr(address, '!') > 0
                        THEN substr(address, 1, instr(address, '!') - 1)
                        ELSE address END
                 NOT IN (SELECT 'carve:' || c.offset || ':' || c.size
                         FROM carved_file c WHERE c.source_id = ?1)
               AND NOT EXISTS (SELECT 1 FROM file_tag t
                               WHERE t.file_id = file_ref.id AND t.deleted_on IS NULL)
               AND NOT EXISTS (SELECT 1 FROM file_note n
                               WHERE n.file_id = file_ref.id AND n.deleted_on IS NULL)",
            params![source_id, crate::dates::now()],
        )?;
        super::timeline::build::changed(conn, source_id, super::timeline::Family::File)?;
        conn.execute(
            "INSERT OR REPLACE INTO carved_source (source_id, scanned_on, files, unreadable, truncated)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                source_id,
                crate::dates::text(crate::dates::now_secs()),
                files.len() as i64,
                unreadable as i64,
                i64::from(truncated)
            ],
        )?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            conn.execute_batch("RELEASE carving_replace")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK TO carving_replace; RELEASE carving_replace");
            Err(e)
        }
    }
}

/// The run of `source_id`, when there was one.
pub fn summary(conn: &Connection, source_id: i64) -> Result<Option<Summary>, CaseError> {
    Ok(conn
        .query_row(
            "SELECT scanned_on, files, unreadable, truncated FROM carved_source WHERE source_id = ?1",
            [source_id],
            |r| {
                Ok(Summary {
                    scanned_on: r.get(0)?,
                    files: r.get::<_, i64>(1)? as u64,
                    unreadable: r.get::<_, i64>(2)? as u64,
                    truncated: r.get::<_, i64>(3)? != 0,
                })
            },
        )
        .optional()?)
}

/// The files of `source_id`'s run, in the order of the source; `None` when it
/// was never carved.
pub fn files(conn: &Connection, source_id: i64) -> Result<Option<Vec<CarvedFile>>, CaseError> {
    if summary(conn, source_id)?.is_none() {
        return Ok(None);
    }
    let mut stmt = conn.prepare(
        "SELECT offset, size, kind, extension FROM carved_file WHERE source_id = ?1 ORDER BY offset",
    )?;
    let rows = stmt.query_map([source_id], |r| {
        Ok(CarvedFile {
            offset: r.get::<_, i64>(0)? as u64,
            size: r.get::<_, i64>(1)? as u64,
            kind: r.get(2)?,
            extension: r.get(3)?,
        })
    })?;
    Ok(Some(rows.collect::<Result<Vec<_>, _>>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(offset: u64, kind: &str) -> CarvedFile {
        CarvedFile {
            offset,
            size: 10,
            kind: kind.into(),
            extension: kind.into(),
        }
    }

    #[test]
    fn a_run_replaces_the_previous_one_of_its_source_only() {
        use crate::case::sources::{self, NewSource};
        use crate::case::{hosts, Case};
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-CARVE", &Default::default(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let mut ids = Vec::new();
        for name in ["a.dd", "b.dd"] {
            ids.push(
                sources::add_source(
                    conn,
                    &NewSource {
                        host_id: host,
                        display_name: name,
                        backend_kind: "raw_image",
                        ..Default::default()
                    },
                )
                .unwrap(),
            );
        }
        let (one, two) = (ids[0], ids[1]);
        assert_eq!(files(conn, one).unwrap(), None);
        replace(conn, one, &[file(10, "jpeg"), file(5, "pdf")], 3, false).unwrap();
        replace(conn, two, &[file(1, "gz")], 0, true).unwrap();
        // In the order of the source.
        let got = files(conn, one).unwrap().unwrap();
        assert_eq!(got.iter().map(|f| f.offset).collect::<Vec<_>>(), [5, 10]);
        let s = summary(conn, one).unwrap().unwrap();
        assert_eq!((s.files, s.unreadable, s.truncated), (2, 3, false));
        // A new run drops the old files, and the other source's stay.
        replace(conn, one, &[], 0, false).unwrap();
        assert_eq!(files(conn, one).unwrap(), Some(Vec::new()));
        assert_eq!(files(conn, two).unwrap().unwrap().len(), 1);
        assert!(summary(conn, two).unwrap().unwrap().truncated);
        // "Réinitialiser" removes it with the rest.
        crate::case::reset::reset_source(&crate::case::parts::in_hand(conn), two).unwrap();
        assert_eq!(files(conn, two).unwrap(), None);
    }

    /// A run that no longer finds a file (fewer formats asked for): its row
    /// in the file table, and the elements inside it, leave the views --
    /// unless the examiner tagged it. A file found again comes back.
    #[test]
    fn a_file_a_new_run_no_longer_finds_leaves_the_file_table() {
        use crate::case::file_refs::{upsert_files, NewFile};
        use crate::case::sources::{self, NewSource};
        use crate::case::{hosts, Case};
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-CARVE-2", &Default::default(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let src = sources::add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "a.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        replace(
            conn,
            src,
            &[file(10, "jpeg"), file(50, "pdf"), file(90, "jpeg")],
            0,
            false,
        )
        .unwrap();
        let row = |address: &str| NewFile {
            address: address.into(),
            name: address.into(),
            path: format!("/[carving]/{address}"),
            ..Default::default()
        };
        let ids = upsert_files(
            conn,
            src,
            None,
            &[
                row("carve:10:10"),
                row("carve:10:10!zip:0"),
                row("carve:50:10"),
                row("carve:90:10"),
            ],
        )
        .unwrap();
        let tag = crate::case::tags::resolve_tag(conn, "gardé", None).unwrap();
        crate::case::file_refs::tag_file(conn, ids[3], tag).unwrap();
        // Only the PDF is asked for this time.
        replace(conn, src, &[file(50, "pdf")], 0, false).unwrap();
        let live = |id: i64| -> bool {
            conn.query_row(
                "SELECT deleted_on IS NULL FROM file_ref WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert!(
            !live(ids[0]) && !live(ids[1]),
            "the JPEG and what is inside it go"
        );
        assert!(live(ids[2]), "the PDF stays");
        assert!(live(ids[3]), "a tagged one stays");
        // Found again, an inventory brings it back.
        upsert_files(conn, src, None, &[row("carve:10:10")]).unwrap();
        assert!(live(ids[0]));
    }
}
