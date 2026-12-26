//! Hashes computed on a case source (§6.6, "Propriétés"). Persisted in the
//! case so they survive a reopen, yet recomputable: a recompute never
//! overwrites -- it soft-deletes the previous value of that algorithm
//! (`deleted_on`) and inserts the new one, so the history of what was
//! computed and when stays in the file (§4: nothing is physically
//! destroyed). Same shape as `tags.rs`: free functions on `&Connection`.

use rusqlite::{params, Connection};

use super::CaseError;

pub struct SourceHashRow {
    pub algorithm: String,
    pub digest_hex: String,
    pub computed_on: String,
}

/// Stores `results` (`(algorithm, digest_hex)`) as `source_id`'s current
/// hashes, superseding any previous value of the same algorithm.
pub fn store_hashes(
    conn: &Connection,
    source_id: i64,
    results: &[(String, String)],
) -> Result<(), CaseError> {
    let now = crate::dates::now();
    for (algorithm, digest_hex) in results {
        conn.execute(
            "UPDATE source_hash SET deleted_on = ?1
             WHERE source_id = ?2 AND algorithm = ?3 AND deleted_on IS NULL",
            params![now, source_id, algorithm],
        )?;
        conn.execute(
            "INSERT INTO source_hash (source_id, algorithm, digest_hex, computed_on)
             VALUES (?1, ?2, ?3, ?4)",
            params![source_id, algorithm, digest_hex, now],
        )?;
    }
    Ok(())
}

/// The current (non-superseded) hash of each algorithm computed on
/// `source_id`, in the order they were first computed.
pub fn list_hashes(conn: &Connection, source_id: i64) -> Result<Vec<SourceHashRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT algorithm, digest_hex, computed_on FROM source_hash
         WHERE source_id = ?1 AND deleted_on IS NULL ORDER BY id",
    )?;
    let rows = stmt.query_map([source_id], |row| {
        Ok(SourceHashRow {
            algorithm: row.get(0)?,
            digest_hex: row.get(1)?,
            computed_on: row.get(2)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::case::sources::{self, NewSource};
    use crate::case::{hosts, Case};

    fn case_with_source() -> (tempfile::TempDir, Case, i64) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-HASH", &BTreeMap::new(), None).unwrap();
        let host = hosts::create_host(case.connection(), "PC").unwrap();
        let id = sources::add_source(
            case.connection(),
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        (dir, case, id)
    }

    #[test]
    fn a_recompute_supersedes_the_previous_value_but_keeps_it_in_the_file() {
        let (_dir, case, id) = case_with_source();
        let conn = case.connection();
        store_hashes(
            conn,
            id,
            &[("MD5".into(), "aa".into()), ("SHA-1".into(), "bb".into())],
        )
        .unwrap();
        store_hashes(conn, id, &[("MD5".into(), "cc".into())]).unwrap();

        let current = list_hashes(conn, id).unwrap();
        let md5 = current.iter().find(|h| h.algorithm == "MD5").unwrap();
        assert_eq!(md5.digest_hex, "cc");
        assert_eq!(
            current
                .iter()
                .find(|h| h.algorithm == "SHA-1")
                .unwrap()
                .digest_hex,
            "bb"
        );
        let total: i64 = conn
            .query_row("SELECT count(*) FROM source_hash", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            total, 3,
            "the superseded MD5 is soft-deleted, not destroyed"
        );
    }
}
