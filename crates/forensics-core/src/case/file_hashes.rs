//! Per-file digests computed by the "Calcul des hashs des fichiers"
//! treatment, in the case's `file_hash` table. **Every value carries the
//! algorithm that produced it** (`hash::HashAlgorithm::name`): the browser's
//! "Hash 1 (…)"/"Hash 2 (…)" columns only ever show a digest whose stored
//! algorithm is exactly the one the column is currently set to, so changing
//! those settings shows empty cells, never an old SHA-1 under a SHA-256
//! heading -- and the old values stay, ready again if the setting comes
//! back. Recomputing replaces (the old digest is removed, a superseded result
//! is no history worth keeping), per (file, algorithm), like `file_types.rs`.

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection, ToSql};

use super::file_refs::ADDRESS_CHUNK;
use super::parts::{files_with, Parts};
use super::CaseError;

/// Stores `digest` as `file_id`'s current `algorithm` digest, superseding
/// any previous one for that same algorithm only.
pub fn store_hash(
    conn: &Connection,
    file_id: i64,
    algorithm: &str,
    digest: &str,
) -> Result<(), CaseError> {
    clear_hash(conn, file_id, algorithm)?;
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO file_hash (file_id, algorithm, digest, computed_on)
         VALUES (?1, ?2, ?3, ?4)",
        params![file_id, algorithm, digest, now],
    )?;
    Ok(())
}

/// Removes `file_id`'s `algorithm` digest, if any, leaving none (an empty file
/// has no digest -- an older run may have stored the digest of empty input).
/// A superseded digest is no history worth keeping; the other algorithms' stay.
pub fn clear_hash(conn: &Connection, file_id: i64, algorithm: &str) -> Result<(), CaseError> {
    conn.execute(
        "DELETE FROM file_hash WHERE file_id = ?1 AND algorithm = ?2",
        params![file_id, algorithm],
    )?;
    Ok(())
}

/// The current digests, for `algorithms` only, of those of `addresses`
/// (entries of `source_id`) that have any: address -> algorithm -> digest.
/// What a directory listing overlays onto its rows; cost proportional to
/// the listing (same chunked shape as `file_types::types_for_addresses`).
pub fn hashes_for_addresses(
    conn: &Connection,
    source_id: i64,
    addresses: &[&str],
    algorithms: &[&str],
) -> Result<HashMap<String, HashMap<String, String>>, CaseError> {
    let mut out: HashMap<String, HashMap<String, String>> = HashMap::new();
    if algorithms.is_empty() {
        return Ok(out);
    }
    let algo_marks = vec!["?"; algorithms.len()].join(",");
    for chunk in addresses.chunks(ADDRESS_CHUNK) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT file_ref.address, file_hash.algorithm, file_hash.digest
             FROM file_ref
             JOIN file_hash ON file_hash.file_id = file_ref.id
                           AND file_hash.deleted_on IS NULL
             WHERE file_ref.source_id = ? AND file_ref.address IN ({marks})
               AND file_hash.algorithm IN ({algo_marks})"
        ))?;
        let params = std::iter::once(&source_id as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|a| a as &dyn rusqlite::ToSql))
            .chain(algorithms.iter().map(|a| a as &dyn rusqlite::ToSql));
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (address, algorithm, digest) = row?;
            out.entry(address).or_default().insert(algorithm, digest);
        }
    }
    Ok(out)
}

/// Files of `source_id` that already have a current digest for *every*
/// one of `algorithms` -- what a hashing run skips unless asked to
/// recompute.
pub fn files_with_all(
    case: Parts,
    source_id: i64,
    algorithms: &[&str],
) -> Result<HashSet<i64>, CaseError> {
    let marks = vec!["?"; algorithms.len()].join(",");
    let n = algorithms.len() as i64;
    let mut args: Vec<&dyn ToSql> = algorithms.iter().map(|a| a as &dyn ToSql).collect();
    args.push(&n);
    let which = format!(
        "t.deleted_on IS NULL AND t.algorithm IN ({marks})
         GROUP BY f.id HAVING COUNT(DISTINCT t.algorithm) = ?"
    );
    files_with(case, source_id, "file_hash", &which, &args)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::file_refs::{upsert_files, NewFile};
    use crate::case::Case;

    #[test]
    fn a_digest_is_only_ever_returned_under_its_own_algorithm() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FILE-HASH", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = crate::case::sources::add_source(
            conn,
            &crate::case::sources::NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let entry = NewFile {
            address: "fat:10".into(),
            name: "a.txt".into(),
            path: "/a.txt".into(),
            ..Default::default()
        };
        let ids = upsert_files(conn, source, None, &[entry]).unwrap();
        let file = ids[0];

        store_hash(conn, file, "SHA-1", "aaa").unwrap();
        store_hash(conn, file, "MD5", "mmm").unwrap();
        // Hash 1 now set to SHA-256: nothing to show, the SHA-1 isn't it.
        let got = hashes_for_addresses(conn, source, &["fat:10"], &["SHA-256"]).unwrap();
        assert!(got.is_empty());
        let got = hashes_for_addresses(conn, source, &["fat:10"], &["SHA-1", "MD5"]).unwrap();
        assert_eq!(got["fat:10"]["SHA-1"], "aaa");
        assert_eq!(got["fat:10"]["MD5"], "mmm");

        // Recomputing replaces that algorithm's digest only (the old one is removed).
        store_hash(conn, file, "SHA-1", "bbb").unwrap();
        let got = hashes_for_addresses(conn, source, &["fat:10"], &["SHA-1", "MD5"]).unwrap();
        assert_eq!(got["fat:10"]["SHA-1"], "bbb");
        assert_eq!(got["fat:10"]["MD5"], "mmm");
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM file_hash", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2, "the SHA-1 replaced, the MD5 kept");
    }
}
