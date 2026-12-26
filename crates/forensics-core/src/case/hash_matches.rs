//! What "Comparaison de hash" found: which hash bases (application data,
//! `crate::hashdb`) hold a file's digests, in the case's `file_hash_match`
//! table -- a *collection* per file (one row per base), each row keeping
//! the base's id, its name and category as they were, and the algorithm and
//! digest that matched: file ↔ digest ↔ base ↔ category. A new comparison
//! of a source supersedes its previous rows (soft deletion, §4), so what's
//! shown is the last comparison's result. **Exact and perceptual matches
//! share the table** (a perceptual one has a `distance` and the
//! `orientation` that matched, an exact one neither): each comparison
//! supersedes only its own kind, so running one never erases the other's.

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection};

use super::file_refs::ADDRESS_CHUNK;
use super::parts::{algorithms_of, clear_matches, files_with, Parts};
use super::CaseError;

/// One match to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMatch {
    pub base_id: String,
    pub base_name: String,
    /// `notable` / `irrelevant` / `uncategorized`.
    pub category: String,
    /// What matched: `SHA-1`, or `MD5+SHA-1` for a pair.
    pub algorithm: String,
    /// Its hex digest(s), `+`-joined for a pair.
    pub digest: String,
    /// A perceptual match: the bits that differ, and which orientation of the
    /// file's picture matched (0: as it is). `None` for an exact match.
    pub distance: Option<u32>,
    pub orientation: Option<u32>,
}

/// A match as listed: the base's name and category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchSummary {
    pub base_name: String,
    pub category: String,
}

/// Removes every exact match of `source_id`'s files (a superseded result is no
/// history worth keeping; the ones earlier versions only marked deleted go too):
/// a new comparison of the source starts from nothing. How many were current.
pub fn clear_source(conn: &Connection, source_id: i64) -> Result<u64, CaseError> {
    let current = conn.execute(
        "DELETE FROM file_hash_match
         WHERE deleted_on IS NULL AND distance IS NULL
           AND file_id IN (SELECT id FROM file_ref WHERE source_id = ?1)",
        params![source_id],
    )?;
    conn.execute(
        "DELETE FROM file_hash_match
         WHERE deleted_on IS NOT NULL AND distance IS NULL
           AND file_id IN (SELECT id FROM file_ref WHERE source_id = ?1)",
        params![source_id],
    )?;
    Ok(current as u64)
}

/// Removes the matches of `source_id`'s files that have no digest of
/// `algorithms` any more: a comparison visits only files with one,
/// and replaces those file by file ([`clear_file`]) -- so a comparison cut
/// short leaves every file with a coherent result, its new or its old one.
pub fn clear_without_digests(
    case: Parts,
    source_id: i64,
    algorithms: &[String],
) -> Result<(), CaseError> {
    clear_matches(case, source_id, "file_hash", algorithms, "NULL")
}

/// Removes `file_id`'s exact matches (before storing its new ones).
pub fn clear_file(conn: &Connection, file_id: i64) -> Result<(), CaseError> {
    conn.prepare_cached("DELETE FROM file_hash_match WHERE file_id = ?1 AND distance IS NULL")?
        .execute(params![file_id])?;
    Ok(())
}

/// Removes `file_id`'s perceptual matches.
pub fn clear_file_perceptual(conn: &Connection, file_id: i64) -> Result<(), CaseError> {
    conn.prepare_cached("DELETE FROM file_hash_match WHERE file_id = ?1 AND distance IS NOT NULL")?
        .execute(params![file_id])?;
    Ok(())
}

/// Stores `file_id`'s matches.
pub fn store_matches(
    conn: &Connection,
    file_id: i64,
    matches: &[NewMatch],
) -> Result<(), CaseError> {
    let now = crate::dates::now();
    let mut stmt = conn.prepare_cached(
        "INSERT INTO file_hash_match
           (file_id, base_id, base_name, category, algorithm, digest, matched_on,
            distance, orientation)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    for m in matches {
        stmt.execute(params![
            file_id,
            m.base_id,
            m.base_name,
            m.category,
            m.algorithm,
            m.digest,
            now,
            m.distance,
            m.orientation
        ])?;
    }
    Ok(())
}

/// The current digests of `file_id` for `algorithms`: algorithm -> hex.
pub fn digests_of(
    conn: &Connection,
    file_id: i64,
    algorithms: &[String],
) -> Result<HashMap<String, String>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT algorithm, digest FROM file_hash WHERE file_id = ?1 AND deleted_on IS NULL",
    )?;
    let rows = stmt.query_map([file_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        let (algorithm, digest) = row?;
        if algorithms.contains(&algorithm) {
            out.insert(algorithm, digest);
        }
    }
    Ok(out)
}

/// Files of `source_id` with a current digest of any of `algorithms` --
/// the only ones a comparison can match.
pub fn files_with_digests(
    case: Parts,
    source_id: i64,
    algorithms: &[String],
) -> Result<HashSet<i64>, CaseError> {
    files_with_algorithms(case, source_id, "file_hash", algorithms)
}

/// The files of `source_id` that `table` keeps something of by one of `algorithms`.
pub(super) fn files_with_algorithms(
    case: Parts,
    source_id: i64,
    table: &str,
    algorithms: &[String],
) -> Result<HashSet<i64>, CaseError> {
    let marks = vec!["?"; algorithms.len()].join(",");
    let args: Vec<&dyn rusqlite::ToSql> = algorithms.iter().map(|a| a as _).collect();
    let which = format!("t.deleted_on IS NULL AND t.algorithm IN ({marks})");
    files_with(case, source_id, table, &which, &args)
}

/// The algorithms the case's files have digests of, each with how many
/// files: what a comparison can use.
pub fn case_digest_algorithms(case: Parts) -> Result<Vec<(String, u64)>, CaseError> {
    algorithms_of(case, "file_hash")
}

/// The current matches of those of `addresses` (entries of `source_id`)
/// that have any: address -> matches, by base name. What a directory listing
/// overlays onto its rows (same chunked shape as
/// `file_hashes::hashes_for_addresses`).
pub fn matches_for_addresses(
    conn: &Connection,
    source_id: i64,
    addresses: &[&str],
) -> Result<HashMap<String, Vec<MatchSummary>>, CaseError> {
    let mut out: HashMap<String, Vec<MatchSummary>> = HashMap::new();
    for chunk in addresses.chunks(ADDRESS_CHUNK) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT f.address, m.base_name, m.category FROM file_ref f
             JOIN file_hash_match m ON m.file_id = f.id AND m.deleted_on IS NULL
             WHERE f.source_id = ? AND f.address IN ({marks})
             ORDER BY m.base_name"
        ))?;
        let params = std::iter::once(&source_id as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|a| a as &dyn rusqlite::ToSql));
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |r| {
            Ok((
                r.get::<_, String>(0)?,
                MatchSummary {
                    base_name: r.get(1)?,
                    category: r.get(2)?,
                },
            ))
        })?;
        for row in rows {
            let (address, m) = row?;
            out.entry(address).or_default().push(m);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::file_hashes::store_hash;
    use crate::case::file_refs::{upsert_files, NewFile};
    use crate::case::parts::in_hand;
    use crate::case::sources::{add_source, NewSource};
    use crate::case::Case;

    fn m(base: &str, category: &str) -> NewMatch {
        NewMatch {
            base_id: format!("id-{base}"),
            base_name: base.into(),
            category: category.into(),
            algorithm: "SHA-1".into(),
            digest: "00".into(),
            distance: None,
            orientation: None,
        }
    }

    #[test]
    fn matches_are_a_collection_per_file_superseded_by_a_new_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "MATCHES", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let file = |a: &str| NewFile {
            address: a.into(),
            name: a.into(),
            path: format!("/{a}"),
            ..Default::default()
        };
        let ids = upsert_files(conn, source, None, &[file("a"), file("b")]).unwrap();
        store_hash(conn, ids[0], "SHA-1", "aa").unwrap();
        store_hash(conn, ids[0], "MD5", "bb").unwrap();
        assert_eq!(
            case_digest_algorithms(&in_hand(conn)).unwrap(),
            [("MD5".to_string(), 1), ("SHA-1".to_string(), 1)]
        );
        assert_eq!(
            files_with_digests(&in_hand(conn), source, &["SHA-1".into()]).unwrap(),
            [ids[0]].into()
        );
        assert_eq!(
            digests_of(conn, ids[0], &["SHA-1".into()]).unwrap(),
            [("SHA-1".to_string(), "aa".to_string())].into()
        );

        store_matches(
            conn,
            ids[0],
            &[m("NSRL", "irrelevant"), m("Windows 11", "notable")],
        )
        .unwrap();
        let got = matches_for_addresses(conn, source, &["a", "b"]).unwrap();
        assert_eq!(got.len(), 1);
        let names: Vec<&str> = got["a"].iter().map(|m| m.base_name.as_str()).collect();
        assert_eq!(names, ["NSRL", "Windows 11"]);

        assert_eq!(clear_source(conn, source).unwrap(), 2);
        assert!(matches_for_addresses(conn, source, &["a"])
            .unwrap()
            .is_empty());
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM file_hash_match", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "superseded and removed");
    }

    #[test]
    fn files_that_lost_their_digest_lose_their_matches_others_are_replaced_one_by_one() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "MATCHES-2", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "vol",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let file = |a: &str| NewFile {
            address: a.into(),
            name: a.into(),
            path: format!("/{a}"),
            ..Default::default()
        };
        let ids = upsert_files(conn, source, None, &[file("a"), file("b")]).unwrap();
        store_hash(conn, ids[0], "SHA-1", "aa").unwrap();
        store_matches(conn, ids[0], &[m("NSRL", "irrelevant")]).unwrap();
        store_matches(conn, ids[1], &[m("NSRL", "irrelevant")]).unwrap();
        // b has no SHA-1 digest: its match goes; a's stays until replaced.
        clear_without_digests(&in_hand(conn), source, &["SHA-1".into()]).unwrap();
        let got = matches_for_addresses(conn, source, &["a", "b"]).unwrap();
        assert!(got.contains_key("a") && !got.contains_key("b"));
        clear_file(conn, ids[0]).unwrap();
        store_matches(conn, ids[0], &[m("Windows 11", "notable")]).unwrap();
        let got = matches_for_addresses(conn, source, &["a"]).unwrap();
        assert_eq!(got["a"].len(), 1);
        assert_eq!(got["a"][0].base_name, "Windows 11");
    }
}
