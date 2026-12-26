//! Advanced searches ("Recherche avancée") and what they found, kept in the
//! case until the user deletes the search (soft: `deleted_on`). Written by
//! the search treatment as it reads, read a page at a time by the search
//! view. Schema v34.

use std::collections::HashMap;

use rusqlite::{params, params_from_iter, Connection};

use super::artifact_query::{self, Cell, Query};
use super::fulltext::{self, Hit, Kind};
use super::item_tags::{search_hit_ids, SearchHitKind};
use super::parts::{once, Parts};
use super::CaseError;

/// A search, as listed: its terms with what each found.
#[derive(Debug, Clone)]
pub struct TextSearchRow {
    pub id: i64,
    pub terms: Vec<TermRow>,
    /// `file`, `mail`, `artifact`, comma-separated.
    pub kinds: String,
    pub sources: String,
    pub used_index: bool,
    pub state: String,
    pub note: Option<String>,
    pub created_on: String,
}

#[derive(Debug, Clone)]
pub struct TermRow {
    pub id: i64,
    pub term: String,
    /// Items it was found in.
    pub items: i64,
    /// Matches in all.
    pub matches: i64,
}

/// One match, with the text around it.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchRow {
    /// Where it is in the item's text (characters).
    pub position: u64,
    pub before: String,
    pub matched: String,
    pub after: String,
}

/// An item a term was found in, to store.
pub struct NewHit<'a> {
    pub term_id: i64,
    pub kind: Kind,
    pub source_id: i64,
    pub file_id: i64,
    pub reference: &'a str,
    pub title: &'a str,
    pub matches: u64,
    pub contexts: &'a [MatchRow],
}

/// Starts a search of `terms` (as typed, in order). Returns its id and its
/// terms' ids, in the same order.
pub fn create(
    conn: &Connection,
    terms: &[String],
    kinds: &str,
    sources: &str,
    used_index: bool,
) -> Result<(i64, Vec<i64>), CaseError> {
    conn.execute(
        "INSERT INTO text_search (terms, kinds, sources, used_index, created_on)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            terms.join("\n"),
            kinds,
            sources,
            used_index,
            crate::dates::now()
        ],
    )?;
    let id = conn.last_insert_rowid();
    let mut ids = Vec::with_capacity(terms.len());
    for (position, term) in terms.iter().enumerate() {
        conn.execute(
            "INSERT INTO text_search_term (search_id, position, term) VALUES (?1, ?2, ?3)",
            params![id, position as i64, term],
        )?;
        ids.push(conn.last_insert_rowid());
    }
    Ok((id, ids))
}

/// The names of the sources search `id` reads, as shown.
pub fn set_sources(conn: &Connection, id: i64, sources: &str) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE text_search SET sources = ?2 WHERE id = ?1",
        params![id, sources],
    )?;
    Ok(())
}

/// Stores an item a term was found in, with its matches' contexts.
pub fn add_hit(conn: &Connection, hit: &NewHit) -> Result<(), CaseError> {
    conn.prepare_cached(
        "INSERT INTO text_search_hit (term_id, kind, source_id, file_id, ref, title, matches)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        hit.term_id,
        hit.kind.as_str(),
        hit.source_id,
        hit.file_id,
        hit.reference,
        hit.title,
        hit.matches as i64
    ])?;
    let hit_id = conn.last_insert_rowid();
    let mut insert = conn.prepare_cached(
        "INSERT INTO text_search_match (hit_id, position, before, matched, after)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for m in hit.contexts {
        insert.execute(params![
            hit_id,
            m.position as i64,
            m.before,
            m.matched,
            m.after
        ])?;
    }
    Ok(())
}

/// Ends search `id` (`done`, `cancelled`, `failed`): each term's totals
/// counted from what was stored.
pub fn finish(
    conn: &Connection,
    id: i64,
    state: &str,
    note: Option<&str>,
) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE text_search_term SET
           items = (SELECT COUNT(*) FROM text_search_hit WHERE term_id = text_search_term.id),
           matches = (SELECT COALESCE(SUM(matches), 0) FROM text_search_hit
                      WHERE term_id = text_search_term.id)
         WHERE search_id = ?1",
        [id],
    )?;
    conn.execute(
        "UPDATE text_search SET state = ?2, note = ?3 WHERE id = ?1",
        params![id, state, note],
    )?;
    Ok(())
}

/// Every search not deleted, the latest first.
pub fn list(conn: &Connection) -> Result<Vec<TextSearchRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, kinds, sources, used_index, state, note, created_on
         FROM text_search WHERE deleted_on IS NULL ORDER BY id DESC",
    )?;
    let mut searches: Vec<TextSearchRow> = stmt
        .query_map([], |r| {
            Ok(TextSearchRow {
                id: r.get(0)?,
                terms: Vec::new(),
                kinds: r.get(1)?,
                sources: r.get(2)?,
                used_index: r.get(3)?,
                state: r.get(4)?,
                note: r.get(5)?,
                created_on: r.get(6)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    // Counted now: right while the search runs, after a crash, and once a
    // source is removed (`items`/`matches` are what `finish` counted).
    let mut terms = conn.prepare_cached(&format!(
        "SELECT t.id, t.term,
                (SELECT COUNT(*) FROM {LIVE_HITS} WHERE h.term_id = t.id),
                (SELECT COALESCE(SUM(h.matches), 0) FROM {LIVE_HITS} WHERE h.term_id = t.id)
         FROM text_search_term t WHERE t.search_id = ?1 ORDER BY t.position"
    ))?;
    for s in &mut searches {
        s.terms = terms
            .query_map([s.id], |r| {
                Ok(TermRow {
                    id: r.get(0)?,
                    term: r.get(1)?,
                    items: r.get(2)?,
                    matches: r.get(3)?,
                })
            })?
            .collect::<Result<_, _>>()?;
    }
    Ok(searches)
}

/// The items a search shows: those in a source still in the case.
const LIVE_HITS: &str =
    "text_search_hit h JOIN source s ON s.id = h.source_id AND s.deleted_on IS NULL";

/// The stored item columns `stored_hit` reads, `h` the item.
const HIT_COLUMNS: &str = "h.id, h.kind, h.source_id, h.file_id, h.ref, h.title, h.matches";

/// A page of the items term `term_id` was found in, each resolved to the row
/// it stands for now (an item whose row is gone -- a newer Mail run -- left
/// out), with its stored id and match count; and how many there are.
pub fn hits(
    conn: &Connection,
    term_id: i64,
    offset: u64,
    limit: u64,
) -> Result<(Vec<(fulltext::Found, u64)>, u64), CaseError> {
    let total = hit_count(conn, term_id)?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {HIT_COLUMNS} FROM {LIVE_HITS}
         WHERE h.term_id = ?1 ORDER BY h.matches DESC, h.id LIMIT ?2 OFFSET ?3"
    ))?;
    let rows = stmt
        .query_map(params![term_id, limit as i64, offset as i64], stored_hit)?
        .collect::<Result<_, _>>()?;
    Ok((resolve_counted(conn, rows)?, total))
}

/// A stored item (`id, kind, source_id, file_id, ref, title, matches`).
fn stored_hit(r: &rusqlite::Row) -> rusqlite::Result<(Hit, u64)> {
    Ok((
        Hit {
            doc_id: r.get(0)?,
            kind: Kind::parse(&r.get::<_, String>(1)?).unwrap_or(Kind::File),
            source_id: r.get(2)?,
            file_id: r.get(3)?,
            reference: r.get(4)?,
            title: r.get(5)?,
        },
        r.get::<_, i64>(6)? as u64,
    ))
}

/// Items resolved to their rows, with their counts (those whose row is gone
/// left out).
fn resolve_counted(
    conn: &Connection,
    rows: Vec<(Hit, u64)>,
) -> Result<Vec<(fulltext::Found, u64)>, CaseError> {
    let counts: HashMap<i64, u64> = rows.iter().map(|(h, n)| (h.doc_id, *n)).collect();
    let hits = rows.into_iter().map(|(h, _)| h).collect();
    Ok(fulltext::resolve(conn, hits)?
        .into_iter()
        .map(|f| {
            let n = counts.get(&f.hit.doc_id).copied().unwrap_or(0);
            (f, n)
        })
        .collect())
}

/// How many items term `term_id` was found in.
pub fn hit_count(conn: &Connection, term_id: i64) -> Result<u64, CaseError> {
    let n: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM {LIVE_HITS} WHERE h.term_id = ?1"),
        [term_id],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

/// The ids of term `term_id`'s items that `query` keeps (the table's column
/// filters, search box, sort, tag), in its order.
pub fn matching_ids(case: Parts, term_id: i64, query: &Query) -> Result<Vec<i64>, CaseError> {
    let ids = once(case, |conn| {
        let sql = "SELECT id FROM text_search_hit WHERE term_id = ?1 ORDER BY matches DESC, id";
        search_hit_ids(conn, SearchHitKind::Text, sql, term_id, &query.tags)
    })?;
    let text = |s: &str| Cell::Text(s.to_string());
    artifact_query::select_ids(
        case,
        &ids,
        hits_by_ids,
        query,
        &["origin", "name", "detail", "source", "when"],
        |h| h.found.hit.doc_id,
        |h, column| match column {
            "origin" => text(h.found.hit.kind.as_str()),
            "name" => text(&h.found.name),
            "detail" => text(&h.found.detail),
            "source" => text(&h.found.source_display_name),
            "when" => text(h.found.when.as_deref().unwrap_or_default()),
            "matches" => Cell::Number(h.matches as f64),
            _ => Cell::Empty,
        },
    )
}

/// An item of a term, resolved, with the search and the term it belongs to.
pub struct HitOfTerm {
    pub found: fulltext::Found,
    pub matches: u64,
    pub search_id: i64,
    pub term_id: i64,
    pub term: String,
}

/// Items `ids`, resolved (those whose row is gone left out), in the order of
/// their search, term and match count.
pub fn hits_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<HitOfTerm>, CaseError> {
    let mut out = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!(
            "SELECT {HIT_COLUMNS}, t.search_id, t.id, t.term
             FROM {LIVE_HITS} JOIN text_search_term t ON t.id = h.term_id
             WHERE h.id IN ({marks})
             ORDER BY t.search_id, t.position, h.matches DESC, h.id"
        ))?;
        let rows: Vec<(Hit, u64, i64, i64, String)> = stmt
            .query_map(params_from_iter(chunk), |r| {
                Ok((
                    Hit {
                        doc_id: r.get(0)?,
                        kind: Kind::parse(&r.get::<_, String>(1)?).unwrap_or(Kind::File),
                        source_id: r.get(2)?,
                        file_id: r.get(3)?,
                        reference: r.get(4)?,
                        title: r.get(5)?,
                    },
                    r.get::<_, i64>(6)? as u64,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        let mut by_id: HashMap<i64, (u64, i64, i64, String)> = HashMap::new();
        let mut hits = Vec::with_capacity(rows.len());
        for (hit, matches, search_id, term_id, term) in rows {
            by_id.insert(hit.doc_id, (matches, search_id, term_id, term));
            hits.push(hit);
        }
        for found in fulltext::resolve(conn, hits)? {
            if let Some((matches, search_id, term_id, term)) = by_id.remove(&found.hit.doc_id) {
                out.push(HitOfTerm {
                    found,
                    matches,
                    search_id,
                    term_id,
                    term,
                });
            }
        }
    }
    Ok(out)
}

/// Where item `hit_id` is in its term's order (for landing on it).
pub fn position_of(conn: &Connection, term_id: i64, hit_id: i64) -> Result<Option<u64>, CaseError> {
    use rusqlite::OptionalExtension;
    let Some(matches) = conn
        .query_row(
            "SELECT matches FROM text_search_hit WHERE id = ?1 AND term_id = ?2",
            params![hit_id, term_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let before: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM {LIVE_HITS}
             WHERE h.term_id = ?1 AND (h.matches > ?2 OR (h.matches = ?2 AND h.id < ?3))"
        ),
        params![term_id, matches, hit_id],
        |r| r.get(0),
    )?;
    Ok(Some(before as u64))
}

/// Item `hit_id` as stored -- what it is, as a `Hit` -- and the term it was
/// found for (as typed).
pub fn hit(conn: &Connection, hit_id: i64) -> Result<Option<(Hit, String)>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT h.id, h.kind, h.source_id, h.file_id, h.ref, h.title, t.term
             FROM text_search_hit h JOIN text_search_term t ON t.id = h.term_id
             WHERE h.id = ?1",
            [hit_id],
            |r| {
                Ok((
                    Hit {
                        doc_id: r.get(0)?,
                        kind: Kind::parse(&r.get::<_, String>(1)?).unwrap_or(Kind::File),
                        source_id: r.get(2)?,
                        file_id: r.get(3)?,
                        reference: r.get(4)?,
                        title: r.get(5)?,
                    },
                    r.get(6)?,
                ))
            },
        )
        .optional()?)
}

/// The matches kept for item `hit_id`, in the order of its text.
pub fn matches(conn: &Connection, hit_id: i64) -> Result<Vec<MatchRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT position, before, matched, after FROM text_search_match
         WHERE hit_id = ?1 ORDER BY position",
    )?;
    let rows = stmt.query_map([hit_id], |r| {
        Ok(MatchRow {
            position: r.get::<_, i64>(0)? as u64,
            before: r.get(1)?,
            matched: r.get(2)?,
            after: r.get(3)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// Deletes search `id` from the tree (kept in the case, never shown again).
pub fn delete(conn: &Connection, id: i64) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE text_search SET deleted_on = ?2 WHERE id = ?1 AND deleted_on IS NULL",
        params![id, crate::dates::now()],
    )?;
    Ok(())
}

/// Removes what searches found in sources `source_ids` (a source reset).
pub fn purge_sources(conn: &Connection, source_ids: &[i64]) -> Result<(), CaseError> {
    if source_ids.is_empty() {
        return Ok(());
    }
    let marks = vec!["?"; source_ids.len()].join(",");
    conn.execute(
        &format!(
            "DELETE FROM text_search_match WHERE hit_id IN
             (SELECT id FROM text_search_hit WHERE source_id IN ({marks}))"
        ),
        params_from_iter(source_ids),
    )?;
    conn.execute(
        &format!("DELETE FROM text_search_hit WHERE source_id IN ({marks})"),
        params_from_iter(source_ids),
    )?;
    conn.execute(
        "UPDATE text_search_term SET
           items = (SELECT COUNT(*) FROM text_search_hit WHERE term_id = text_search_term.id),
           matches = (SELECT COALESCE(SUM(matches), 0) FROM text_search_hit
                      WHERE term_id = text_search_term.id)",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::Case;

    #[test]
    fn a_search_keeps_what_each_term_found_until_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let case =
            Case::create(dir.path(), "TXT", &std::collections::BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = crate::case::sources::add_source(
            conn,
            &crate::case::sources::NewSource {
                host_id: host,
                display_name: "disk.E01",
                backend_kind: "e01_image",
                origin_path: Some("/tmp/x"),
                ..Default::default()
            },
        )
        .unwrap();
        let file = crate::case::file_refs::upsert_files(
            conn,
            source,
            None,
            &[crate::case::file_refs::NewFile {
                address: "fat:1".into(),
                name: "bail.txt".into(),
                path: "/bail.txt".into(),
                ..Default::default()
            }],
        )
        .unwrap()[0];
        let (id, terms) = create(
            conn,
            &["contrat".into(), "re:\\d+".into()],
            "file,mail,artifact",
            "disk.E01",
            true,
        )
        .unwrap();
        let ctx = MatchRow {
            position: 4,
            before: "Le ".into(),
            matched: "contrat".into(),
            after: " de bail".into(),
        };
        add_hit(
            conn,
            &NewHit {
                term_id: terms[0],
                kind: Kind::File,
                source_id: source,
                file_id: file,
                reference: "",
                title: "bail.txt",
                matches: 3,
                contexts: std::slice::from_ref(&ctx),
            },
        )
        .unwrap();
        finish(conn, id, "done", None).unwrap();

        let listed = list(conn).unwrap();
        assert_eq!(listed[0].terms.len(), 2);
        assert_eq!(
            (listed[0].terms[0].items, listed[0].terms[0].matches),
            (1, 3)
        );
        assert_eq!(listed[0].terms[1].items, 0);
        let (page, total) = hits(conn, terms[0], 0, 10).unwrap();
        assert_eq!((total, page[0].1), (1, 3));
        assert_eq!(page[0].0.name, "/bail.txt");
        assert_eq!(matches(conn, page[0].0.hit.doc_id).unwrap(), vec![ctx]);

        purge_sources(conn, &[source]).unwrap();
        assert_eq!(list(conn).unwrap()[0].terms[0].items, 0);
        delete(conn, id).unwrap();
        assert!(list(conn).unwrap().is_empty());
    }
}
