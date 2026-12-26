//! Raw searches ("Recherche simple") and their hits, kept in the case until
//! the user deletes the search (soft: `deleted_on`). Written by the search
//! job as it goes, read a page at a time by the search view. Schema v33.

use rusqlite::{params, params_from_iter, Connection, OptionalExtension};

use super::artifact_query::{self, Cell, Query};
use super::item_tags::{search_hit_ids, SearchHitKind};
use super::parts::{once, Parts};
use super::CaseError;

/// What a search is, at its start.
pub struct NewRawSearch<'a> {
    pub query: &'a str,
    /// `text` or `hex`.
    pub kind: &'a str,
    pub case_sensitive: bool,
    /// Comma-separated encoding ids (`search::ENCODINGS`), empty for `hex`.
    pub encodings: &'a str,
    /// The names of the sources searched, as shown.
    pub sources: &'a str,
}

/// Where a hit lies, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In a file's content.
    File,
    /// Past a file's end, in its last cluster.
    Slack,
    /// In a file's record of the volume's table (NTFS `$MFT`).
    Record,
    /// In a volume, in no file known.
    Volume,
    /// In no volume (between partitions, a volume not inventoried).
    Outside,
}

impl Place {
    pub fn as_str(self) -> &'static str {
        match self {
            Place::File => "file",
            Place::Slack => "slack",
            Place::Record => "record",
            Place::Volume => "volume",
            Place::Outside => "outside",
        }
    }
}

/// One hit, to store.
pub struct NewRawHit {
    pub source_id: i64,
    pub offset: u64,
    pub length: u64,
    pub encodings: String,
    pub context: Vec<u8>,
    pub context_start: u64,
    pub volume_id: Option<i64>,
    pub file_id: Option<i64>,
    pub file_offset: Option<u64>,
    pub place: Place,
    /// Read through the source's decrypted view (a wholly encrypted
    /// BitLocker image or disk): `offset` is one of that view.
    pub decrypted: bool,
}

/// A search, as listed.
#[derive(Debug, Clone)]
pub struct RawSearchRow {
    pub id: i64,
    pub query: String,
    pub kind: String,
    pub case_sensitive: bool,
    pub encodings: String,
    pub sources: String,
    pub hits: i64,
    pub state: String,
    pub note: Option<String>,
    pub created_on: String,
}

/// A hit, as shown: with its source's and file's names.
#[derive(Debug, Clone)]
pub struct RawHitRow {
    pub id: i64,
    pub search_id: i64,
    pub source_id: i64,
    pub source_name: String,
    pub offset: u64,
    pub length: u64,
    pub encodings: String,
    pub context: Vec<u8>,
    pub context_start: u64,
    pub volume_id: Option<i64>,
    pub volume_name: Option<String>,
    pub file_id: Option<i64>,
    pub file_name: Option<String>,
    pub file_path: Option<String>,
    pub file_address: Option<String>,
    pub file_offset: Option<u64>,
    pub place: String,
    pub decrypted: bool,
}

impl RawHitRow {
    /// The text around the hit, decoded in the first encoding it was found
    /// in (controls as `·`), split so the hit itself can be marked.
    pub fn context_parts(&self) -> (String, String, String) {
        let first = self.encodings.split(',').next().unwrap_or_default();
        let at = (self.offset.saturating_sub(self.context_start) as usize).min(self.context.len());
        let to = (at + self.length as usize).min(self.context.len());
        (
            shown(first, &self.context[..at]),
            shown(first, &self.context[at..to]),
            shown(first, &self.context[to..]),
        )
    }

    /// The cell of column `column`, for filtering and sorting.
    fn cell(&self, column: &str) -> Cell {
        let text = |s: &Option<String>| Cell::Text(s.clone().unwrap_or_default());
        match column {
            "context" => {
                let (before, matched, after) = self.context_parts();
                Cell::Text(format!("{before}{matched}{after}"))
            }
            "file" => text(&self.file_name),
            "path" => text(&self.file_path),
            "place" => Cell::Text(self.place.clone()),
            "offset" => Cell::Number(self.offset as f64),
            "encoding" => Cell::List(self.encodings.split(',').map(str::to_string).collect()),
            "source" => Cell::Text(self.source_name.clone()),
            _ => Cell::Empty,
        }
    }
}

/// Bytes shown as text: decoded in `encoding` (a hex search's as
/// Windows-1252), controls as `·`.
fn shown(encoding: &str, bytes: &[u8]) -> String {
    let encoding = if encoding == crate::search::HEX {
        "windows-1252"
    } else {
        encoding
    };
    crate::search::decode(encoding, bytes)
        .chars()
        .map(|c| if c.is_control() { '·' } else { c })
        .collect()
}

/// The ids of search `search_id`'s hits that `query` keeps (the table's
/// column filters, search box, sort, tag), in its order.
pub fn matching_ids(case: Parts, search_id: i64, query: &Query) -> Result<Vec<i64>, CaseError> {
    let ids = once(case, |conn| {
        let sql =
            "SELECT id FROM raw_search_hit WHERE search_id = ?1 ORDER BY source_id, offset, id";
        search_hit_ids(conn, SearchHitKind::Raw, sql, search_id, &query.tags)
    })?;
    artifact_query::select_ids(
        case,
        &ids,
        hits_by_ids,
        query,
        &["context", "file", "path", "place", "encoding", "source"],
        |r| r.id,
        |r, c| r.cell(c),
    )
}

/// Starts a search. Returns its id.
pub fn create(conn: &Connection, search: &NewRawSearch) -> Result<i64, CaseError> {
    conn.execute(
        "INSERT INTO raw_search (query, kind, case_sensitive, encodings, sources, created_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            search.query,
            search.kind,
            search.case_sensitive,
            search.encodings,
            search.sources,
            crate::dates::now()
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Adds `hits` to search `search_id`: all of them or none (a savepoint in the
/// session's transaction -- a hit that fails leaves none of its batch).
pub fn add_hits(conn: &Connection, search_id: i64, hits: &[NewRawHit]) -> Result<(), CaseError> {
    conn.execute_batch("SAVEPOINT raw_hits")?;
    match insert_hits(conn, search_id, hits) {
        Ok(()) => {
            conn.execute_batch("RELEASE raw_hits")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK TO raw_hits; RELEASE raw_hits");
            Err(e)
        }
    }
}

fn insert_hits(conn: &Connection, search_id: i64, hits: &[NewRawHit]) -> Result<(), CaseError> {
    let mut insert = conn.prepare_cached(
        "INSERT INTO raw_search_hit (search_id, source_id, offset, length, encodings, context,
           context_start, volume_id, file_id, file_offset, place, decrypted)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    for h in hits {
        insert.execute(params![
            search_id,
            h.source_id,
            h.offset as i64,
            h.length as i64,
            h.encodings,
            h.context,
            h.context_start as i64,
            h.volume_id,
            h.file_id,
            h.file_offset.map(|o| o as i64),
            h.place.as_str(),
            h.decrypted
        ])?;
    }
    Ok(())
}

/// Ends search `id`: `state` is `done`, `cancelled`, `failed` or `capped`;
/// `note` what the user should know (encodings left out, unreadable bytes,
/// the error).
pub fn finish(
    conn: &Connection,
    id: i64,
    state: &str,
    note: Option<&str>,
) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE raw_search SET state = ?2, note = ?3,
           hits = (SELECT COUNT(*) FROM raw_search_hit WHERE search_id = ?1)
         WHERE id = ?1",
        params![id, state, note],
    )?;
    Ok(())
}

/// The hits a search shows: those in a source still in the case (a removed
/// source keeps its rows, soft-deleted, but shows nothing more).
const LIVE_HITS: &str =
    "raw_search_hit h JOIN source s ON s.id = h.source_id AND s.deleted_on IS NULL";

/// Every search not deleted, the latest first, with its hits counted now.
pub fn list(conn: &Connection) -> Result<Vec<RawSearchRow>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT id, query, kind, case_sensitive, encodings, sources,
                (SELECT COUNT(*) FROM {LIVE_HITS} WHERE h.search_id = raw_search.id),
                state, note, created_on
         FROM raw_search WHERE deleted_on IS NULL ORDER BY id DESC"
    ))?;
    let rows = stmt.query_map([], |r| {
        Ok(RawSearchRow {
            id: r.get(0)?,
            query: r.get(1)?,
            kind: r.get(2)?,
            case_sensitive: r.get(3)?,
            encodings: r.get(4)?,
            sources: r.get(5)?,
            hits: r.get(6)?,
            state: r.get(7)?,
            note: r.get(8)?,
            created_on: r.get(9)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// A page of search `search_id`'s hits, in source then offset order, and
/// how many there are.
pub fn hits(
    conn: &Connection,
    search_id: i64,
    offset: u64,
    limit: u64,
) -> Result<(Vec<RawHitRow>, u64), CaseError> {
    let total = hit_count(conn, search_id)?;
    let rows = select_hits(
        conn,
        "h.search_id = ?1 ORDER BY h.source_id, h.offset, h.id LIMIT ?2 OFFSET ?3",
        params![search_id, limit as i64, offset as i64],
    )?;
    Ok((rows, total))
}

/// How many hits search `search_id` has.
pub fn hit_count(conn: &Connection, search_id: i64) -> Result<u64, CaseError> {
    let n: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM {LIVE_HITS} WHERE h.search_id = ?1"),
        [search_id],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

/// Hits `ids` (those that exist), in the order they were found.
pub fn hits_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<RawHitRow>, CaseError> {
    let mut out = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        out.extend(select_hits(
            conn,
            &format!("h.id IN ({marks}) ORDER BY h.search_id, h.source_id, h.offset, h.id"),
            params_from_iter(chunk),
        )?);
    }
    Ok(out)
}

fn select_hits(
    conn: &Connection,
    filter: &str,
    args: impl rusqlite::Params,
) -> Result<Vec<RawHitRow>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT h.id, h.search_id, h.source_id, s.display_name, h.offset, h.length, h.encodings,
                h.context, h.context_start, h.volume_id, v.display_name, h.file_id, f.name, f.path,
                f.address, h.file_offset, h.place, h.decrypted
         FROM {LIVE_HITS}
         LEFT JOIN source v ON v.id = h.volume_id
         LEFT JOIN file_ref f ON f.id = h.file_id
         WHERE {filter}"
    ))?;
    let rows = stmt.query_map(args, |r| {
        Ok(RawHitRow {
            id: r.get(0)?,
            search_id: r.get(1)?,
            source_id: r.get(2)?,
            source_name: r.get(3)?,
            offset: r.get::<_, i64>(4)? as u64,
            length: r.get::<_, i64>(5)? as u64,
            encodings: r.get(6)?,
            context: r.get(7)?,
            context_start: r.get::<_, i64>(8)? as u64,
            volume_id: r.get(9)?,
            volume_name: r.get(10)?,
            file_id: r.get(11)?,
            file_name: r.get(12)?,
            file_path: r.get(13)?,
            file_address: r.get(14)?,
            file_offset: r.get::<_, Option<i64>>(15)?.map(|o| o as u64),
            place: r.get(16)?,
            decrypted: r.get(17)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// Where hit `hit_id` is in its search's order (for landing on it).
pub fn position_of(
    conn: &Connection,
    search_id: i64,
    hit_id: i64,
) -> Result<Option<u64>, CaseError> {
    let key: Option<(i64, i64)> = conn
        .query_row(
            "SELECT source_id, offset FROM raw_search_hit WHERE id = ?1 AND search_id = ?2",
            params![hit_id, search_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((source, offset)) = key else {
        return Ok(None);
    };
    let before: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM {LIVE_HITS} WHERE h.search_id = ?1
               AND (h.source_id < ?2 OR (h.source_id = ?2
                    AND (h.offset < ?3 OR (h.offset = ?3 AND h.id < ?4))))"
        ),
        params![search_id, source, offset, hit_id],
        |r| r.get(0),
    )?;
    Ok(Some(before as u64))
}

/// Deletes search `id` from the tree (kept in the case, like every derived
/// result, never shown again).
pub fn delete(conn: &Connection, id: i64) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE raw_search SET deleted_on = ?2 WHERE id = ?1 AND deleted_on IS NULL",
        params![id, crate::dates::now()],
    )?;
    Ok(())
}

/// Removes the hits in sources `source_ids` (a source reset): their files
/// are going.
pub fn purge_sources(conn: &Connection, source_ids: &[i64]) -> Result<(), CaseError> {
    if source_ids.is_empty() {
        return Ok(());
    }
    let marks = vec!["?"; source_ids.len()].join(",");
    conn.execute(
        &format!(
            "DELETE FROM raw_search_hit WHERE source_id IN ({marks}) OR volume_id IN ({marks})"
        ),
        params_from_iter(source_ids.iter().chain(source_ids)),
    )?;
    conn.execute(
        "UPDATE raw_search SET hits = (SELECT COUNT(*) FROM raw_search_hit WHERE search_id = raw_search.id)",
        [],
    )?;
    Ok(())
}

/// The volumes under source `root` whose bytes are bytes of `root`, with
/// where each starts in it: a partition at its offset, an APFS volume where
/// its container is (its files' ranges are offsets of the container), `root`
/// itself at 0. Not a logical volume, a snapshot (their bytes are not laid
/// out as such in `root`). `sources` is `root`'s subtree
/// (`sources::list_subtree`).
pub fn volume_bases(sources: &[super::sources::PersistedSource], root: i64) -> Vec<(i64, u64)> {
    let by_id: std::collections::HashMap<i64, &super::sources::PersistedSource> =
        sources.iter().map(|s| (s.id, s)).collect();
    let mut out = Vec::new();
    for s in sources {
        let mut base = 0u64;
        let mut node = s;
        let laid_out = loop {
            if node.id == root {
                break true;
            }
            match (node.backend_kind.as_str(), node.partition_offset) {
                ("partition", Some(offset)) => base += offset,
                ("apfs_volume", _) => {}
                _ => break false,
            }
            match node.parent_id.and_then(|p| by_id.get(&p)) {
                Some(parent) => node = parent,
                None => break false,
            }
        };
        if laid_out {
            out.push((s.id, base));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::Case;

    fn source(
        id: i64,
        parent: Option<i64>,
        kind: &str,
        offset: Option<u64>,
    ) -> crate::case::sources::PersistedSource {
        crate::case::sources::PersistedSource {
            id,
            parent_id: parent,
            host_id: 1,
            display_name: String::new(),
            backend_kind: kind.into(),
            origin_path: None,
            device_id: None,
            volume_uuid: None,
            device_kind: None,
            is_snapshot: false,
            size_bytes: None,
            display_timezone: None,
            partition_offset: offset,
            created_on: None,
            modified_on: None,
            accessed_on: None,
        }
    }

    #[test]
    fn volumes_are_placed_in_the_source_through_partitions_and_containers_only() {
        let tree = [
            source(1, None, "e01_image", None),
            source(2, Some(1), "partition", Some(1_048_576)),
            source(3, Some(2), "apfs_volume", None),
            source(4, Some(1), "partition", Some(500 << 20)),
            source(5, Some(4), "lv", None),
            source(6, Some(4), "vss_snapshot", None),
        ];
        let mut bases = volume_bases(&tree, 1);
        bases.sort();
        assert_eq!(
            bases,
            [(1, 0), (2, 1_048_576), (3, 1_048_576), (4, 500 << 20)]
        );
        // Searched from the partition: the partition is at 0.
        assert_eq!(volume_bases(&tree[1..3], 2), [(2, 0), (3, 0)]);
    }

    #[test]
    fn a_search_keeps_its_hits_in_order_until_deleted_and_a_reset_purges_them() {
        let dir = tempfile::tempdir().unwrap();
        let case =
            Case::create(dir.path(), "RAW", &std::collections::BTreeMap::new(), None).unwrap();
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
        let id = create(
            conn,
            &NewRawSearch {
                query: "facture",
                kind: "text",
                case_sensitive: false,
                encodings: "utf-8,utf-16le",
                sources: "disk.E01",
            },
        )
        .unwrap();
        let hit = |offset: u64| NewRawHit {
            source_id: source,
            offset,
            length: 7,
            encodings: "utf-8".into(),
            context: b"..facture..".to_vec(),
            context_start: offset - 2,
            volume_id: None,
            file_id: None,
            file_offset: None,
            place: Place::Outside,
            decrypted: false,
        };
        add_hits(conn, id, &[hit(900), hit(100), hit(500)]).unwrap();
        // A batch whose second hit names a file not in the case: none of it.
        let bad = NewRawHit {
            file_id: Some(987_654),
            ..hit(700)
        };
        assert!(add_hits(conn, id, &[hit(600), bad]).is_err());
        assert_eq!(hit_count(conn, id).unwrap(), 3);
        finish(conn, id, "done", None).unwrap();

        let listed = list(conn).unwrap();
        assert_eq!((listed[0].hits, listed[0].state.as_str()), (3, "done"));
        let (page, total) = hits(conn, id, 1, 10).unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|h| h.offset).collect::<Vec<_>>(),
            [500, 900]
        );
        assert_eq!(page[0].source_name, "disk.E01");
        assert_eq!(position_of(conn, id, page[1].id).unwrap(), Some(2));

        purge_sources(conn, &[source]).unwrap();
        assert_eq!(list(conn).unwrap()[0].hits, 0);
        delete(conn, id).unwrap();
        assert!(list(conn).unwrap().is_empty());
    }
}
