//! The miniatures of the browser's thumbnail view, kept in the case's
//! `file_thumbnail` table: one small JPEG per file, or the fact that it has
//! none (`none`: not something drawn as a picture) or could not be rendered
//! (`failed`: damaged) -- so the view neither retries nor draws it twice.
//! A cache of renderings: a rerun replaces the row.

use std::collections::HashSet;

use rusqlite::{params, Connection};

use super::file_refs::ADDRESS_CHUNK;
use super::parts::{files_with, Parts};
use super::CaseError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThumbState {
    Ok,
    None,
    Failed,
}

impl ThumbState {
    fn as_str(self) -> &'static str {
        match self {
            ThumbState::Ok => "ok",
            ThumbState::None => "none",
            ThumbState::Failed => "failed",
        }
    }

    fn parse(s: &str) -> ThumbState {
        match s {
            "ok" => ThumbState::Ok,
            "none" => ThumbState::None,
            _ => ThumbState::Failed,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ThumbRow {
    pub address: String,
    pub state: ThumbState,
    pub width: u32,
    pub height: u32,
    /// The JPEG (`Ok` only).
    pub data: Vec<u8>,
}

/// Stores `file_id`'s miniature, replacing the previous one.
pub fn store(
    conn: &Connection,
    file_id: i64,
    state: ThumbState,
    width: u32,
    height: u32,
    data: &[u8],
) -> Result<(), CaseError> {
    conn.execute(
        "INSERT OR REPLACE INTO file_thumbnail (file_id, state, width, height, data, computed_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            file_id,
            state.as_str(),
            width,
            height,
            (state == ThumbState::Ok).then_some(data),
            crate::dates::now()
        ],
    )?;
    Ok(())
}

/// The miniatures already made for `addresses` of `source_id`.
pub fn get_by_addresses(
    conn: &Connection,
    source_id: i64,
    addresses: &[String],
) -> Result<Vec<ThumbRow>, CaseError> {
    let mut out = Vec::new();
    for chunk in addresses.chunks(ADDRESS_CHUNK) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!(
            "SELECT f.address, t.state, t.width, t.height, t.data
             FROM file_ref f JOIN file_thumbnail t ON t.file_id = f.id
             WHERE f.source_id = ? AND f.address IN ({marks})"
        ))?;
        let params = std::iter::once(&source_id as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|a| a as &dyn rusqlite::ToSql));
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |r| {
            Ok(ThumbRow {
                address: r.get(0)?,
                state: ThumbState::parse(&r.get::<_, String>(1)?),
                width: r.get(2)?,
                height: r.get(3)?,
                data: r.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default(),
            })
        })?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// The files of `source_id` that have a miniature (or the record of having
/// none) -- what a run skips unless asked to recompute. A failure is not
/// among them: it may have been passing (the media helper's time running out
/// on a slow disk), so the next run tries again.
pub fn files_with_thumbnail(case: Parts, source_id: i64) -> Result<HashSet<i64>, CaseError> {
    files_with(
        case,
        source_id,
        "file_thumbnail",
        "t.state <> 'failed'",
        &[],
    )
}

/// The row id of the entry at `address` in `source_id`'s table, if any.
pub fn file_id(conn: &Connection, source_id: i64, address: &str) -> Result<Option<i64>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT id FROM file_ref WHERE source_id = ?1 AND address = ?2 AND deleted_on IS NULL",
            params![source_id, address],
            |r| r.get(0),
        )
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::parts::in_hand;
    use std::collections::BTreeMap;

    use crate::case::file_refs::{upsert_files, NewFile};
    use crate::case::sources::{self, NewSource};
    use crate::case::{hosts, Case};

    #[test]
    fn a_miniature_is_stored_found_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-THUMB", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let source = sources::add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        let ids = upsert_files(
            conn,
            source,
            None,
            &[NewFile {
                address: "fat:1".into(),
                name: "a.jpg".into(),
                path: "/a.jpg".into(),
                ..Default::default()
            }],
        )
        .unwrap();
        assert!(files_with_thumbnail(&in_hand(conn), source)
            .unwrap()
            .is_empty());
        store(conn, ids[0], ThumbState::Ok, 4, 3, b"jpeg").unwrap();
        let rows = get_by_addresses(conn, source, &["fat:1".into(), "fat:2".into()]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, ThumbState::Ok);
        assert_eq!((rows[0].width, rows[0].height), (4, 3));
        assert_eq!(rows[0].data, b"jpeg");
        // Replaced: now "none", no data.
        store(conn, ids[0], ThumbState::None, 0, 0, b"").unwrap();
        let rows = get_by_addresses(conn, source, &["fat:1".into()]).unwrap();
        assert_eq!(rows[0].state, ThumbState::None);
        assert!(rows[0].data.is_empty());
        assert!(files_with_thumbnail(&in_hand(conn), source)
            .unwrap()
            .contains(&ids[0]));
        // A failure is tried again by the next run.
        store(conn, ids[0], ThumbState::Failed, 0, 0, b"").unwrap();
        assert!(files_with_thumbnail(&in_hand(conn), source)
            .unwrap()
            .is_empty());
        assert_eq!(file_id(conn, source, "fat:1").unwrap(), Some(ids[0]));
        assert_eq!(file_id(conn, source, "fat:9").unwrap(), None);
    }
}
