//! Which file each Explorer thumbnail was made from, as the Windows Search
//! index (`crate::windows_search`) recorded it: one row per indexed item
//! that has a thumbnail cache id, filed under the index file it was read
//! from. A thumbnail cache entry's identifier is that id in hexadecimal, so
//! the case can name the original of a thumbnail -- even one deleted since.
//!
//! Derived data, not evidence: reading an index again replaces its rows.

use std::collections::HashSet;

use rusqlite::{params, Connection};

use super::CaseError;
use crate::windows_search::IndexedItem;

/// A row as looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThumbnailOrigin {
    /// Path of the index file the row was read from, in its volume.
    pub index_path: String,
    pub path: Option<String>,
    pub display_path: Option<String>,
    pub size: Option<u64>,
    pub modified: Option<String>,
    pub created: Option<String>,
    pub accessed: Option<String>,
    pub owner: Option<String>,
    pub computer: Option<String>,
}

/// Replaces what `index_file_id` (a `file_ref` row) contributed with `items`.
pub fn replace_for_index(
    conn: &Connection,
    index_file_id: i64,
    items: &[IndexedItem],
) -> Result<(), CaseError> {
    conn.execute(
        "DELETE FROM thumbnail_origin WHERE index_file_id = ?1",
        [index_file_id],
    )?;
    let mut stmt = conn.prepare(
        "INSERT INTO thumbnail_origin
           (index_file_id, cache_id, path, display_path, size, modified, created, accessed, owner, computer)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for i in items {
        stmt.execute(params![
            index_file_id,
            i.cache_id,
            i.path,
            i.display_path,
            i.size.map(|s| s as i64),
            i.modified,
            i.created,
            i.accessed,
            i.owner,
            i.computer,
        ])?;
    }
    Ok(())
}

/// Everything the case's indexes say about the thumbnail `cache_id`.
pub fn lookup(conn: &Connection, cache_id: &str) -> Result<Vec<ThumbnailOrigin>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT f.path, o.path, o.display_path, o.size, o.modified, o.created, o.accessed,
                o.owner, o.computer
           FROM thumbnail_origin o JOIN file_ref f ON f.id = o.index_file_id
          WHERE o.cache_id = ?1 AND f.deleted_on IS NULL
          ORDER BY o.id LIMIT 20",
    )?;
    let rows = stmt.query_map([cache_id.to_ascii_lowercase()], |r| {
        Ok(ThumbnailOrigin {
            index_path: r.get(0)?,
            path: r.get(1)?,
            display_path: r.get(2)?,
            size: r.get::<_, Option<i64>>(3)?.map(|s| s as u64),
            modified: r.get(4)?,
            created: r.get(5)?,
            accessed: r.get(6)?,
            owner: r.get(7)?,
            computer: r.get(8)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// The index files of `source_id` already read (what a run skips unless asked
/// to recompute).
pub fn indexes_read(conn: &Connection, source_id: i64) -> Result<HashSet<i64>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "{} SELECT v FROM each JOIN file_ref f ON f.id = v WHERE f.source_id = ?1",
        super::parts::distinct("thumbnail_origin", "index_file_id")
    ))?;
    let ids = stmt.query_map([source_id], |r| r.get(0))?;
    ids.collect::<Result<_, _>>().map_err(CaseError::from)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::file_refs::{upsert_files, NewFile};
    use crate::case::sources::{add_source, NewSource};
    use crate::case::Case;

    #[test]
    fn origins_are_looked_up_by_id_and_replaced_per_index() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "ORIGINS", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC-A").unwrap();
        let source = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        let ids = upsert_files(
            conn,
            source,
            None,
            &[NewFile {
                address: "ntfs:1".into(),
                name: "Windows.db".into(),
                path: "/ProgramData/Search/Windows.db".into(),
                ..Default::default()
            }],
        )
        .unwrap();
        let item = |id: &str, path: &str| IndexedItem {
            cache_id: id.into(),
            path: Some(path.into()),
            size: Some(10),
            ..Default::default()
        };
        replace_for_index(
            conn,
            ids[0],
            &[item("aa", "C:/a.jpg"), item("bb", "C:/b.jpg")],
        )
        .unwrap();
        let found = lookup(conn, "AA").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path.as_deref(), Some("C:/a.jpg"));
        assert_eq!(found[0].index_path, "/ProgramData/Search/Windows.db");
        assert_eq!(indexes_read(conn, source).unwrap(), HashSet::from([ids[0]]));
        // Reading the index again replaces its rows.
        replace_for_index(conn, ids[0], &[item("cc", "C:/c.jpg")]).unwrap();
        assert!(lookup(conn, "aa").unwrap().is_empty());
        assert_eq!(lookup(conn, "cc").unwrap().len(), 1);
        assert!(lookup(conn, "zz").unwrap().is_empty());
    }
}
