//! The chronologies the examiner saved: a name and what the tab was showing
//! (period, filters, chart), as the interface's own versioned JSON -- never a
//! copy of the events. A deleted one stays in the case, unlisted.

use rusqlite::{params, Connection, OptionalExtension};

use crate::case::CaseError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub id: i64,
    pub name: String,
    pub config: String,
    pub created_on: String,
    pub updated_on: String,
}

fn view(r: &rusqlite::Row) -> rusqlite::Result<View> {
    Ok(View {
        id: r.get(0)?,
        name: r.get(1)?,
        config: r.get(2)?,
        created_on: r.get(3)?,
        updated_on: r.get(4)?,
    })
}

pub fn list(conn: &Connection) -> Result<Vec<View>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, name, config, created_on, updated_on FROM timeline_view
         WHERE deleted_on IS NULL ORDER BY name COLLATE NOCASE, id",
    )?;
    let rows = stmt.query_map([], view)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn create(conn: &Connection, name: &str, config: &str) -> Result<View, CaseError> {
    conn.execute(
        "INSERT INTO timeline_view (name, config, created_on, updated_on)
         VALUES (?1, ?2, datetime('now'), datetime('now'))",
        params![name, config],
    )?;
    let id = conn.last_insert_rowid();
    get(conn, id)?.ok_or(rusqlite::Error::QueryReturnedNoRows.into())
}

fn get(conn: &Connection, id: i64) -> Result<Option<View>, CaseError> {
    Ok(conn
        .query_row(
            "SELECT id, name, config, created_on, updated_on FROM timeline_view
             WHERE id = ?1 AND deleted_on IS NULL",
            [id],
            view,
        )
        .optional()?)
}

/// Another name, another content, or both; `None`: there is no such one.
pub fn update(
    conn: &Connection,
    id: i64,
    name: Option<&str>,
    config: Option<&str>,
) -> Result<Option<View>, CaseError> {
    conn.execute(
        "UPDATE timeline_view SET name = COALESCE(?2, name), config = COALESCE(?3, config),
           updated_on = datetime('now')
         WHERE id = ?1 AND deleted_on IS NULL",
        params![id, name, config],
    )?;
    get(conn, id)
}

pub fn delete(conn: &Connection, id: i64) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE timeline_view SET deleted_on = datetime('now') WHERE id = ?1 AND deleted_on IS NULL",
        [id],
    )?;
    Ok(())
}
