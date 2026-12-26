//! Case-scoped journal (cahier des charges §21) — committed immediately
//! through a dedicated connection (`Case::journal_conn`) to its own file
//! (`journal_file_path`), independent of `Case`'s own long-lived
//! save/rollback transaction on `Case::conn`. A journal entry must survive
//! "Fermer sans enregistrer" (§6.3's explicit exemption for the journal),
//! which a write sharing the rollback-able transaction never could.
//! `journal_conn`'s file is deliberately separate from `conn`'s, not just a
//! second connection to the same one: two connections to one WAL file are
//! still one writer at a time, and `conn` holding that lock for a whole
//! editing session used to make every `journal_conn` write fail, silently,
//! for the rest of the session, the moment `conn` performed its own first
//! write — traced live 2026-08-25 (see `Case`'s own doc comment).

use rusqlite::Connection;

use super::CaseError;

pub struct NewEntry<'a> {
    pub level: &'a str,
    pub event: &'a str,
    /// JSON-encoded extra fields, same shape as the file-based journal's
    /// `RawLine.fields` (`journal_commands.rs`) -- kept as opaque JSON
    /// rather than typed columns since the field set differs per event.
    pub fields: &'a str,
}

/// `conn` is always in SQLite's default autocommit mode (no BEGIN issued
/// on it, ever) -- every call here commits immediately, on its own.
pub fn record(conn: &Connection, entry: &NewEntry) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO journal_entry (logged_on, level, event, fields) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![now, entry.level, entry.event, entry.fields],
    )?;
    Ok(())
}

pub struct JournalRow {
    pub logged_on: String,
    pub level: String,
    pub event: String,
    pub fields: String,
}

/// Newest first, matching the file-based journal's existing ordering
/// (`journal_commands.rs::read_journal`).
pub fn list(conn: &Connection) -> Result<Vec<JournalRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT logged_on, level, event, fields FROM journal_entry ORDER BY logged_on DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(JournalRow {
            logged_on: row.get(0)?,
            level: row.get(1)?,
            event: row.get(2)?,
            fields: row.get(3)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}
