//! Left-panel navigation, restored on the next case reopen: which
//! Sources-tree nodes are expanded and what the central file browser was
//! last showing. `ui_state` is a plain key/value store (like `case_field`,
//! but deliberately a separate table — `case_field` is the user's own
//! open-ended case metadata, e.g. "analyste", shown back to them as such;
//! this is internal UI state the frontend happens to persist, never
//! surfaced as a case field). One row today (`sources_tree`); the frontend
//! owns the value's shape as an opaque JSON blob rather than typed columns,
//! since exactly what it holds is expected to keep growing.

use rusqlite::{Connection, OptionalExtension};

use super::CaseError;

const SOURCES_TREE_KEY: &str = "sources_tree";

/// The Sources tree's last-saved state (`None` if never saved — a brand
/// new case, or one from before this existed).
pub fn get_sources_tree_state(conn: &Connection) -> Result<Option<String>, CaseError> {
    conn.query_row(
        "SELECT value FROM ui_state WHERE key = ?1",
        [SOURCES_TREE_KEY],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// Replaces it. Called freely on every relevant UI change (an expand
/// toggle, a navigation) — same as `source_tag`/`source_note` writes
/// elsewhere, this only lands in the ambient transaction until the case is
/// actually saved.
pub fn set_sources_tree_state(conn: &Connection, value: &str) -> Result<(), CaseError> {
    conn.execute(
        "INSERT INTO ui_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = ?2",
        rusqlite::params![SOURCES_TREE_KEY, value],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::Case;

    #[test]
    fn round_trips_and_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "UI-STATE-1", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();

        assert_eq!(get_sources_tree_state(conn).unwrap(), None);

        set_sources_tree_state(conn, r#"{"collapsedIds":["persisted-1"]}"#).unwrap();
        assert_eq!(
            get_sources_tree_state(conn).unwrap().as_deref(),
            Some(r#"{"collapsedIds":["persisted-1"]}"#)
        );

        set_sources_tree_state(conn, r#"{"collapsedIds":[]}"#).unwrap();
        assert_eq!(
            get_sources_tree_state(conn).unwrap().as_deref(),
            Some(r#"{"collapsedIds":[]}"#)
        );
    }

    #[test]
    fn survives_a_close_and_reopen_when_saved() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "UI-STATE-2", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        set_sources_tree_state(case.connection(), "x").unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        assert_eq!(
            get_sources_tree_state(reopened.connection())
                .unwrap()
                .as_deref(),
            Some("x")
        );
        reopened.close(false).unwrap();
    }
}
