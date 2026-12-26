//! Tags and notes on case sources (cahier des charges §6.1, §6.5). Tags
//! are a shared vocabulary (`tag` table, reused later by `hit_tag` in
//! Phase 5); `source_tag` / `source_note` attach them to a row in
//! `source`. Same shape as `hosts.rs`: free functions taking `&Connection`
//! first, writing under `Case`'s ambient transaction, soft-deleting via
//! `deleted_on` with every read filtering `deleted_on IS NULL` — nothing
//! is ever physically destroyed (§4).

use rusqlite::{Connection, OptionalExtension};

use super::item_tags::in_savepoint;
use super::CaseError;

/// Every table of marks, each a row per tag and thing marked.
const MARKS: [&str; 6] = [
    "source_tag",
    "file_tag",
    "artifact_tag",
    "mail_tag",
    "messenger_tag",
    "search_tag",
];

pub struct TagRow {
    pub id: i64,
    pub name: String,
    pub color: Option<String>,
}

pub struct NoteRow {
    pub id: i64,
    pub body: String,
    pub created_on: String,
}

/// Every non-deleted tag in the case, alphabetically — the tag picker and
/// the "Gérer les marqueurs…" manager both read this.
pub fn list_tags(conn: &Connection) -> Result<Vec<TagRow>, CaseError> {
    let mut stmt =
        conn.prepare("SELECT id, name, color FROM tag WHERE deleted_on IS NULL ORDER BY name")?;
    let rows = stmt.query_map([], row_to_tag)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// Returns the id of the tag named `name`, creating it if needed. `name`
/// is `UNIQUE` on the `tag` table *including soft-deleted rows*, so a name
/// that collides with a previously-deleted tag takes that row again (clears
/// `deleted_on`) rather than failing — the same "resolve or create"
/// contract as `hosts::resolve_host` — and marks nothing, as a new one. A
/// passed `color` is applied; `None` keeps whatever colour the row already had.
pub fn resolve_tag(conn: &Connection, name: &str, color: Option<&str>) -> Result<i64, CaseError> {
    in_savepoint(conn, "resolve_tag", || {
        // Until 2026-12-25 deleting a tag left its marks (but the sources') in place.
        let deleted: Option<i64> = conn
            .query_row(
                "SELECT id FROM tag WHERE name = ?1 AND deleted_on IS NOT NULL",
                [name],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = deleted {
            unmark_all(conn, id)?;
        }
        conn.execute(
            "INSERT INTO tag (name, color) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET color = COALESCE(?2, color), deleted_on = NULL",
            rusqlite::params![name, color],
        )?;
        let sql = "SELECT id FROM tag WHERE name = ?1";
        Ok(conn.query_row(sql, [name], |r| r.get(0))?)
    })
}

/// Takes `tag_id` off everything it marks.
fn unmark_all(conn: &Connection, tag_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    for table in MARKS {
        conn.execute(
            &format!("UPDATE {table} SET deleted_on = ?1 WHERE tag_id = ?2 AND deleted_on IS NULL"),
            rusqlite::params![now, tag_id],
        )?;
    }
    Ok(())
}

pub fn rename_tag(conn: &Connection, tag_id: i64, name: &str) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE tag SET name = ?1 WHERE id = ?2",
        rusqlite::params![name, tag_id],
    )?;
    Ok(())
}

pub fn set_tag_color(conn: &Connection, tag_id: i64, color: Option<&str>) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE tag SET color = ?1 WHERE id = ?2",
        rusqlite::params![color, tag_id],
    )?;
    Ok(())
}

/// Soft-deletes the tag and, in the same step, every mark of it — so a deleted
/// tag disappears from everything at once rather than leaving marks behind,
/// which a tag of the same name created later brought back, and which a result
/// filtered by tag (`item_tags::marks_state`) did not see gone.
pub fn soft_delete_tag(conn: &Connection, tag_id: i64) -> Result<(), CaseError> {
    in_savepoint(conn, "delete_tag", || {
        unmark_all(conn, tag_id)?;
        conn.execute(
            "UPDATE tag SET deleted_on = ?1 WHERE id = ?2",
            rusqlite::params![crate::dates::now(), tag_id],
        )?;
        Ok(())
    })
}

/// Applies `tag_id` to `source_id`. Idempotent, and re-applies a
/// previously-removed mark (clears `deleted_on`) rather than erroring on
/// the primary-key conflict.
pub fn tag_source(conn: &Connection, source_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO source_tag (tag_id, source_id, tagged_on) VALUES (?1, ?2, ?3)
         ON CONFLICT(tag_id, source_id) DO UPDATE SET deleted_on = NULL, tagged_on = ?3",
        rusqlite::params![tag_id, source_id, now],
    )?;
    Ok(())
}

/// Removes a mark. No-op (not an error) if it wasn't set.
pub fn untag_source(conn: &Connection, source_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "UPDATE source_tag SET deleted_on = ?1
         WHERE tag_id = ?2 AND source_id = ?3 AND deleted_on IS NULL",
        rusqlite::params![now, tag_id, source_id],
    )?;
    Ok(())
}

/// Tags currently on one source, alphabetically.
pub fn list_source_tags(conn: &Connection, source_id: i64) -> Result<Vec<TagRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT tag.id, tag.name, tag.color
         FROM source_tag JOIN tag ON tag.id = source_tag.tag_id
         WHERE source_tag.source_id = ?1
           AND source_tag.deleted_on IS NULL
           AND tag.deleted_on IS NULL
         ORDER BY tag.name",
    )?;
    let rows = stmt.query_map([source_id], row_to_tag)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// Every `(source_id, tag)` pair currently in effect — one query feeding
/// the whole tree's tag chips, rather than one `list_source_tags` per row.
pub fn all_source_tags(conn: &Connection) -> Result<Vec<(i64, TagRow)>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT source_tag.source_id, tag.id, tag.name, tag.color
         FROM source_tag JOIN tag ON tag.id = source_tag.tag_id
         WHERE source_tag.deleted_on IS NULL AND tag.deleted_on IS NULL
         ORDER BY source_tag.source_id, tag.name",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            TagRow {
                id: row.get(1)?,
                name: row.get(2)?,
                color: row.get(3)?,
            },
        ))
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// Appends a note to a source's thread (§6.5). Returns the stored row so
/// the caller has the exact `created_on` without re-deriving it.
pub fn add_note(conn: &Connection, source_id: i64, body: &str) -> Result<NoteRow, CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO source_note (source_id, body, created_on) VALUES (?1, ?2, ?3)",
        rusqlite::params![source_id, body, now],
    )?;
    Ok(NoteRow {
        id: conn.last_insert_rowid(),
        body: body.to_string(),
        created_on: now,
    })
}

/// A source's notes, oldest first.
pub fn list_source_notes(conn: &Connection, source_id: i64) -> Result<Vec<NoteRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, body, created_on FROM source_note
         WHERE source_id = ?1 AND deleted_on IS NULL ORDER BY created_on, id",
    )?;
    let rows = stmt.query_map([source_id], |row| {
        Ok(NoteRow {
            id: row.get(0)?,
            body: row.get(1)?,
            created_on: row.get(2)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// No-op (not an error) if the note is already gone / unknown.
pub fn soft_delete_note(conn: &Connection, note_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "UPDATE source_note SET deleted_on = ?1 WHERE id = ?2 AND deleted_on IS NULL",
        rusqlite::params![now, note_id],
    )?;
    Ok(())
}

fn row_to_tag(row: &rusqlite::Row<'_>) -> rusqlite::Result<TagRow> {
    Ok(TagRow {
        id: row.get(0)?,
        name: row.get(1)?,
        color: row.get(2)?,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::sources::{add_source, NewSource};
    use crate::case::Case;

    fn case_with_source(reference: &str) -> (tempfile::TempDir, Case, i64) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), reference, &BTreeMap::new(), None).unwrap();
        let host = crate::case::hosts::create_host(case.connection(), "PC-A").unwrap();
        let source = add_source(
            case.connection(),
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        (dir, case, source)
    }

    #[test]
    fn tag_a_source_then_list_and_untag() {
        let (_dir, case, source) = case_with_source("TAGS-1");
        let conn = case.connection();

        let important = resolve_tag(conn, "Important", Some("#d1242f")).unwrap();
        tag_source(conn, source, important).unwrap();
        // Idempotent.
        tag_source(conn, source, important).unwrap();

        let tags = list_source_tags(conn, source).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].name, "Important");
        assert_eq!(tags[0].color.as_deref(), Some("#d1242f"));

        untag_source(conn, source, important).unwrap();
        assert!(list_source_tags(conn, source).unwrap().is_empty());

        // Re-applying after removal resurrects the row.
        tag_source(conn, source, important).unwrap();
        assert_eq!(list_source_tags(conn, source).unwrap().len(), 1);
    }

    #[test]
    fn a_deleted_tag_leaves_no_mark_and_is_made_again_empty() {
        let (_dir, case, source) = case_with_source("TAGS-2");
        let conn = case.connection();

        let first = resolve_tag(conn, "Preuve", Some("#0969da")).unwrap();
        let named = crate::case::file_refs::NewFile {
            address: "t:1".into(),
            ..Default::default()
        };
        let file = crate::case::file_refs::upsert_files(conn, source, None, &[named]).unwrap()[0];
        // One mark of each kind.
        let mark = || {
            conn.execute_batch(&format!(
                "INSERT OR REPLACE INTO source_tag VALUES ({first}, {source}, 'x', NULL);
                 INSERT OR REPLACE INTO file_tag VALUES ({first}, {file}, 'x', NULL);
                 INSERT OR REPLACE INTO artifact_tag (tag_id, source_id, kind, tagged_on)
                   VALUES ({first}, {source}, 'bam', 'x');
                 INSERT OR REPLACE INTO mail_tag VALUES ({first}, {source}, 1, 0, 'x', NULL);
                 INSERT OR REPLACE INTO messenger_tag VALUES ({first}, {source}, 1, 1, 'x', NULL);
                 INSERT OR REPLACE INTO search_tag VALUES ({first}, 'raw', 1, 'x', NULL);"
            ))
            .unwrap()
        };
        let marks = || -> i64 {
            let live = |t| format!("(SELECT COUNT(*) FROM {t} WHERE deleted_on IS NULL)");
            let sql = format!("SELECT {}", MARKS.map(live).join(" + "));
            conn.query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        mark();
        assert_eq!(marks(), MARKS.len() as i64);
        soft_delete_tag(conn, first).unwrap();
        assert!(list_tags(conn).unwrap().is_empty());
        assert_eq!(marks(), 0);

        // As an earlier version left them.
        mark();
        let again = resolve_tag(conn, "Preuve", Some("#1a7f37")).unwrap();
        assert_eq!(again, first, "same row, not a duplicate");
        let tags = list_tags(conn).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].color.as_deref(), Some("#1a7f37"));
        assert_eq!(marks(), 0, "a tag made again marks nothing");
        // One there already keeps what it marks.
        mark();
        resolve_tag(conn, "Preuve", None).unwrap();
        assert_eq!(marks(), MARKS.len() as i64);
    }

    #[test]
    fn deleting_a_tag_unmarks_every_source() {
        let (_dir, case, source) = case_with_source("TAGS-3");
        let conn = case.connection();

        let t = resolve_tag(conn, "À revoir", None).unwrap();
        tag_source(conn, source, t).unwrap();
        assert_eq!(all_source_tags(conn).unwrap().len(), 1);

        soft_delete_tag(conn, t).unwrap();
        assert!(all_source_tags(conn).unwrap().is_empty());
        assert!(list_source_tags(conn, source).unwrap().is_empty());
    }

    #[test]
    fn notes_are_a_thread_ordered_oldest_first() {
        let (_dir, case, source) = case_with_source("TAGS-4");
        let conn = case.connection();

        let a = add_note(conn, source, "première observation").unwrap().id;
        add_note(conn, source, "seconde observation").unwrap();

        let notes = list_source_notes(conn, source).unwrap();
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].body, "première observation");
        assert_eq!(notes[1].body, "seconde observation");

        soft_delete_note(conn, a).unwrap();
        let notes = list_source_notes(conn, source).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].body, "seconde observation");
    }

    #[test]
    fn rename_and_recolor_a_tag() {
        let (_dir, case, _source) = case_with_source("TAGS-5");
        let conn = case.connection();

        let t = resolve_tag(conn, "tmp", None).unwrap();
        rename_tag(conn, t, "Chiffrement").unwrap();
        set_tag_color(conn, t, Some("#8250df")).unwrap();

        let tags = list_tags(conn).unwrap();
        assert_eq!(tags[0].name, "Chiffrement");
        assert_eq!(tags[0].color.as_deref(), Some("#8250df"));
    }
}
