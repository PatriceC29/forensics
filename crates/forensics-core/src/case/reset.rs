//! The case **purged** of everything a source and every source read through it
//! (its partitions, volumes, snapshots) accumulated since they were added --
//! the file table (archive contents included) and everything attached to its
//! files (types, digests, hash base matches, tags, notes, hits), artefacts,
//! mail, messages, what the content index holds of them, treatment runs, the
//! usage period, the inventory record. The sources' own rows stay, with their
//! own tags, notes and "Propriétés" hashes.
//!
//! Asked for in two ways: "Réinitialiser" a source, which the next display
//! inventories again from scratch, and its removal from the case (or its
//! host's), whose row is then the case's record that it was there. Until
//! 0.2.2 a removal only hid it all: a case kept 139 million artefacts of a
//! source it no longer had. "Compacter le cas" (`compact`) finishes those, and
//! the removals cut short.
//!
//! A deliberate exception to the case's "nothing is destroyed" rule (§4),
//! asked for explicitly (2026-10-02, 2026-12-27): rows are **deleted**, not
//! soft-deleted -- earlier soft-deleted ones included. The journal is never
//! touched: the purge is recorded there like everything else.

use rusqlite::Connection;

use super::item_tags::in_savepoint;
use super::parts::{listed, once, steps, Parts, LISTED};
use super::{fulltext, mail, messenger, windows_artifacts, CaseError};

/// What a purge removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResetCounts {
    pub sources: u64,
    pub files: u64,
    pub file_types: u64,
    pub file_hashes: u64,
    pub file_marks: u64,
}

impl ResetCounts {
    /// As the journal keeps them.
    pub fn fields(&self) -> serde_json::Value {
        serde_json::json!({
            "sources": self.sources,
            "files": self.files,
            "file_types": self.file_types,
            "file_hashes": self.file_hashes,
            "file_tags_and_notes": self.file_marks,
        })
    }
}

/// `source_id` and every source below it (`parent_source_id` chain).
pub fn with_descendants(conn: &Connection, source_id: i64) -> Result<Vec<i64>, CaseError> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE tree(id) AS (
             SELECT ?1
             UNION SELECT s.id FROM source s JOIN tree t ON s.parent_source_id = t.id
                   WHERE s.deleted_on IS NULL
         )
         SELECT id FROM tree",
    )?;
    let ids = stmt.query_map([source_id], |r| r.get(0))?;
    ids.collect::<Result<Vec<i64>, _>>()
        .map_err(CaseError::from)
}

/// The sources removed from the case, what a removal purges: all of them, not
/// only the last one -- a purge cut short, or a removal by a version that kept
/// everything, is finished by the next, or by a compaction.
pub fn removed(conn: &Connection) -> Result<Vec<i64>, CaseError> {
    let mut stmt = conn.prepare("SELECT id FROM source WHERE deleted_on IS NOT NULL")?;
    let ids = stmt.query_map([], |r| r.get(0))?;
    Ok(ids.collect::<Result<_, _>>()?)
}

/// What [`purge`] has yet to remove of `ids`, about: their artefacts, files and
/// indexed texts, from the counts the case keeps. In one query, asked again and
/// again: a case may have thousands of removed sources.
pub fn rows_left(conn: &Connection, ids: &[i64]) -> Result<u64, CaseError> {
    let left: i64 = conn
        .prepare_cached(
            "WITH ids AS (SELECT value FROM json_each(?1))
             SELECT (SELECT COALESCE(SUM(live), 0) FROM artifact_count WHERE source_id IN ids)
                  + (SELECT COALESCE(SUM(n), 0) FROM row_count
                     WHERE name IN ('file', 'doc') AND source_id IN ids)",
        )?
        .query_row([listed(ids)], |r| r.get(0))?;
    Ok(left.max(0) as u64)
}

/// Purges the sources `ids` (see the module doc).
///
/// A part at a time ([`super::parts`]): what a volume of a million files holds
/// took the case for as long as its removal. The inventories' records go first and
/// the files last, each with all it holds: one cut short (a full disk) leaves
/// volumes to list again and a reset to ask again, never a file half there.
pub fn purge(case: Parts, ids: &[i64]) -> Result<ResetCounts, CaseError> {
    once(case, |conn| {
        let sql = format!("DELETE FROM volume_inventory WHERE source_id IN {LISTED}");
        conn.execute(&sql, [listed(ids)])?;
        Ok(())
    })?;
    one_by_one(case, ids, |conn, id| {
        Ok(windows_artifacts::clear_some(conn, id, |_| true)?
            || mail::clear_some(conn, id)?
            || messenger::clear_some(conn, id, &[])?
            || fulltext::clear_some(conn, id, fulltext::Kind::File)?)
    })?;
    let mut counts = ResetCounts {
        sources: ids.len() as u64,
        ..Default::default()
    };
    once(case, |conn| purge_the_rest(conn, ids))?;
    one_by_one(case, ids, |conn, id| {
        purge_some_files(conn, id, &mut counts)
    })?;
    Ok(counts)
}

/// `some` for each source, as long as it finds something of it to remove: many to a part, a
/// case may have thousands of removed sources.
fn one_by_one(
    case: Parts,
    ids: &[i64],
    mut some: impl FnMut(&Connection, i64) -> Result<bool, CaseError>,
) -> Result<(), CaseError> {
    let mut left = ids;
    steps(case, |conn| {
        let Some((&id, rest)) = left.split_first() else {
            return Ok(false);
        };
        if !some(conn, id)? {
            left = rest;
        }
        Ok(true)
    })
}

/// Files removed by a step, with all they hold.
const FILES: usize = if cfg!(test) { 2 } else { 500 };

/// Purges some of the files of source `id` with what is attached to them: whether
/// there was any.
fn purge_some_files(
    conn: &Connection,
    id: i64,
    counts: &mut ResetCounts,
) -> Result<bool, CaseError> {
    let sql = format!("SELECT id FROM file_ref WHERE source_id = ?1 LIMIT {FILES}");
    let files: Vec<i64> = conn
        .prepare_cached(&sql)?
        .query_map([id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if files.is_empty() {
        return Ok(false);
    }
    let files = listed(&files);
    let run = |what: &str, column: &str| -> Result<u64, CaseError> {
        let sql = format!("{what} WHERE {column} IN {LISTED}");
        Ok(conn.prepare_cached(&sql)?.execute([&files])? as u64)
    };
    in_savepoint(conn, "reset_files", || {
        for table in ["file_tag", "file_note"] {
            counts.file_marks += run(&format!("DELETE FROM {table}"), "file_id")?;
        }
        counts.file_types += run("DELETE FROM file_type", "file_id")?;
        counts.file_hashes += run("DELETE FROM file_hash", "file_id")?;
        for table in [
            "file_thumbnail",
            "file_perceptual",
            "file_perceptual_state",
            "file_hash_match",
        ] {
            run(&format!("DELETE FROM {table}"), "file_id")?;
        }
        run("DELETE FROM thumbnail_origin", "index_file_id")?;
        // Children point at parents in the same table: unlink, then delete.
        run(
            "UPDATE file_ref SET parent_file_id = NULL",
            "parent_file_id",
        )?;
        counts.files += run("DELETE FROM file_ref", "id")?;
        Ok(true)
    })
}

/// Purges what `ids` have besides their files, all or nothing.
fn purge_the_rest(conn: &Connection, ids: &[i64]) -> Result<(), CaseError> {
    let list = listed(ids);
    // The hit first, then its file's source: never the list of a million files for a few.
    let hits = format!(
        "SELECT id FROM hit WHERE source_id IN {LISTED}
           OR (SELECT f.source_id FROM file_ref f WHERE f.id = hit.file_id) IN {LISTED}"
    );
    let run = |sql: &str| -> Result<(), CaseError> {
        conn.execute(sql, [&list])?;
        Ok(())
    };
    in_savepoint(conn, "reset_source", || {
        for table in [
            "hit_fragment_string",
            "hit_fragment_int",
            "hit_fragment_float",
            "hit_fragment_date",
            "hit_tag",
            "hit_note",
        ] {
            run(&format!("DELETE FROM {table} WHERE hit_id IN ({hits})"))?;
        }
        // Hits pointing at hits being purged first (`parent_hit_id`).
        run(&format!(
            "UPDATE hit SET parent_hit_id = NULL WHERE parent_hit_id IN ({hits})"
        ))?;
        run(&format!("DELETE FROM hit WHERE id IN ({hits})"))?;
        // The rows superseded by a re-run, which older versions kept: the live ones are
        // gone. By kind (`idx_windows_artifact_live`, no index starts with the source), each
        // looked for after the one before; `deleted_on >` or the live rows of every other
        // source are read, for nothing (138 million of one kind in a case).
        run(&format!(
            "DELETE FROM windows_artifact WHERE source_id IN {LISTED} AND deleted_on > ''
               AND kind IN (
                 WITH RECURSIVE k(kind) AS (
                   SELECT MIN(kind) FROM windows_artifact
                   UNION ALL
                   SELECT (SELECT MIN(kind) FROM windows_artifact WHERE kind > k.kind)
                   FROM k WHERE k.kind IS NOT NULL
                 )
                 SELECT kind FROM k WHERE kind IS NOT NULL)"
        ))?;
        fulltext::purge_sources(conn, ids)?;
        super::raw_search::purge_sources(conn, ids)?;
        super::text_search::purge_sources(conn, ids)?;
        super::item_tags::purge_orphan_search_marks(conn)?;
        // Mail: messages, then what they hang from. Messengers: messages, then their
        // conversations, the people of each, and the accounts.
        let profiles = format!("SELECT id FROM mail_profile WHERE source_id IN {LISTED}");
        let accounts = format!("SELECT id FROM mail_account WHERE profile_id IN ({profiles})");
        let m_accounts = format!("SELECT id FROM messenger_account WHERE source_id IN {LISTED}");
        let m_chats = format!("SELECT id FROM messenger_chat WHERE account_id IN ({m_accounts})");
        for sql in [
            format!("DELETE FROM mail_message WHERE source_id IN {LISTED}"),
            format!("DELETE FROM mail_file WHERE profile_id IN ({profiles})"),
            format!("UPDATE mail_folder SET parent_id = NULL WHERE account_id IN ({accounts})"),
            format!("DELETE FROM mail_folder WHERE account_id IN ({accounts})"),
            format!("DELETE FROM mail_account WHERE profile_id IN ({profiles})"),
            format!("DELETE FROM mail_profile WHERE source_id IN {LISTED}"),
            format!("DELETE FROM messenger_message WHERE chat_id IN ({m_chats})"),
            format!("DELETE FROM messenger_member WHERE chat_id IN ({m_chats})"),
            format!("DELETE FROM messenger_contact WHERE account_id IN ({m_accounts})"),
            format!("DELETE FROM messenger_picture WHERE account_id IN ({m_accounts})"),
            format!("DELETE FROM messenger_chat WHERE account_id IN ({m_accounts})"),
            format!("DELETE FROM messenger_account WHERE source_id IN {LISTED}"),
            format!(
                "DELETE FROM treatment_run WHERE source_id IN {LISTED}
                   AND id NOT IN (SELECT run_id FROM hit)"
            ),
        ] {
            run(&sql)?;
        }
        mail::changed();
        mail::drop_unused_recipient_lists(conn)?;
        for table in [
            "carved_file",
            "carved_source",
            "timeline_source",
            "artifact_tag",
            "mail_tag",
            "messenger_tag",
            "volume_usage_period",
        ] {
            run(&format!("DELETE FROM {table} WHERE source_id IN {LISTED}"))?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::file_refs::{self, NewFile};
    use crate::case::sources::{add_source, NewSource};
    use crate::case::{file_hashes, file_types, Case};

    fn file(path: &str) -> NewFile {
        NewFile {
            address: format!("t:{path}"),
            name: path.rsplit('/').next().unwrap().to_string(),
            path: path.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn a_reset_purges_the_source_and_below_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "RESET", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let image = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "disk.E01",
                backend_kind: "e01_image",
                origin_path: Some("/x/disk.E01"),
                ..Default::default()
            },
        )
        .unwrap();
        let volume = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "C:",
                backend_kind: "partition",
                parent_source_id: Some(image),
                ..Default::default()
            },
        )
        .unwrap();
        let other = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "usb.dd",
                backend_kind: "raw_image",
                origin_path: Some("/x/usb.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        let dirs = file_refs::upsert_files(
            conn,
            volume,
            None,
            &[NewFile {
                is_dir: true,
                ..file("/d")
            }],
        )
        .unwrap();
        let ids = file_refs::upsert_files(
            conn,
            volume,
            Some(dirs[0]),
            &[file("/d/a.txt"), file("/d/b.bin")],
        )
        .unwrap();
        let kept = file_refs::upsert_files(conn, other, None, &[file("/c.txt")]).unwrap();
        for &id in ids.iter().chain(&kept) {
            file_types::store_type(conn, id, &crate::typeid::type_from_name("x.txt")).unwrap();
            file_hashes::store_hash(conn, id, "SHA-1", "00").unwrap();
        }
        let tag = crate::case::tags::resolve_tag(conn, "vu", None).unwrap();
        file_refs::tag_file(conn, ids[0], tag).unwrap();
        file_refs::tag_file(conn, kept[0], tag).unwrap();
        file_refs::start_inventory(conn, volume).unwrap();
        file_refs::finish_inventory(conn, volume, 3).unwrap();

        let ids = with_descendants(conn, image).unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(rows_left(conn, &ids).unwrap(), 2);
        let counts = purge(&crate::case::parts::in_hand(conn), &ids).unwrap();
        assert_eq!(rows_left(conn, &ids).unwrap(), 0);
        assert_eq!(
            counts,
            ResetCounts {
                sources: 2,
                files: 3,
                file_types: 2,
                file_hashes: 2,
                file_marks: 1
            }
        );
        assert!(!file_refs::inventory_finished(conn, volume).unwrap());
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        // Gone for good (not soft-deleted), and only for the purged sources.
        assert_eq!(count("SELECT COUNT(*) FROM file_ref"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM file_type"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM file_hash"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM file_tag"), 1);
        // The sources themselves stay.
        assert_eq!(
            count("SELECT COUNT(*) FROM source WHERE deleted_on IS NULL"),
            3
        );
    }

    #[test]
    fn a_removal_purges_every_source_removed_so_far_and_no_other() {
        let (_dir, case, image, _) = crate::case::mail::tests::case_with_file();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let add = |name, parent_source_id| {
            let source = NewSource {
                host_id: host,
                display_name: name,
                backend_kind: "partition",
                parent_source_id,
                ..Default::default()
            };
            add_source(conn, &source).unwrap()
        };
        let (volume, earlier, kept) = (add("C:", Some(image)), add("D:", None), add("E:", None));
        let artifact = windows_artifacts::NewArtifact {
            kind: "prefetch".into(),
            ..Default::default()
        };
        for id in [volume, earlier, kept] {
            file_refs::upsert_files(conn, id, None, &[file("/a.txt")]).unwrap();
            windows_artifacts::insert(conn, id, &[artifact.clone(), artifact.clone()]).unwrap();
        }
        let count = |what: &str| -> i64 {
            let sql = format!("SELECT COUNT(*) FROM {what}");
            conn.query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        // An artefact superseded before the case counted them, of a file of the source.
        conn.execute_batch(&format!(
            "INSERT INTO windows_artifact
               (source_id, kind, title, data, created_on, deleted_on, origin_file_id)
             SELECT source_id, 'old', '', '{{}}', 'x', 'x', id FROM file_ref
             WHERE source_id = {volume};
             DELETE FROM artifact_count WHERE kind = 'old';"
        ))
        .unwrap();
        // By a version that kept everything.
        crate::case::sources::soft_delete(conn, earlier).unwrap();
        crate::case::sources::soft_delete(conn, image).unwrap();
        let mut gone = removed(conn).unwrap();
        gone.sort_unstable();
        assert_eq!(gone, [image, volume, earlier]);
        assert_eq!((count("file_ref"), count("windows_artifact")), (4, 7));

        purge(&crate::case::parts::in_hand(conn), &gone).unwrap();
        let of_kept = format!("WHERE source_id = {kept}");
        for (table, n) in [("file_ref", 1), ("windows_artifact", 2)] {
            assert_eq!(count(table), n, "{table}");
            assert_eq!(count(&format!("{table} {of_kept}")), n, "{table}");
        }
        assert_eq!(rows_left(conn, &gone).unwrap(), 0);
        // Their own rows stay: the case had them.
        assert_eq!(count("source WHERE deleted_on IS NOT NULL"), 3);
    }

    /// More sources than a statement takes parameters: a folder has one for each of its files.
    #[test]
    fn a_removed_folder_of_many_files_is_purged() {
        let (_dir, case, folder, _) = crate::case::mail::tests::case_with_file();
        let conn = case.connection();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 33000)
             INSERT INTO source (host_id, display_name, backend_kind, parent_source_id, added_on)
             SELECT host_id, i, 'file', id, '' FROM n, source WHERE id = ?1",
            [folder],
        )
        .unwrap();
        crate::case::sources::soft_delete(conn, folder).unwrap();
        let gone = removed(conn).unwrap();
        assert_eq!(gone.len(), 33_001);
        assert_eq!(rows_left(conn, &gone).unwrap(), 1);
        let counts = purge(&crate::case::parts::in_hand(conn), &gone).unwrap();
        assert_eq!((counts.sources, counts.files), (33_001, 1));
        assert_eq!(rows_left(conn, &gone).unwrap(), 0);
    }
}
