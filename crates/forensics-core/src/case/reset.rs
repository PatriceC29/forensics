//! "Réinitialiser" a source: the case **purged** of everything the source
//! and every source read through it (its partitions, volumes, snapshots)
//! accumulated since they were added -- the file table (archive contents
//! included) and everything attached to its files (types, digests, hash
//! base matches, tags, notes, hits), treatment runs, the usage period, the inventory record. The
//! sources themselves stay, with their own tags, notes and "Propriétés"
//! hashes; the next display inventories them again from scratch.
//!
//! A deliberate exception to the case's "nothing is destroyed" rule (§4),
//! asked for explicitly (2026-10-02): rows are **deleted**, not soft-deleted
//! -- earlier soft-deleted ones included. The journal is never touched: the
//! purge is recorded there (`source_reset`) like everything else.

use rusqlite::{params_from_iter, Connection};

use super::item_tags::in_savepoint;
use super::parts::{once, steps, Parts};
use super::{fulltext, mail, messenger, windows_artifacts, CaseError};

/// What a reset removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResetCounts {
    pub sources: u64,
    pub files: u64,
    pub file_types: u64,
    pub file_hashes: u64,
    pub file_marks: u64,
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

/// Purges `source_id` and its descendants (see the module doc). Returns the
/// purged source ids with the counts.
///
/// A part at a time ([`super::parts`]): what a volume of a million files holds
/// took the case for as long as its removal. The inventories' records go first and
/// the files last, each with all it holds: one cut short (a full disk) leaves
/// volumes to list again and a reset to ask again, never a file half there.
pub fn reset_source(case: Parts, source_id: i64) -> Result<(Vec<i64>, ResetCounts), CaseError> {
    let ids = once(case, |conn| {
        let ids = with_descendants(conn, source_id)?;
        for id in &ids {
            conn.execute("DELETE FROM volume_inventory WHERE source_id = ?1", [id])?;
        }
        Ok(ids)
    })?;
    for &id in &ids {
        steps(case, |conn| {
            Ok(windows_artifacts::clear_some(conn, id, |_| true)?
                || mail::clear_some(conn, id)?
                || messenger::clear_some(conn, id, &[])?
                || fulltext::clear_some(conn, id, fulltext::Kind::File)?)
        })?;
    }
    let mut counts = ResetCounts {
        sources: ids.len() as u64,
        ..Default::default()
    };
    once(case, |conn| purge_the_rest(conn, &ids))?;
    steps(case, |conn| purge_some_files(conn, &ids, &mut counts))?;
    Ok((ids, counts))
}

/// Files removed by a step, with all they hold.
const FILES: usize = if cfg!(test) { 2 } else { 500 };

/// Purges some of the files of `ids` with what is attached to them: whether there
/// was any.
fn purge_some_files(
    conn: &Connection,
    ids: &[i64],
    counts: &mut ResetCounts,
) -> Result<bool, CaseError> {
    let marks = vec!["?"; ids.len()].join(",");
    let sql = format!("SELECT id FROM file_ref WHERE source_id IN ({marks}) LIMIT {FILES}");
    let files: Vec<i64> = conn
        .prepare_cached(&sql)?
        .query_map(params_from_iter(ids), |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if files.is_empty() {
        return Ok(false);
    }
    let files = serde_json::to_string(&files).unwrap_or_default();
    let run = |what: &str, column: &str| -> Result<u64, CaseError> {
        let sql = format!("{what} WHERE {column} IN (SELECT value FROM json_each(?1))");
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
    let marks = vec!["?"; ids.len()].join(",");
    // The hit first, then its file's source: never the list of a million files for a few.
    let hits = format!(
        "SELECT id FROM hit WHERE source_id IN ({marks})
           OR (SELECT f.source_id FROM file_ref f WHERE f.id = hit.file_id) IN ({marks})"
    );
    // Each statement binds the source ids once per `IN (...)` it holds.
    let run = |sql: &str, times: usize| -> Result<(), CaseError> {
        let params = std::iter::repeat_n(ids.iter(), times).flatten();
        conn.execute(sql, params_from_iter(params))?;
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
            run(&format!("DELETE FROM {table} WHERE hit_id IN ({hits})"), 2)?;
        }
        // Hits pointing at hits being purged first (`parent_hit_id`).
        run(
            &format!("UPDATE hit SET parent_hit_id = NULL WHERE parent_hit_id IN ({hits})"),
            2,
        )?;
        run(&format!("DELETE FROM hit WHERE id IN ({hits})"), 2)?;
        // By kind (`idx_windows_artifact_live`): no index starts with the source.
        run(
            &format!(
                "DELETE FROM windows_artifact WHERE source_id IN ({marks})
                   AND kind IN (SELECT kind FROM artifact_count WHERE source_id IN ({marks}))"
            ),
            2,
        )?;
        fulltext::purge_sources(conn, ids)?;
        super::raw_search::purge_sources(conn, ids)?;
        super::text_search::purge_sources(conn, ids)?;
        super::item_tags::purge_orphan_search_marks(conn)?;
        // Mail: messages, then what they hang from. Messengers: messages, then their
        // conversations, the people of each, and the accounts.
        let profiles = format!("SELECT id FROM mail_profile WHERE source_id IN ({marks})");
        let accounts = format!("SELECT id FROM mail_account WHERE profile_id IN ({profiles})");
        let m_accounts = format!("SELECT id FROM messenger_account WHERE source_id IN ({marks})");
        let m_chats = format!("SELECT id FROM messenger_chat WHERE account_id IN ({m_accounts})");
        for sql in [
            format!("DELETE FROM mail_message WHERE source_id IN ({marks})"),
            format!("DELETE FROM mail_file WHERE profile_id IN ({profiles})"),
            format!("UPDATE mail_folder SET parent_id = NULL WHERE account_id IN ({accounts})"),
            format!("DELETE FROM mail_folder WHERE account_id IN ({accounts})"),
            format!("DELETE FROM mail_account WHERE profile_id IN ({profiles})"),
            format!("DELETE FROM mail_profile WHERE source_id IN ({marks})"),
            format!("DELETE FROM messenger_message WHERE chat_id IN ({m_chats})"),
            format!("DELETE FROM messenger_member WHERE chat_id IN ({m_chats})"),
            format!("DELETE FROM messenger_contact WHERE account_id IN ({m_accounts})"),
            format!("DELETE FROM messenger_picture WHERE account_id IN ({m_accounts})"),
            format!("DELETE FROM messenger_chat WHERE account_id IN ({m_accounts})"),
            format!("DELETE FROM messenger_account WHERE source_id IN ({marks})"),
            format!(
                "DELETE FROM treatment_run WHERE source_id IN ({marks})
                   AND id NOT IN (SELECT run_id FROM hit)"
            ),
        ] {
            run(&sql, 1)?;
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
            run(
                &format!("DELETE FROM {table} WHERE source_id IN ({marks})"),
                1,
            )?;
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

        let (purged, counts) = reset_source(&crate::case::parts::in_hand(conn), image).unwrap();
        assert_eq!(purged.len(), 2);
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
}
