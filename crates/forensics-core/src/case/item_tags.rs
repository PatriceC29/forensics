//! Tags on the rows a treatment derives: a Windows artefact (`windows_artifact`)
//! and a mail message (`mail_message`). Both are replaced by a new run under
//! new ids, so a mark keeps what identifies the row instead (see
//! `schema::ITEM_TAG_TABLES_SQL`) and finds it again by that. Two artefact
//! rows with the very same identity (kind, origin file, locator, time, title)
//! are one item to a tag. Same contract as `file_refs::tag_file`: idempotent,
//! re-applying a removed mark, nothing ever physically deleted.

use std::collections::HashMap;

use rusqlite::{params, params_from_iter, Connection};

use super::tags::TagRow;
use super::CaseError;

/// What identifies a Windows artefact row across runs.
struct ArtifactKey {
    source_id: i64,
    kind: String,
    origin_file_id: i64,
    origin_locator: String,
    occurred: String,
    title: String,
}

fn artifact_key(conn: &Connection, artifact_id: i64) -> Result<ArtifactKey, CaseError> {
    conn.prepare_cached(
        "SELECT source_id, kind, COALESCE(origin_file_id, 0), COALESCE(origin_locator, ''),
                COALESCE(occurred, ''), COALESCE(title, '')
         FROM windows_artifact WHERE id = ?1 AND deleted_on IS NULL",
    )?
    .query_row([artifact_id], |r| {
        Ok(ArtifactKey {
            source_id: r.get(0)?,
            kind: r.get(1)?,
            origin_file_id: r.get(2)?,
            origin_locator: r.get(3)?,
            occurred: r.get(4)?,
            title: r.get(5)?,
        })
    })
    .map_err(CaseError::from)
}

/// Applies `tag_id` to artefact row `artifact_id`.
pub fn tag_artifact(conn: &Connection, artifact_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let k = artifact_key(conn, artifact_id)?;
    conn.prepare_cached(
        "INSERT INTO artifact_tag
           (tag_id, source_id, kind, origin_file_id, origin_locator, occurred, title, tagged_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(tag_id, source_id, kind, origin_file_id, origin_locator, occurred, title)
         DO UPDATE SET deleted_on = NULL, tagged_on = ?8",
    )?
    .execute(params![
        tag_id,
        k.source_id,
        k.kind,
        k.origin_file_id,
        k.origin_locator,
        k.occurred,
        k.title,
        crate::dates::now()
    ])?;
    Ok(())
}

/// Removes a mark. No-op if it wasn't set.
pub fn untag_artifact(conn: &Connection, artifact_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let k = artifact_key(conn, artifact_id)?;
    conn.prepare_cached(
        "UPDATE artifact_tag SET deleted_on = ?1
         WHERE tag_id = ?2 AND source_id = ?3 AND kind = ?4 AND origin_file_id = ?5
           AND origin_locator = ?6 AND occurred = ?7 AND title = ?8 AND deleted_on IS NULL",
    )?
    .execute(params![
        crate::dates::now(),
        tag_id,
        k.source_id,
        k.kind,
        k.origin_file_id,
        k.origin_locator,
        k.occurred,
        k.title
    ])?;
    Ok(())
}

/// `tag_artifact` on every row of `ids`, all or nothing.
pub fn tag_artifacts(conn: &Connection, ids: &[i64], tag_id: i64) -> Result<(), CaseError> {
    in_savepoint(conn, "tag_artifacts", || {
        ids.iter()
            .try_for_each(|id| tag_artifact(conn, *id, tag_id))
    })
}

/// `untag_artifact` on every row of `ids`, all or nothing.
pub fn untag_artifacts(conn: &Connection, ids: &[i64], tag_id: i64) -> Result<(), CaseError> {
    in_savepoint(conn, "untag_artifacts", || {
        ids.iter()
            .try_for_each(|id| untag_artifact(conn, *id, tag_id))
    })
}

/// `tag_message` on every message of `ids`, all or nothing.
pub fn tag_messages(conn: &Connection, ids: &[i64], tag_id: i64) -> Result<(), CaseError> {
    in_savepoint(conn, "tag_messages", || {
        ids.iter().try_for_each(|id| tag_message(conn, *id, tag_id))
    })
}

/// `untag_message` on every message of `ids`, all or nothing.
pub fn untag_messages(conn: &Connection, ids: &[i64], tag_id: i64) -> Result<(), CaseError> {
    in_savepoint(conn, "untag_messages", || {
        ids.iter()
            .try_for_each(|id| untag_message(conn, *id, tag_id))
    })
}

/// `work` inside a savepoint (the case's connection is already in a
/// transaction): undone whole if it fails.
pub(super) fn in_savepoint<T>(
    conn: &Connection,
    name: &str,
    work: impl FnOnce() -> Result<T, CaseError>,
) -> Result<T, CaseError> {
    conn.execute_batch(&format!("SAVEPOINT {name}"))?;
    match work() {
        Ok(done) => {
            conn.execute_batch(&format!("RELEASE {name}"))?;
            Ok(done)
        }
        Err(e) => {
            let _ = conn.execute_batch(&format!("ROLLBACK TO {name}; RELEASE {name}"));
            Err(e)
        }
    }
}

/// The SQL join of artefact rows `a` to their marks `t`.
const ARTIFACT_MATCH: &str = "t.source_id = a.source_id AND t.kind = a.kind
    AND t.origin_file_id = COALESCE(a.origin_file_id, 0)
    AND t.origin_locator = COALESCE(a.origin_locator, '')
    AND t.occurred = COALESCE(a.occurred, '') AND t.title = COALESCE(a.title, '')";

/// The ids (a query) of the live artefacts with a mark `t` that `which` keeps: from
/// the marks, few, to the artefacts, a hundred million -- by their date, or by their
/// file for those without one (`+`: the index has the file as an expression, which a
/// column's affinity keeps from being used). By neither, each mark read every row of
/// its kind.
fn marked_artifacts(which: &str) -> String {
    let of = |index: &str, own: &str| {
        format!(
            "SELECT a.id FROM artifact_tag t JOIN tag ON tag.id = t.tag_id
             CROSS JOIN windows_artifact a INDEXED BY {index}
               ON a.source_id = t.source_id AND a.kind = t.kind AND {own}
              AND COALESCE(a.origin_file_id, 0) = +t.origin_file_id
              AND COALESCE(a.origin_locator, '') = t.origin_locator
              AND COALESCE(a.title, '') = t.title
             WHERE t.deleted_on IS NULL AND tag.deleted_on IS NULL
               AND a.deleted_on IS NULL AND {which}"
        )
    };
    format!(
        "{} UNION {}",
        of(
            "idx_windows_artifact_live",
            "t.occurred <> '' AND a.occurred = t.occurred"
        ),
        of(
            "idx_windows_artifact_origin",
            "t.occurred = '' AND COALESCE(a.occurred, '') = ''"
        )
    )
}

/// The tags on each of `ids` (artefact rows), alphabetically; a row with
/// none is absent from the map.
pub fn artifact_tags_of(
    conn: &Connection,
    ids: &[i64],
) -> Result<HashMap<i64, Vec<TagRow>>, CaseError> {
    let mut out: HashMap<i64, Vec<TagRow>> = HashMap::new();
    for chunk in ids.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!(
            "SELECT a.id, tag.id, tag.name, tag.color
             FROM windows_artifact a
             JOIN artifact_tag t ON {ARTIFACT_MATCH}
             JOIN tag ON tag.id = t.tag_id
             WHERE a.id IN ({marks}) AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
             ORDER BY tag.name"
        ))?;
        let rows = stmt.query_map(params_from_iter(chunk), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                TagRow {
                    id: r.get(1)?,
                    name: r.get(2)?,
                    color: r.get(3)?,
                },
            ))
        })?;
        for row in rows {
            let (id, tag) = row?;
            out.entry(id).or_default().push(tag);
        }
    }
    Ok(out)
}

/// The live rows of artefact `kind` carrying any of `tag_ids`.
pub fn artifact_ids_with_tags(
    conn: &Connection,
    kind: &str,
    tag_ids: &[i64],
) -> Result<std::collections::HashSet<i64>, CaseError> {
    let tags: Vec<String> = tag_ids.iter().map(i64::to_string).collect();
    let which = format!("t.kind = ?1 AND t.tag_id IN ({})", tags.join(","));
    let mut stmt = conn.prepare(&marked_artifacts(&which))?;
    let rows = stmt.query_map([kind], |r| r.get::<_, i64>(0))?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// The live messages carrying any of `tag_ids`.
pub fn message_ids_with_tags(
    conn: &Connection,
    tag_ids: &[i64],
) -> Result<std::collections::HashSet<i64>, CaseError> {
    let marks = vec!["?"; tag_ids.len()].join(",");
    let mut stmt = conn.prepare(&format!(
        "SELECT DISTINCT m.id FROM mail_tag t
         JOIN mail_message m ON m.file_id = t.file_id AND m.offset = t.offset
         JOIN tag ON tag.id = t.tag_id
         WHERE t.tag_id IN ({marks}) AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
           AND m.deleted_on IS NULL"
    ))?;
    let rows = stmt.query_map(params_from_iter(tag_ids), |r| r.get::<_, i64>(0))?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// A token that changes whenever a mark is added or removed: what a cached
/// result filtered by tag is checked against (the rows themselves did not
/// change, so their counts and ids do not tell).
pub fn marks_state(conn: &Connection) -> Result<String, CaseError> {
    let mut out = String::new();
    for table in ["artifact_tag", "mail_tag"] {
        let (n, last): (i64, String) = conn.query_row(
            &format!(
                "SELECT COUNT(*), COALESCE(MAX(COALESCE(deleted_on, tagged_on)), '') FROM {table}"
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        out.push_str(&format!("{n}:{last};"));
    }
    Ok(out)
}

/// A Windows artefact row carrying a given tag.
pub struct TaggedArtifact {
    pub id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub kind: String,
    pub title: Option<String>,
    pub user: Option<String>,
    pub occurred: Option<String>,
    pub origin_path: Option<String>,
    pub tags: Vec<TagRow>,
}

/// Every live artefact row marked `tag_id`, across the case.
pub fn list_artifacts_by_tag(
    conn: &Connection,
    tag_id: i64,
) -> Result<Vec<TaggedArtifact>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT a.id, a.source_id, source.display_name, a.kind, a.title, a.user_name, a.occurred,
                COALESCE(a.origin_path, (SELECT o.path FROM file_ref o WHERE o.id = a.origin_file_id))
         FROM windows_artifact a JOIN source ON source.id = a.source_id
         WHERE a.id IN ({}) AND source.deleted_on IS NULL
         ORDER BY source.display_name, a.kind, a.occurred, a.id",
        marked_artifacts("t.tag_id = ?1")
    ))?;
    let rows = stmt
        .query_map([tag_id], |r| {
            Ok(TaggedArtifact {
                id: r.get(0)?,
                source_id: r.get(1)?,
                source_display_name: r.get(2)?,
                kind: r.get(3)?,
                title: r.get(4)?,
                user: r.get(5)?,
                occurred: r.get(6)?,
                origin_path: r.get(7)?,
                tags: Vec::new(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let mut tags = artifact_tags_of(conn, &ids)?;
    Ok(rows
        .into_iter()
        .map(|mut r| {
            r.tags = tags.remove(&r.id).unwrap_or_default();
            r
        })
        .collect())
}

/// `(source, mailbox file, offset)` of message `message_id`: what holds a
/// message across runs.
fn message_key(conn: &Connection, message_id: i64) -> Result<(i64, i64, i64), CaseError> {
    conn.prepare_cached(
        "SELECT source_id, file_id, offset FROM mail_message WHERE id = ?1 AND deleted_on IS NULL",
    )?
    .query_row([message_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .map_err(CaseError::from)
}

pub fn tag_message(conn: &Connection, message_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let (source_id, file_id, offset) = message_key(conn, message_id)?;
    conn.prepare_cached(
        "INSERT INTO mail_tag (tag_id, source_id, file_id, offset, tagged_on)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(tag_id, file_id, offset) DO UPDATE SET deleted_on = NULL, tagged_on = ?5",
    )?
    .execute(params![
        tag_id,
        source_id,
        file_id,
        offset,
        crate::dates::now()
    ])?;
    Ok(())
}

pub fn untag_message(conn: &Connection, message_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let (_, file_id, offset) = message_key(conn, message_id)?;
    conn.prepare_cached(
        "UPDATE mail_tag SET deleted_on = ?1
         WHERE tag_id = ?2 AND file_id = ?3 AND offset = ?4 AND deleted_on IS NULL",
    )?
    .execute(params![crate::dates::now(), tag_id, file_id, offset])?;
    Ok(())
}

/// The tags on each of `ids` (mail messages), alphabetically.
pub fn message_tags_of(
    conn: &Connection,
    ids: &[i64],
) -> Result<HashMap<i64, Vec<TagRow>>, CaseError> {
    let mut out: HashMap<i64, Vec<TagRow>> = HashMap::new();
    for chunk in ids.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!(
            "SELECT m.id, tag.id, tag.name, tag.color
             FROM mail_message m
             JOIN mail_tag t ON t.file_id = m.file_id AND t.offset = m.offset
             JOIN tag ON tag.id = t.tag_id
             WHERE m.id IN ({marks}) AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
             ORDER BY tag.name"
        ))?;
        let rows = stmt.query_map(params_from_iter(chunk), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                TagRow {
                    id: r.get(1)?,
                    name: r.get(2)?,
                    color: r.get(3)?,
                },
            ))
        })?;
        for row in rows {
            let (id, tag) = row?;
            out.entry(id).or_default().push(tag);
        }
    }
    Ok(out)
}

/// A mail message carrying a given tag.
pub struct TaggedMessage {
    pub id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub folder_id: i64,
    pub folder_path: String,
    pub account: String,
    pub subject: String,
    pub from: String,
    pub date: Option<String>,
    pub tags: Vec<TagRow>,
}

/// Every live message marked `tag_id`, across the case.
pub fn list_messages_by_tag(
    conn: &Connection,
    tag_id: i64,
) -> Result<Vec<TaggedMessage>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT m.id, m.source_id, source.display_name, m.folder_id, f.path,
                COALESCE(a.name, a.server_dir), COALESCE(m.subject_clear, m.subject, ''),
                COALESCE(NULLIF(m.from_name, ''), m.from_addr, ''), m.date
         FROM mail_tag t
         JOIN mail_message m ON m.file_id = t.file_id AND m.offset = t.offset
         JOIN mail_folder f ON f.id = m.folder_id
         JOIN mail_account a ON a.id = f.account_id
         JOIN tag ON tag.id = t.tag_id
         JOIN source ON source.id = m.source_id
         WHERE t.tag_id = ?1 AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
           AND m.deleted_on IS NULL AND f.deleted_on IS NULL AND a.deleted_on IS NULL
           AND source.deleted_on IS NULL
         ORDER BY source.display_name, f.path, m.date, m.id",
    )?;
    let rows = stmt
        .query_map([tag_id], |r| {
            Ok(TaggedMessage {
                id: r.get(0)?,
                source_id: r.get(1)?,
                source_display_name: r.get(2)?,
                folder_id: r.get(3)?,
                folder_path: r.get(4)?,
                account: r.get(5)?,
                subject: r.get(6)?,
                from: r.get(7)?,
                date: r.get(8)?,
                tags: Vec::new(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let mut tags = message_tags_of(conn, &ids)?;
    Ok(rows
        .into_iter()
        .map(|mut r| {
            r.tags = tags.remove(&r.id).unwrap_or_default();
            r
        })
        .collect())
}

/// `(source, the account's store file, the message's row in that store)` of
/// messenger message `message_id`: what holds a message across runs.
fn messenger_key(conn: &Connection, message_id: i64) -> Result<(i64, i64, i64), CaseError> {
    conn.prepare_cached(
        "SELECT a.source_id, a.file_id, m.row_id
         FROM messenger_message m
         JOIN messenger_chat c ON c.id = m.chat_id
         JOIN messenger_account a ON a.id = c.account_id
         WHERE m.id = ?1 AND m.deleted_on IS NULL AND a.file_id IS NOT NULL",
    )?
    .query_row([message_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .map_err(CaseError::from)
}

pub fn tag_messenger_message(
    conn: &Connection,
    message_id: i64,
    tag_id: i64,
) -> Result<(), CaseError> {
    let (source_id, file_id, row_id) = messenger_key(conn, message_id)?;
    conn.prepare_cached(
        "INSERT INTO messenger_tag (tag_id, source_id, file_id, row_id, tagged_on)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(tag_id, file_id, row_id) DO UPDATE SET deleted_on = NULL, tagged_on = ?5",
    )?
    .execute(params![
        tag_id,
        source_id,
        file_id,
        row_id,
        crate::dates::now()
    ])?;
    Ok(())
}

pub fn untag_messenger_message(
    conn: &Connection,
    message_id: i64,
    tag_id: i64,
) -> Result<(), CaseError> {
    let (_, file_id, row_id) = messenger_key(conn, message_id)?;
    conn.prepare_cached(
        "UPDATE messenger_tag SET deleted_on = ?1
         WHERE tag_id = ?2 AND file_id = ?3 AND row_id = ?4 AND deleted_on IS NULL",
    )?
    .execute(params![crate::dates::now(), tag_id, file_id, row_id])?;
    Ok(())
}

/// `tag_messenger_message` on every message of `ids`, all or nothing.
pub fn tag_messenger_messages(
    conn: &Connection,
    ids: &[i64],
    tag_id: i64,
) -> Result<(), CaseError> {
    in_savepoint(conn, "tag_messenger_messages", || {
        ids.iter()
            .try_for_each(|id| tag_messenger_message(conn, *id, tag_id))
    })
}

/// `untag_messenger_message` on every message of `ids`, all or nothing.
pub fn untag_messenger_messages(
    conn: &Connection,
    ids: &[i64],
    tag_id: i64,
) -> Result<(), CaseError> {
    in_savepoint(conn, "untag_messenger_messages", || {
        ids.iter()
            .try_for_each(|id| untag_messenger_message(conn, *id, tag_id))
    })
}

/// The tags on each of `ids` (messenger messages), alphabetically; a message
/// with none is absent from the map. A mark is found by the store file and the
/// row it holds, never by the message's id.
pub fn messenger_tags_of(
    conn: &Connection,
    ids: &[i64],
) -> Result<HashMap<i64, Vec<TagRow>>, CaseError> {
    let mut out: HashMap<i64, Vec<TagRow>> = HashMap::new();
    for chunk in ids.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!(
            "SELECT m.id, tag.id, tag.name, tag.color
             FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id
             JOIN messenger_tag t ON t.file_id = a.file_id AND t.row_id = m.row_id
             JOIN tag ON tag.id = t.tag_id
             WHERE m.id IN ({marks}) AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
             ORDER BY tag.name"
        ))?;
        let rows = stmt.query_map(params_from_iter(chunk), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                TagRow {
                    id: r.get(1)?,
                    name: r.get(2)?,
                    color: r.get(3)?,
                },
            ))
        })?;
        for row in rows {
            let (id, tag) = row?;
            out.entry(id).or_default().push(tag);
        }
    }
    Ok(out)
}

/// A messenger message carrying a given tag.
pub struct TaggedMessengerMessage {
    pub id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub chat_id: i64,
    pub app: String,
    pub chat_name: String,
    /// Who sent it (`None`: the account's owner).
    pub sender: Option<String>,
    pub kind: String,
    /// Its words, or its caption.
    pub text: Option<String>,
    pub sent: Option<String>,
    pub tags: Vec<TagRow>,
}

/// Every live message marked `tag_id`, across the case.
pub fn list_messenger_messages_by_tag(
    conn: &Connection,
    tag_id: i64,
) -> Result<Vec<TaggedMessengerMessage>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT m.id, a.source_id, source.display_name, c.id, a.app, COALESCE(c.name, c.key),
                CASE WHEN m.from_me = 1 THEN NULL ELSE COALESCE(m.sender_name, m.sender) END,
                m.kind, COALESCE(m.body, m.att_title), m.sent
         FROM messenger_tag t
         JOIN messenger_account a ON a.file_id = t.file_id
         JOIN messenger_chat c ON c.account_id = a.id
         JOIN messenger_message m ON m.chat_id = c.id AND m.row_id = t.row_id
         JOIN tag ON tag.id = t.tag_id
         JOIN source ON source.id = a.source_id
         WHERE t.tag_id = ?1 AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
           AND m.deleted_on IS NULL AND c.deleted_on IS NULL AND a.deleted_on IS NULL
           AND source.deleted_on IS NULL
         ORDER BY source.display_name, c.name, m.sent IS NULL, m.sent, m.id",
    )?;
    let rows = stmt
        .query_map([tag_id], |r| {
            Ok(TaggedMessengerMessage {
                id: r.get(0)?,
                source_id: r.get(1)?,
                source_display_name: r.get(2)?,
                chat_id: r.get(3)?,
                app: r.get(4)?,
                chat_name: r.get(5)?,
                sender: r.get(6)?,
                kind: r.get(7)?,
                text: r.get(8)?,
                sent: r.get(9)?,
                tags: Vec::new(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let mut tags = messenger_tags_of(conn, &ids)?;
    Ok(rows
        .into_iter()
        .map(|mut r| {
            r.tags = tags.remove(&r.id).unwrap_or_default();
            r
        })
        .collect())
}

/// What a search mark is on: a raw search's hit (`raw_search_hit`), an
/// advanced search's item (`text_search_hit`). Marked by id: a search is
/// never run again in place (see `schema::SEARCH_TAG_TABLE_SQL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchHitKind {
    Raw,
    Text,
}

impl SearchHitKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "raw" => Some(Self::Raw),
            "text" => Some(Self::Text),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Text => "text",
        }
    }

    fn table(self) -> &'static str {
        match self {
            Self::Raw => "raw_search_hit",
            Self::Text => "text_search_hit",
        }
    }
}

/// Applies `tag_id` to every result of `ids`, all or nothing (a result that
/// doesn't exist is an error).
pub fn tag_search_hits(
    conn: &Connection,
    kind: SearchHitKind,
    ids: &[i64],
    tag_id: i64,
) -> Result<(), CaseError> {
    let now = crate::dates::now();
    in_savepoint(conn, "tag_search_hits", || {
        ids.iter().try_for_each(|id| {
            let n = conn.execute(
                &format!(
                    "INSERT INTO search_tag (tag_id, kind, hit_id, tagged_on)
                     SELECT ?1, ?2, id, ?3 FROM {} WHERE id = ?4
                     ON CONFLICT(tag_id, kind, hit_id) DO UPDATE SET deleted_on = NULL, tagged_on = ?3",
                    kind.table()
                ),
                params![tag_id, kind.as_str(), now, id],
            )?;
            if n == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows.into());
            }
            Ok(())
        })
    })
}

/// Removes `tag_id` from every result of `ids`. No-op where it wasn't set.
pub fn untag_search_hits(
    conn: &Connection,
    kind: SearchHitKind,
    ids: &[i64],
    tag_id: i64,
) -> Result<(), CaseError> {
    let now = crate::dates::now();
    in_savepoint(conn, "untag_search_hits", || {
        ids.iter().try_for_each(|id| {
            conn.execute(
                "UPDATE search_tag SET deleted_on = ?1
                 WHERE tag_id = ?2 AND kind = ?3 AND hit_id = ?4 AND deleted_on IS NULL",
                params![now, tag_id, kind.as_str(), id],
            )?;
            Ok(())
        })
    })
}

/// The tags on each result of `ids`, alphabetically; one with none is
/// absent from the map.
pub fn search_hit_tags_of(
    conn: &Connection,
    kind: SearchHitKind,
    ids: &[i64],
) -> Result<HashMap<i64, Vec<TagRow>>, CaseError> {
    let mut out: HashMap<i64, Vec<TagRow>> = HashMap::new();
    for chunk in ids.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!(
            "SELECT t.hit_id, tag.id, tag.name, tag.color
             FROM search_tag t JOIN tag ON tag.id = t.tag_id
             WHERE t.kind = '{}' AND t.hit_id IN ({marks})
               AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
             ORDER BY tag.name",
            kind.as_str()
        ))?;
        let rows = stmt.query_map(params_from_iter(chunk), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                TagRow {
                    id: r.get(1)?,
                    name: r.get(2)?,
                    color: r.get(3)?,
                },
            ))
        })?;
        for row in rows {
            let (id, tag) = row?;
            out.entry(id).or_default().push(tag);
        }
    }
    Ok(out)
}

/// The results of `kind` that `sql` lists for `of` (a search, a term); with
/// `tag_ids`, those carrying any of them.
pub(super) fn search_hit_ids(
    conn: &Connection,
    kind: SearchHitKind,
    sql: &str,
    of: i64,
    tag_ids: &[i64],
) -> Result<Vec<i64>, CaseError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let ids = stmt.query_map([of], |r| r.get(0))?;
    let mut ids: Vec<i64> = ids.collect::<Result<_, _>>()?;
    if tag_ids.is_empty() {
        return Ok(ids);
    }
    let marks = vec!["?"; tag_ids.len()].join(",");
    let mut stmt = conn.prepare(&format!(
        "SELECT DISTINCT t.hit_id FROM search_tag t JOIN tag ON tag.id = t.tag_id
         WHERE t.kind = '{}' AND t.tag_id IN ({marks})
           AND t.deleted_on IS NULL AND tag.deleted_on IS NULL",
        kind.as_str()
    ))?;
    let tagged = stmt.query_map(params_from_iter(tag_ids), |r| r.get(0))?;
    let tagged: std::collections::HashSet<i64> = tagged.collect::<Result<_, _>>()?;
    ids.retain(|id| tagged.contains(id));
    Ok(ids)
}

/// A token that changes whenever a search result's mark is added or
/// removed: what a cached result filtered by tag is checked against.
pub fn search_marks_state(conn: &Connection) -> Result<String, CaseError> {
    let (n, last): (i64, String) = conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(COALESCE(deleted_on, tagged_on)), '') FROM search_tag",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(format!("{n}:{last}"))
}

/// The results marked `tag_id` whose search and source are still there, by kind: raw
/// hits then advanced search items, each in the order they were found.
pub fn search_hits_by_tag(
    conn: &Connection,
    tag_id: i64,
) -> Result<(Vec<i64>, Vec<i64>), CaseError> {
    let ids = |sql: &str| -> Result<Vec<i64>, CaseError> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([tag_id], |r| r.get(0))?;
        rows.collect::<Result<_, _>>().map_err(CaseError::from)
    };
    let raw = ids("SELECT h.id FROM search_tag t
         JOIN raw_search_hit h ON h.id = t.hit_id
         JOIN source src ON src.id = h.source_id AND src.deleted_on IS NULL
         JOIN raw_search s ON s.id = h.search_id
         WHERE t.tag_id = ?1 AND t.kind = 'raw' AND t.deleted_on IS NULL AND s.deleted_on IS NULL
         ORDER BY s.id, h.source_id, h.offset")?;
    let text = ids("SELECT h.id FROM search_tag t
         JOIN text_search_hit h ON h.id = t.hit_id
         JOIN source src ON src.id = h.source_id AND src.deleted_on IS NULL
         JOIN text_search_term term ON term.id = h.term_id
         JOIN text_search s ON s.id = term.search_id
         WHERE t.tag_id = ?1 AND t.kind = 'text' AND t.deleted_on IS NULL AND s.deleted_on IS NULL
         ORDER BY s.id, term.position, h.matches DESC, h.id")?;
    Ok((raw, text))
}

/// Drops the marks whose result is gone (purged with its source: its id may
/// be given to a new result).
pub fn purge_orphan_search_marks(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "DELETE FROM search_tag WHERE kind = 'raw'
           AND hit_id NOT IN (SELECT id FROM raw_search_hit);
         DELETE FROM search_tag WHERE kind = 'text'
           AND hit_id NOT IN (SELECT id FROM text_search_hit);",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
