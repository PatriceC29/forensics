//! What a line of the table shows of an event, read from the case: the index
//! holds none of it.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use super::dates::Precision;
use super::query::Event;
use super::{catalog, Family};
use crate::case::tags::TagRow;
use crate::case::{artifact_query, file_refs, item_tags, CaseError};
use crate::dates::read;

pub struct Row {
    /// The same from one build to the next, and from one run of a treatment to
    /// the next: made of what identifies the row in the evidence (the file's
    /// address, the record's place in it) and of the date, never of a row's id.
    pub id: String,
    pub title: String,
    /// The people of a message, the conversation; the state a row of an artefact is about, by how
    /// much a clock was changed (seconds).
    pub detail: Option<String>,
    /// The file, or the one the row was read in.
    pub path: Option<String>,
    pub file_id: Option<i64>,
    /// The file's address in its volume.
    pub address: Option<String>,
    /// Where in that file.
    pub locator: Option<String>,
    /// The date as the case keeps it.
    pub raw: Option<String>,
    pub precision: Option<Precision>,
    /// Dated by another clock than the device's: a mail, a message received.
    pub elsewhere: bool,
    pub deleted: bool,
    pub is_dir: bool,
    pub tags: Vec<TagRow>,
}

/// The rows of `events`, in their order; `None` for one that is no longer in
/// the case (the index is behind it).
pub fn rows(conn: &Connection, events: &[Event]) -> Result<Vec<Option<Row>>, CaseError> {
    let ids = |family: Family| -> Vec<i64> {
        let mut ids: Vec<i64> = events
            .iter()
            .filter(|e| Family::of_type(&e.event_type) == family)
            .map(|e| e.row)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let artifacts = ids(Family::Artifact);
    let stored: HashMap<i64, _> = artifact_query::rows_by_ids(conn, &artifacts)?
        .into_iter()
        .map(|a| (a.id, a))
        .collect();
    let artifact_tags = item_tags::artifact_tags_of(conn, &artifacts)?;
    let mail_tags = item_tags::message_tags_of(conn, &ids(Family::Mail))?;
    let messenger_tags = item_tags::messenger_tags_of(conn, &ids(Family::Messenger))?;
    let copied = |tags: &HashMap<i64, Vec<TagRow>>, id: i64| -> Vec<TagRow> {
        tags.get(&id).map_or_else(Vec::new, |tags| {
            tags.iter()
                .map(|t| TagRow {
                    id: t.id,
                    name: t.name.clone(),
                    color: t.color.clone(),
                })
                .collect()
        })
    };

    let mut out = Vec::with_capacity(events.len());
    for e in events {
        let family = Family::of_type(&e.event_type);
        let (_, column) = catalog::split(&e.event_type);
        let mut row = match family {
            Family::File => file(conn, e.row, column)?,
            Family::Artifact => stored.get(&e.row).map(|a| artifact(a, e, column)),
            Family::Mail => mail(conn, e.row)?,
            Family::Messenger => message(conn, e.row)?,
        };
        if let Some(row) = &mut row {
            row.tags = match family {
                Family::File => file_refs::list_file_tags(conn, e.row)?,
                Family::Artifact => copied(&artifact_tags, e.row),
                Family::Mail => copied(&mail_tags, e.row),
                Family::Messenger => copied(&messenger_tags, e.row),
            };
            row.precision = row.raw.as_deref().and_then(read).map(|r| r.precision);
            row.id = stable_id(e, row);
        }
        out.push(row);
    }
    Ok(out)
}

/// 16 hexadecimal digits: short enough to be read out, and two of ten million
/// events meet once in 370 000 cases.
fn stable_id(e: &Event, row: &Row) -> String {
    let mut hash = Sha256::new();
    for part in [
        e.source.to_string().as_str(),
        &e.event_type,
        row.address.as_deref().unwrap_or_default(),
        row.locator.as_deref().unwrap_or_default(),
        // A row without a place of its own is told by what it says.
        &row.title,
        &format!("{}.{:09}", e.ts, e.ns),
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    hash.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn blank() -> Row {
    Row {
        id: String::new(),
        title: String::new(),
        detail: None,
        path: None,
        file_id: None,
        address: None,
        locator: None,
        raw: None,
        precision: None,
        elsewhere: false,
        deleted: false,
        is_dir: false,
        tags: Vec::new(),
    }
}

fn file(conn: &Connection, id: i64, column: &str) -> Result<Option<Row>, CaseError> {
    let column = match column {
        "created" => "created",
        "modified" => "modified",
        _ => "accessed",
    };
    Ok(conn
        .prepare_cached(&format!(
            "SELECT name, path, address, {column}, is_deleted, is_dir FROM file_ref WHERE id = ?1"
        ))?
        .query_row([id], |r| {
            Ok(Row {
                title: r.get(0)?,
                path: r.get(1)?,
                file_id: Some(id),
                address: r.get(2)?,
                raw: r.get(3)?,
                deleted: r.get(4)?,
                is_dir: r.get(5)?,
                ..blank()
            })
        })
        .optional()?)
}

fn artifact(a: &crate::case::windows_artifacts::StoredArtifact, e: &Event, column: &str) -> Row {
    use serde_json::Value;
    let twin = catalog::columns(&a.kind)
        .into_iter()
        .find(|c| c.column == column)
        .and_then(|c| c.twin);
    let raw = match a.data.get(column) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Array(dates)) => dates
            .iter()
            .filter_map(Value::as_str)
            .find(|d| read(d).is_some_and(|r| (r.at.ts, r.at.ns) == (e.ts, e.ns)))
            .map(String::from),
        _ => twin
            .and_then(|t| a.data.get(t))
            .and_then(Value::as_str)
            .map(String::from),
    };
    // What the title leaves out, and nothing else on the line says.
    let value = |column: &str| {
        let v = a.data.get(column)?;
        Some(v.as_str().map_or_else(|| v.to_string(), String::from))
    };
    let detail = match a.kind.as_str() {
        "ios.knowledgec" | "macos.knowledgec" => value("state"),
        "ios.clock_changes" | "macos.clock_changes" | "android.clock_changes" => {
            value("clock_shift")
        }
        "ios.charge_periods" | "android.charge_periods" => value("level_start")
            .zip(value("level_end"))
            .map(|(from, to)| format!("{from} % → {to} %")),
        _ => None,
    };
    let received = a.data.get("direction").and_then(Value::as_str) == Some("received");
    Row {
        title: a.title.clone().unwrap_or_default(),
        detail,
        path: a.origin_path.clone(),
        file_id: a.origin_file_id,
        address: a.origin_address.clone(),
        locator: a.origin_locator.clone(),
        raw,
        elsewhere: received && matches!(column, "timestamp" | "mail_time"),
        ..blank()
    }
}

fn mail(conn: &Connection, id: i64) -> Result<Option<Row>, CaseError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT COALESCE(m.subject_clear, m.subject, ''),
                    COALESCE(NULLIF(m.from_name, ''), m.from_addr, ''), {},
                    f.path, m.file_id, f.address, m.offset, m.date, m.deleted
             FROM mail_message m LEFT JOIN file_ref f ON f.id = m.file_id WHERE m.id = ?1",
            crate::case::mail::recipients_sql("to")
        ))?
        .query_row([id], |r| {
            let (from, to): (String, String) = (r.get(1)?, r.get(2)?);
            Ok(Row {
                title: r.get(0)?,
                detail: Some(format!("{from} → {to}")),
                path: r.get(3)?,
                file_id: r.get(4)?,
                address: r.get(5)?,
                locator: Some(r.get::<_, i64>(6)?.to_string()),
                raw: r.get(7)?,
                elsewhere: true,
                deleted: r.get(8)?,
                ..blank()
            })
        })
        .optional()?)
}

fn message(conn: &Connection, id: i64) -> Result<Option<Row>, CaseError> {
    Ok(conn
        .prepare_cached(
            "SELECT COALESCE(NULLIF(m.body, ''), m.att_title, m.att_path, m.kind),
                    CASE WHEN m.from_me = 1 THEN NULL ELSE COALESCE(m.sender_name, m.sender) END,
                    COALESCE(c.name, c.key), a.app, f.path, a.file_id, f.address, m.row_id, m.sent,
                    m.from_me = 0
             FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id
             LEFT JOIN file_ref f ON f.id = a.file_id WHERE m.id = ?1",
        )?
        .query_row([id], |r| {
            let (sender, chat): (Option<String>, String) = (r.get(1)?, r.get(2)?);
            let app: String = r.get(3)?;
            Ok(Row {
                title: r.get(0)?,
                detail: Some(match sender {
                    Some(sender) => format!("{app} › {chat} — {sender}"),
                    None => format!("{app} › {chat}"),
                }),
                path: r.get(4)?,
                file_id: r.get(5)?,
                address: r.get(6)?,
                locator: Some(r.get::<_, i64>(7)?.to_string()),
                raw: r.get(8)?,
                elsewhere: r.get(9)?,
                ..blank()
            })
        })
        .optional()?)
}
