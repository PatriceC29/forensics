//! Reddit's chat on Android (`com.reddit.frontpage`): `…/databases/matrix_session_<hash>`, a plain SQLite
//! store of the **Matrix** client Reddit's chat is built on (Room, the Matrix SDK's tables).
//!
//! - `event` (`roomId`, `eventId`, `type`, `content` a JSON, `sender` `@t2_<id>:reddit.com`, `originServerTs`
//!   milliseconds UTC, `redacts`, `unsignedData`): `m.room.message` (`content.body`, `msgtype` `m.text` /
//!   `m.image`, `url` an `mxc://` address, `info` the type and size, `m.relates_to` -- `rel_type`
//!   `m.thread` for an answer in a thread, `event_id` the message it answers), `m.reaction`
//!   (`m.relates_to`: `event_id`, `key`), `m.room.redaction` (`redacts` the event removed: **the removed
//!   message's content is emptied, its row stays**; its `unsignedData.redacted_because` says who removed it
//!   and when), `m.room.member` (`content.displayname`), `com.reddit.chat.type` (`participants`);
//! - `room_summary` (`roomId`, `displayName`, `isDirect`, `directUserId` -- **the other person**).
//!
//! The account is the participant of a direct conversation who is not `directUserId`.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "reddit";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is the Matrix store of Reddit's chat on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/com.reddit.frontpage/databases/matrix_session_")
        && !lower.ends_with("-wal")
        && !lower.ends_with("-shm")
        && !lower.ends_with("-journal")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

fn json(s: Option<String>) -> Option<Json> {
    serde_json::from_str(&s?).ok()
}

/// The conversations and messages of `db`.
pub fn read(db: &Database) -> Store {
    let rows = super::store_rows(db, "event", None);
    let mut names: HashMap<String, String> = HashMap::new();
    for u in super::store_rows(db, "users", None) {
        if let (Some(id), Some(n)) = (text(&u, "userId"), text(&u, "displayName")) {
            names.insert(id, n);
        }
    }
    for r in &rows {
        if text(r, "type").as_deref() == Some("m.room.member") {
            if let (Some(who), Some(n)) = (
                text(r, "stateKey"),
                json(text(r, "content"))
                    .and_then(|c| c.get("displayname")?.as_str().map(str::to_string)),
            ) {
                names.entry(who).or_insert(n);
            }
        }
    }
    let name_of = |id: &str| names.get(id).cloned();

    // The conversations, and which person of each is the account.
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut other_of: HashMap<String, String> = HashMap::new();
    for s in super::store_rows(db, "room_summary", None) {
        let Some(room) = text(&s, "roomId") else {
            continue;
        };
        let direct = int(&s, "isDirect") == Some(1);
        let other = text(&s, "directUserId");
        if let Some(o) = &other {
            other_of.insert(room.clone(), o.clone());
        }
        let mut chat = Chat::new(
            room.clone(),
            if direct {
                ChatKind::Direct
            } else {
                ChatKind::Group
            },
            text(&s, "name")
                .or_else(|| text(&s, "displayName"))
                .or_else(|| other.as_deref().and_then(&name_of)),
        );
        chat.last_message = super::utc_millis(int(&s, "lastActivityTime"));
        at.insert(room, chats.len());
        chats.push(chat);
    }
    let mut owner: Option<String> = None;
    for r in &rows {
        if text(r, "type").as_deref() == Some("com.reddit.chat.type") {
            let room = text(r, "roomId").unwrap_or_default();
            let people = json(text(r, "content"))
                .and_then(|c| c.get("participants")?.as_array().cloned())
                .unwrap_or_default();
            let me = people
                .iter()
                .filter_map(Json::as_str)
                .find(|p| Some(*p) != other_of.get(&room).map(String::as_str));
            if owner.is_none() {
                owner = me.map(str::to_string);
            }
        }
    }

    // What each event says, the reactions to it and what removed it.
    let said: HashMap<String, String> = rows
        .iter()
        .filter(|r| text(r, "type").as_deref() == Some("m.room.message"))
        .filter_map(|r| {
            Some((
                text(r, "eventId")?,
                json(text(r, "content"))?.get("body")?.as_str()?.to_string(),
            ))
        })
        .collect();
    let mut reactions: HashMap<String, Vec<String>> = HashMap::new();
    let mut removed: HashMap<String, Option<i64>> = HashMap::new();
    for r in &rows {
        match text(r, "type").as_deref() {
            Some("m.reaction") => {
                let rel = json(text(r, "content")).and_then(|c| c.get("m.relates_to").cloned());
                if let (Some(rel), Some(sender)) = (rel, text(r, "sender")) {
                    if let (Some(target), Some(key)) = (
                        rel.get("event_id").and_then(Json::as_str),
                        rel.get("key").and_then(Json::as_str),
                    ) {
                        let by = if Some(&sender) == owner.as_ref() {
                            "me".to_string()
                        } else {
                            name_of(&sender).unwrap_or(sender)
                        };
                        reactions
                            .entry(target.to_string())
                            .or_default()
                            .push(format!("{key} {by}"));
                    }
                }
            }
            Some("m.room.redaction") => {
                if let Some(target) = text(r, "redacts") {
                    removed.insert(target, int(r, "originServerTs"));
                }
            }
            _ => {}
        }
    }

    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in rows.iter().enumerate() {
        if text(r, "type").as_deref() != Some("m.room.message") || int(r, "isEdit") == Some(1) {
            continue;
        }
        let (Some(room), Some(event)) = (text(r, "roomId"), text(r, "eventId")) else {
            continue;
        };
        if !at.contains_key(&room) {
            at.insert(room.clone(), chats.len());
            chats.push(Chat::new(room.clone(), ChatKind::Direct, None));
        }
        let sender = text(r, "sender");
        let from_me = sender.is_some() && sender == owner;
        let content = json(text(r, "content")).unwrap_or(Json::Null);
        let mut m = Message {
            chat: room,
            row: n as i64 + 1,
            id: Some(event.clone()),
            from_me,
            sender_name: sender.as_deref().filter(|_| !from_me).and_then(&name_of),
            sender: sender.filter(|_| !from_me),
            sent: super::utc_millis(int(r, "originServerTs")),
            kind: MessageKind::Text,
            text: content
                .get("body")
                .and_then(Json::as_str)
                .filter(|b| !b.is_empty())
                .map(|b| b.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: reactions.get(&event).map(|v| v.join("; ")),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if let Some(rel) = content.get("m.relates_to") {
            if rel.get("rel_type").and_then(Json::as_str) == Some("m.thread") {
                if let Some(parent) = rel.get("event_id").and_then(Json::as_str) {
                    m.quote = said.get(parent).cloned();
                }
            }
        }
        if content.get("msgtype").and_then(Json::as_str) == Some("m.image") {
            m.kind = MessageKind::Image;
            m.text = None;
            let info = content.get("info");
            m.attachment = Some(Attachment {
                url: content
                    .get("url")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                title: content
                    .get("body")
                    .and_then(Json::as_str)
                    .filter(|b| *b != "image")
                    .map(str::to_string),
                size: info.and_then(|i| i.get("size")?.as_f64()).map(|s| s as u64),
                ..Default::default()
            });
        }
        if let Some(when) = removed.get(&event) {
            m.kind = MessageKind::Deleted;
            m.receipts = super::utc_millis(*when).map(|t| format!("Removed {t} UTC"));
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    let contacts: Vec<Contact> = other_of
        .values()
        .map(|id| Contact {
            id: id.clone(),
            name: name_of(id),
            ..Default::default()
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(&name_of),
            id: owner,
            facts: Vec::new(),
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
