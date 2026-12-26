//! imo on Android (`com.imo.android.imoim`, `com.imo.android.imous`...): `…/databases/imofriends.db`, a
//! plain SQLite store, and `accountdb.db` beside it (the account).
//!
//! - `messages`: `buid` the conversation (the other person's id), **`message_type` 1 received, 0 sent** (`message_state` 3 is a sent one's too),
//!   `view_type` 0 words and notices, 1 a photo, **`timestamp` nanoseconds since 1970 UTC**,
//!   `last_message` the words (`is now on imo!` for `imdata` `{"type":"just_joined"}`; for a photo the
//!   application's own label, `sent photo`, whichever way it went), `imdata` a JSON (`msg_id`; for a
//!   photo `local_path` -- the application's own copy, `/data/user/0/<package>/cache/IMG_R_….webp` --,
//!   `original_path` -- where the file was on the phone it came from --, `objects[].filename`);
//! - `calls_only` (`chat_type` `incoming_video_call`, `outgoing_audio_call`..., `call_type` `audio` /
//!   `video`, `buid`, `timestamp`): **no duration**;
//! - `friends` (`buid`, `name`, `display`, `_alias_sl`), `accountdb.db`'s `account` (`uid`, `name`).
//!
//! A photo's file is the path the store names, when it is in the extraction (`local_path` first).

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub use super::imo::APP;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is imo's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.contains("/com.imo.android.") && lower.ends_with("/databases/imofriends.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The conversations and messages of `db`; `account` is `accountdb.db`.
pub fn read(db: &Database, account: Option<&Database>) -> Store {
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    for r in super::store_rows(db, "friends", Some("_id")) {
        let Some(id) = text(&r, "buid") else { continue };
        let name = ["name", "display", "_alias_sl"]
            .iter()
            .find_map(|c| text(&r, c).filter(|n| !n.is_empty()));
        if let Some(n) = &name {
            names.insert(id.clone(), n.clone());
        }
        contacts.push(Contact {
            id,
            name,
            ..Default::default()
        });
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut chat_of = |buid: &str, chats: &mut Vec<Chat>| {
        if !at.contains_key(buid) {
            at.insert(buid.to_string(), chats.len());
            chats.push(Chat::new(
                buid.to_string(),
                ChatKind::Direct,
                names.get(buid).cloned(),
            ));
        }
    };
    let blank = |chat: &str, row: i64, from_me: bool, ns: Option<i64>| Message {
        chat: chat.to_string(),
        row,
        id: None,
        from_me,
        sender: (!from_me).then(|| chat.to_string()),
        sender_name: (!from_me).then(|| names.get(chat).cloned()).flatten(),
        sent: super::utc_millis(ns.map(|n| n / 1_000_000).filter(|t| *t > 0)),
        kind: MessageKind::Text,
        text: None,
        status: None,
        starred: false,
        event: None,
        attachment: None,
        quote: None,
        reactions: None,
        edits: None,
        receipts: None,
        forwarded: None,
    };
    let mut messages: Vec<Message> = Vec::new();
    for r in super::store_rows(db, "messages", Some("_id")) {
        let (Some(row), Some(buid)) = (int(&r, "_id"), text(&r, "buid")) else {
            continue;
        };
        chat_of(&buid, &mut chats);
        let from_me = int(&r, "message_type") == Some(0);
        let data: Json = text(&r, "imdata")
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or(Json::Null);
        let words = text(&r, "last_message").filter(|t| !t.is_empty());
        let mut m = blank(&buid, row, from_me, int(&r, "timestamp"));
        m.id = data
            .get("msg_id")
            .and_then(Json::as_str)
            .map(str::to_string);
        if int(&r, "view_type") == Some(1) {
            m.kind = MessageKind::Image;
            let s = |k: &str| data.get(k).and_then(Json::as_str).filter(|v| !v.is_empty());
            m.attachment = Some(Attachment {
                path: s("local_path")
                    .or_else(|| s("original_path"))
                    .map(str::to_string),
                title: data
                    .pointer("/objects/0/filename")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                ..Default::default()
            });
        } else if data.get("type").and_then(Json::as_str) == Some("just_joined") {
            m.kind = MessageKind::System;
            m.text = words;
        } else {
            m.text = words.map(|t| t.chars().take(MAX_TEXT).collect());
        }
        messages.push(m);
    }
    for r in super::store_rows(db, "calls_only", Some("_id")) {
        let (Some(row), Some(buid)) = (int(&r, "_id"), text(&r, "buid")) else {
            continue;
        };
        chat_of(&buid, &mut chats);
        let kind = text(&r, "chat_type").unwrap_or_default();
        let from_me = kind.starts_with("outgoing");
        let mut m = blank(&buid, row + 1_000_000, from_me, int(&r, "timestamp"));
        m.kind = MessageKind::Call;
        m.text = Some(format!(
            "call: {}, {}",
            text(&r, "call_type").unwrap_or_else(|| "voice".into()),
            if from_me { "outgoing" } else { "incoming" }
        ));
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(&i) = at.get(&m.chat) {
            if m.sent > chats[i].last_message {
                chats[i].last_message = m.sent.clone();
            }
        }
    }
    let owner = account.and_then(|a| {
        let r = super::store_rows(a, "account", Some("_id"))
            .into_iter()
            .next()?;
        Some((text(&r, "uid")?, text(&r, "name")))
    });
    let (id, name) = owner.map_or((None, None), |(i, n)| (Some(i), n));
    contacts.retain(|c| Some(&c.id) != id.as_ref());
    Store {
        account: Account {
            app: APP,
            id,
            name,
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
