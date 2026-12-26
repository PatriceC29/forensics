//! TeleGuard on iOS (`ch.swisscows.messenger.teleguardapp`): the app group's
//! `Library/teleguard_database.db`, a plain SQLite store.
//!
//! - `contacts` (`serverId` the person's id, `alias`, `type` `PERSON` / `GROUP` / `STATIC`, `info` a JSON: a
//!   group's `members` and `admin`);
//! - `messages` (`chatId` the conversation -- a person's id, a group's --, `sender` and `receiver` -- **the
//!   owner is in every direct message, as one or the other** --, `content`, `createDate` milliseconds
//!   since 1970 UTC, `userTime` the sender's clock, `type` `TEXT` / `QUOTE` / `MEDIA` / `CALL` / `SERVICE`,
//!   `status`, `isEdited`, `metadata` a JSON: a quote's `quote`, `author`, `time`, `messageId`; a media's
//!   `mediaFiles[{id, name, mediaType}]`; a call's `callType`, `isSuccessfull`, `subtext` -- its length).
//!
//! **A picture is `Library/Caches/images/<id>.<ext>` of the application's data container** (and
//! `images/thumb/` its miniature), `<id>` being the media's own `id` in the message. A disappearing media
//! (`isContentExpired`) leaves nothing.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "teleguard";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is TeleGuard's store on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/library/teleguard_database.db")
}

/// The app group's folder (above `Library/`).
pub fn app_folder(path: &str) -> Option<&str> {
    path.rfind("/Library/").map(|i| &path[..i])
}

fn json(s: Option<String>) -> Option<Json> {
    serde_json::from_str(&s?).ok()
}

/// The conversations and messages of `db`; `files` are the files of `Library/Caches/images` (and `thumb/`)
/// of the data container, by their paths.
pub fn read(db: &Database, files: &[String]) -> Store {
    let rows = super::store_rows(db, "messages", None);
    let book = super::store_rows(db, "contacts", None);
    // The owner: the person every direct message has, as sender or receiver.
    let mut seen: HashMap<String, usize> = HashMap::new();
    for r in &rows {
        for col in ["sender", "receiver"] {
            if let Some(id) = text(r, col) {
                *seen.entry(id).or_default() += 1;
            }
        }
    }
    let owner = seen
        .into_iter()
        .max_by_key(|(id, n)| (*n, std::cmp::Reverse(id.clone())))
        .map(|(id, _)| id);
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for c in &book {
        let (Some(id), Some(kind)) = (text(c, "serverId"), text(c, "type")) else {
            continue;
        };
        let alias = text(c, "alias").filter(|a| !a.trim().is_empty());
        if let Some(a) = &alias {
            names.insert(id.clone(), a.clone());
        }
        match kind.as_str() {
            "PERSON" => contacts.push(Contact {
                id,
                name: alias,
                ..Default::default()
            }),
            "GROUP" => {
                let info = json(text(c, "info"));
                let admin = info
                    .as_ref()
                    .and_then(|i| i.get("admin")?.as_str().map(str::to_string));
                let members: Vec<String> = info
                    .as_ref()
                    .and_then(|i| i.get("members")?.as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|m| m.as_str().map(str::to_string))
                    .collect();
                let mut chat = Chat::new(id.clone(), ChatKind::Group, alias);
                chat.creator = admin.clone();
                chat.members = members
                    .into_iter()
                    .map(|m| Member {
                        admin: admin.as_deref() == Some(m.as_str()),
                        name: None,
                        active: true,
                        id: m,
                    })
                    .collect();
                at.insert(id, chats.len());
                chats.push(chat);
            }
            _ => {}
        }
    }
    for chat in &mut chats {
        for m in &mut chat.members {
            m.name = names.get(&m.id).cloned();
        }
    }
    let name_of = |id: &str| names.get(id).cloned();

    let said: HashMap<String, (bool, Option<String>)> = rows
        .iter()
        .filter_map(|r| {
            Some((
                text(r, "id")?,
                (
                    text(r, "sender").as_deref() == owner.as_deref(),
                    text(r, "content"),
                ),
            ))
        })
        .collect();
    let mut by_id: HashMap<String, &String> = HashMap::new();
    let mut thumbs: HashMap<String, &String> = HashMap::new();
    for f in files {
        let Some(name) = f.rsplit('/').next() else {
            continue;
        };
        let stem = name.rsplit_once('.').map_or(name, |(s, _)| s).to_string();
        if f.contains("/thumb/") {
            thumbs.insert(stem, f);
        } else {
            by_id.insert(stem, f);
        }
    }
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in rows.iter().enumerate() {
        let Some(chat) = text(r, "chatId") else {
            continue;
        };
        if !at.contains_key(&chat) {
            at.insert(chat.clone(), chats.len());
            chats.push(Chat::new(chat.clone(), ChatKind::Direct, name_of(&chat)));
        } else if chats[at[&chat]].name.is_none() && chats[at[&chat]].kind == ChatKind::Direct {
            chats[at[&chat]].name = name_of(&chat);
        }
        let sender = text(r, "sender");
        let from_me = sender.is_some() && sender == owner;
        let kind = text(r, "type").unwrap_or_default();
        let meta = json(text(r, "metadata")).unwrap_or(Json::Null);
        let mut m = Message {
            chat: chat.clone(),
            row: n as i64 + 1,
            id: text(r, "id"),
            from_me,
            sender_name: sender.as_deref().filter(|_| !from_me).and_then(&name_of),
            sender: sender.filter(|_| !from_me),
            sent: super::utc_millis(
                int(r, "userTime")
                    .filter(|t| *t > 0)
                    .or_else(|| int(r, "createDate")),
            ),
            kind: MessageKind::Text,
            text: text(r, "content").map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: (int(r, "isEdited") == Some(1)).then(|| "edited".to_string()),
            receipts: None,
            forwarded: None,
        };
        match kind.as_str() {
            "QUOTE" => {
                // The message quoted: the one the metadata names (its id), else the words it kept.
                let by = meta
                    .get("messageId")
                    .and_then(Json::as_str)
                    .and_then(|q| said.get(q));
                let (mine, words) = match by {
                    Some((mine, words)) => (*mine, words.clone()),
                    None => (
                        meta.get("author").and_then(Json::as_str) == owner.as_deref(),
                        meta.get("quote").and_then(Json::as_str).map(str::to_string),
                    ),
                };
                let who = if mine {
                    "me".to_string()
                } else {
                    at.get(&chat)
                        .and_then(|i| chats[*i].name.clone())
                        .unwrap_or_default()
                };
                m.quote = Some(format!("{who}: {}", words.unwrap_or_default()));
            }
            "MEDIA" => {
                let first = meta
                    .get("mediaFiles")
                    .and_then(Json::as_array)
                    .and_then(|a| a.first());
                if let Some(f) = first {
                    media += 1;
                    let id = f.get("id").and_then(Json::as_str).unwrap_or_default();
                    m.kind = match f.get("mediaType").and_then(Json::as_str) {
                        Some("VIDEO") => MessageKind::Video,
                        Some("AUDIO") => MessageKind::Audio,
                        Some("IMAGE") | None => MessageKind::Image,
                        Some(_) => MessageKind::Document,
                    };
                    let path = by_id.get(id).map(|p| (*p).clone());
                    let thumb = thumbs.get(id).map(|p| (*p).clone());
                    if path.is_some() || thumb.is_some() {
                        media_found += 1;
                    }
                    m.attachment = Some(Attachment {
                        path,
                        thumbnail: thumb,
                        title: f.get("name").and_then(Json::as_str).map(str::to_string),
                        duration_s: f
                            .get("duration")
                            .and_then(Json::as_f64)
                            .map(|d| d.max(0.0) as u64),
                        ..Default::default()
                    });
                }
            }
            "CALL" => {
                m.kind = MessageKind::Call;
                let video = meta.get("callType").and_then(Json::as_str) == Some("VIDEO");
                let how = meta
                    .get("subtext")
                    .and_then(Json::as_str)
                    .unwrap_or_default();
                let ok = meta.get("isSuccessfull").and_then(Json::as_bool);
                m.text = Some(format!(
                    "call: {}{}{}",
                    if video { "video" } else { "audio" },
                    if how.is_empty() {
                        String::new()
                    } else {
                        format!(", {how}")
                    },
                    if ok == Some(false) {
                        " (not answered)"
                    } else {
                        ""
                    }
                ));
            }
            "SERVICE" => m.kind = MessageKind::System,
            _ => {}
        }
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
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file in the cache"),
        });
    }
    contacts.retain(|c| Some(&c.id) != owner.as_ref());
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(&name_of),
            id: owner,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
