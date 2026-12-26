//! X (Twitter) on iOS (`com.atebits.Tweetie2`): the direct messages the app keeps in its app
//! group, `…/com.atebits.tweetie.databases/v1/<user id>/<user id>-dmv2.db` -- a plain SQLite file
//! whose newest rows live in its write-ahead log (the main file can be one page).
//!
//! - `dm_conversation` (`conversation_id`: `<id>:<id>` for two people, a number for a group;
//!   `custom_title`, `muted`, `deleted`, `pinned`, `draft`, `last_read_sequence_number` and
//!   `last_recipient_read_sequence_number`: how far each side has read);
//! - `dm_entry`: an event of a conversation (`entry_type` `message`, or a notice), `timestamp`
//!   in milliseconds, `sender_id`, `message_status`, `has_attachment`, `contents` (CBOR: the
//!   class name, then a map with the exact `text`) and `plain_text` -- **lower-cased** for
//!   searching, so the text shown is the one in `contents`;
//! - `dm_user` (`contents`: CBOR with the user's `screenName`, `name`, `createdAt`),
//!   `dm_group_participant`, `dm_raw_message_events` (events not yet decrypted and processed).
//!
//! The owner is the user the folder and the file are named after.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{blob, int, text, Row};
use crate::sqlite::Database;

mod cbor;

pub const APP: &str = "twitter";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// URLs looked for in one message's contents.
const MAX_URLS: usize = 16;

/// Whether `path` is the direct-message store of X on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("-dmv2.db") && lower.contains("/com.atebits.tweetie.databases/")
}

/// The user id a store is named after (`<id>-dmv2.db`).
pub fn user_of(path: &str) -> Option<&str> {
    let name = path.rsplit(['/', '\\']).next()?;
    let id = name.strip_suffix("-dmv2.db")?;
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())).then_some(id)
}

fn when(ms: Option<i64>) -> Option<String> {
    super::utc_millis(ms)
}

/// The values of a decoded `contents` column: the class name, then the map.
fn body_of(r: &Row) -> Option<Json> {
    let v = cbor::decode(blob(r, "contents")?)?;
    match v {
        Json::Array(mut a) if a.len() >= 2 => Some(a.swap_remove(1)),
        other => Some(other),
    }
}

/// The URLs a decoded value holds, in order.
fn urls_of(v: &Json, out: &mut Vec<String>) {
    if out.len() >= MAX_URLS {
        return;
    }
    match v {
        Json::String(s) if s.starts_with("http://") || s.starts_with("https://") => {
            out.push(s.clone())
        }
        Json::Array(a) => a.iter().for_each(|x| urls_of(x, out)),
        Json::Object(m) => m.values().for_each(|x| urls_of(x, out)),
        _ => {}
    }
}

fn kind_of(url: &str) -> MessageKind {
    let path = url.split(['?', '#']).next().unwrap_or(url).to_lowercase();
    if path.ends_with(".mp4") || path.ends_with(".mov") || path.contains("/vid/") {
        MessageKind::Video
    } else if path.ends_with(".gif") {
        MessageKind::Gif
    } else if [".jpg", ".jpeg", ".png", ".webp"]
        .iter()
        .any(|e| path.ends_with(e))
        || path.contains("/dm/")
    {
        MessageKind::Image
    } else {
        MessageKind::Document
    }
}

/// The conversations and messages of `db`, `owner` being the user id the store is named after.
pub fn read(db: &Database, owner: Option<&str>) -> Store {
    // The people: id -> (screen name, name, creation date).
    struct Person {
        screen: Option<String>,
        name: Option<String>,
        created: Option<String>,
        protected: bool,
    }
    let mut people: HashMap<String, Person> = HashMap::new();
    for r in super::store_rows(db, "dm_user", Some("id")) {
        let Some(id) = text(&r, "id") else { continue };
        let user = body_of(&r)
            .and_then(|b| b.get("user").cloned())
            .unwrap_or_default();
        let s = |k: &str| user.get(k).and_then(Json::as_str).map(String::from);
        people.insert(
            id,
            Person {
                screen: s("screenName"),
                name: s("name"),
                created: s("createdAt"),
                protected: user.get("isProtected").and_then(Json::as_bool) == Some(true),
            },
        );
    }
    let name_of = |id: &str| {
        people
            .get(id)
            .and_then(|p| p.name.clone().or_else(|| p.screen.clone()))
            .unwrap_or_else(|| id.to_string())
    };
    let shown = |id: &str| match people.get(id) {
        Some(Person {
            name: Some(n),
            screen: Some(s),
            ..
        }) => format!("{n} (@{s})"),
        _ => name_of(id),
    };

    // The conversations.
    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut read_to: HashMap<String, (i64, i64)> = HashMap::new();
    let mut participants: HashMap<String, Vec<Member>> = HashMap::new();
    for r in super::store_rows(db, "dm_group_participant", None) {
        let (Some(c), Some(u)) = (text(&r, "conversation_id"), text(&r, "user_id")) else {
            continue;
        };
        participants.entry(c).or_default().push(Member {
            name: people.get(&u).and_then(|p| p.name.clone()),
            admin: int(&r, "is_admin").is_some_and(|a| a != 0),
            active: int(&r, "is_current_member") != Some(0),
            id: u,
        });
    }
    for r in super::store_rows(db, "dm_conversation", None) {
        let Some(id) = text(&r, "conversation_id") else {
            continue;
        };
        // `<a>:<b>`: two people; the other one is the name.
        let two: Vec<&str> = id.split(':').collect();
        let direct = two.len() == 2 && two.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()));
        let (kind, name) = if direct {
            let other = two.iter().find(|p| Some(**p) != owner).unwrap_or(&two[0]);
            (ChatKind::Direct, Some(shown(other)))
        } else {
            (
                ChatKind::Group,
                text(&r, "custom_title").filter(|t| !t.is_empty()),
            )
        };
        let mut chat = Chat::new(id.clone(), kind, name);
        chat.removed = int(&r, "deleted").is_some_and(|d| d != 0);
        chat.members = participants.remove(&id).unwrap_or_default();
        read_to.insert(
            id.clone(),
            (
                int(&r, "last_read_sequence_number").unwrap_or(0),
                int(&r, "last_recipient_read_sequence_number").unwrap_or(0),
            ),
        );
        by_key.insert(id, chats.len());
        chats.push(chat);
    }

    // The events.
    let mut rows = super::store_rows(db, "dm_entry", None);
    rows.sort_by_key(|r| (int(r, "timestamp"), int(r, "sequence_number")));
    let mut messages: Vec<Message> = Vec::new();
    let (mut with_attachment, mut with_url) = (0usize, 0usize);
    for (i, r) in rows.iter().enumerate() {
        let Some(chat) = text(r, "conversation_id") else {
            continue;
        };
        let sender = text(r, "sender_id");
        let from_me = sender.is_some() && sender.as_deref() == owner;
        let entry_type = text(r, "entry_type").unwrap_or_default();
        let body = body_of(r);
        let words = body
            .as_ref()
            .and_then(|b| b.get("text"))
            .and_then(Json::as_str)
            .map(|t| t.chars().take(MAX_TEXT).collect::<String>())
            // `plain_text` is lower-cased: the last resort.
            .or_else(|| text(r, "plain_text").filter(|t| !t.is_empty()));
        let mut urls = Vec::new();
        if let Some(b) = &body {
            urls_of(b, &mut urls);
        }
        let attached = int(r, "has_attachment").is_some_and(|a| a != 0);
        let seq = int(r, "sequence_number").unwrap_or(0);
        let mut m = Message {
            chat: chat.clone(),
            row: i as i64 + 1,
            id: text(r, "entry_id"),
            from_me,
            sender: (!from_me).then(|| sender.clone()).flatten(),
            sender_name: (!from_me)
                .then(|| sender.as_deref().map(&name_of))
                .flatten()
                .filter(|n| Some(n) != sender.as_ref()),
            sent: when(int(r, "timestamp")),
            kind: MessageKind::Text,
            text: words,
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
        if entry_type != "message" {
            // A notice of the conversation (a name change, someone joined...): its type says.
            m.kind = MessageKind::System;
            m.text = Some(match m.text.take() {
                Some(t) => format!("{entry_type}: {t}"),
                None => entry_type,
            });
        } else if attached || !urls.is_empty() {
            with_attachment += 1;
            if let Some(url) = urls.first() {
                with_url += 1;
                m.kind = kind_of(url);
                m.attachment = Some(Attachment {
                    url: Some(url.clone()),
                    ..Default::default()
                });
            } else {
                // The store says there is a file and names none: kept, said.
                m.kind = MessageKind::Document;
                m.attachment = Some(Attachment::default());
            }
        }
        // How far the other side has read: only for what the owner sent.
        if from_me && seq > 0 {
            if let Some(&(_, theirs)) = read_to.get(&chat) {
                if seq <= theirs {
                    let other = chat
                        .split(':')
                        .find(|p| Some(*p) != owner)
                        .map(&name_of)
                        .unwrap_or_default();
                    m.receipts = Some(format!("{other}: Read"));
                }
            }
        }
        messages.push(m);
    }
    for m in &messages {
        if let Some(c) = by_key.get(&m.chat).map(|c| &mut chats[*c]) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }
    // What the owner has not read: events of the others past the read mark.
    for r in &rows {
        let (Some(c), Some(seq)) = (text(r, "conversation_id"), int(r, "sequence_number")) else {
            continue;
        };
        let theirs = text(r, "sender_id").as_deref() != owner;
        if let (true, Some(&(mine, _)), Some(&at)) = (theirs, read_to.get(&c), by_key.get(&c)) {
            if seq > mine {
                chats[at].unread += 1;
            }
        }
    }

    let own = owner.and_then(|o| people.get(o));
    let mut facts = Vec::new();
    let mut fact = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            facts.push(Fact {
                key: k.into(),
                value: v,
            });
        }
    };
    fact("userId", owner.map(String::from));
    fact("username", own.and_then(|p| p.screen.clone()));
    fact("created", own.and_then(|p| p.created.clone()));
    if own.is_some_and(|p| p.protected) {
        fact("protected", Some("yes".into()));
    }
    // The media balance: messages the store says carry a file, and those whose URL it keeps.
    if with_attachment > 0 {
        fact(
            "attachments",
            Some(format!(
                "{with_attachment} messages with a file, {with_url} with its address"
            )),
        );
    }
    // Events the app has not yet decrypted and processed: said, never dropped silently.
    let raw = super::store_rows(db, "dm_raw_message_events", None).len();
    if raw > 0 {
        fact("unprocessedEvents", Some(raw.to_string()));
    }
    let contacts = people
        .iter()
        .map(|(id, p)| Contact {
            id: id.clone(),
            name: p.name.clone(),
            push_name: p.screen.clone(),
            address_book: false,
            ..Default::default()
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            id: owner.map(String::from),
            name: own.and_then(|p| p.name.clone()),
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
