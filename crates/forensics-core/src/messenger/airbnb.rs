//! Airbnb on iOS (`com.airbnb.app`): the messages between a guest and a host.
//!
//! The application keeps one store per account and role in its container's
//! `Library/Application Support/`: `user_<account>_messaging_core.sqlite3` (as
//! a host) and `user_<account>_guest_messaging_core.sqlite3` (as a guest).
//! The column names carry their table's name (`messages__thread_id`):
//!
//! - `messages`: one message (`messages__created_at`, `messages__user_id`,
//!   `messages__type`, `messages__content` a JSON text, `messages__trasnlated_content`
//!   the translation -- the application's own spelling);
//! - `users`: who wrote (`users__user_id`, `users__display_name`);
//! - `threads`: a conversation (`threads__id`).
//!
//! A `text` message keeps its words in `body`, a `multipart` one in the first of
//! its `sub_messages`. The account is the number in the file's name.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Chat, ChatKind, Member, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "airbnb";

/// Whether `path` is one of the application's messaging stores.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    // The bundle's folder in a backup, a UUID's in a full extraction: the
    // store is in the container's `Library/Application Support/`.
    (lower.contains("/com.airbnb.app/") || lower.contains("/containers/data/application/"))
        && lower.contains("/library/application support/")
        && account_of(&lower).is_some()
}

/// The account (the number in `user_<n>[_guest]_messaging_core.sqlite3`) and
/// whether it is the guest's store.
pub fn account_of(path: &str) -> Option<(String, bool)> {
    let name = path.rsplit(['/', '\\']).next()?.to_lowercase();
    let rest = name.strip_prefix("user_")?;
    let (id, tail) = rest.split_once('_')?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match tail {
        "messaging_core.sqlite3" => Some((id.to_string(), false)),
        "guest_messaging_core.sqlite3" => Some((id.to_string(), true)),
        _ => None,
    }
}

/// A time the store writes in seconds or in milliseconds: told by its size
/// (a millisecond count passes 1e11 in 1973).
fn when(v: Option<i64>) -> Option<String> {
    let t = v.filter(|t| *t > 0)?;
    if t >= 100_000_000_000 {
        super::utc_millis(Some(t))
    } else {
        super::utc_millis(t.checked_mul(1000))
    }
}

/// The words of a message's JSON `content`.
fn words(kind: &str, content: Option<&str>) -> Option<String> {
    let j: Json = serde_json::from_str(content?).ok()?;
    let body = match kind {
        "multipart" => j.pointer("/sub_messages/0/content/body"),
        _ => j.get("body"),
    }?;
    body.as_str().map(str::to_string).filter(|s| !s.is_empty())
}

/// The conversations and messages of the store `path` names.
pub fn read(db: &Database, path: &str) -> Store {
    let (account, guest) = account_of(path).unzip();
    let mut store = Store {
        account: Account {
            app: APP,
            id: account.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    if let Some(guest) = guest {
        store.account.facts.push(super::Fact {
            key: "role".into(),
            value: if guest { "guest" } else { "host" }.into(),
        });
    }
    let mut names: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "users", None) {
        if let (Some(id), Some(name)) = (
            text(&r, "users__user_id"),
            text(&r, "users__display_name").filter(|n| !n.is_empty()),
        ) {
            names.insert(id, name);
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for (i, r) in super::store_rows(db, "messages", None)
        .into_iter()
        .enumerate()
    {
        let Some(thread) = text(&r, "messages__thread_id") else {
            continue;
        };
        let sender = text(&r, "messages__user_id");
        let from_me = sender.is_some() && sender == account;
        let kind = text(&r, "messages__type").unwrap_or_default();
        let sent = when(int(&r, "messages__created_at"));
        let idx = *at.entry(thread.clone()).or_insert_with(|| {
            chats.push(Chat::new(thread.clone(), ChatKind::Direct, None));
            chats.len() - 1
        });
        let chat = &mut chats[idx];
        if let Some(s) = sender.as_ref().filter(|_| !from_me) {
            if !chat.members.iter().any(|m| &m.id == s) {
                chat.members.push(Member {
                    id: s.clone(),
                    name: names.get(s).cloned(),
                    active: true,
                    ..Default::default()
                });
            }
        }
        if sent > chat.last_message {
            chat.last_message = sent.clone();
        }
        let mut original = words(&kind, text(&r, "messages__content").as_deref());
        // The application's own translation, when it has one, follows the words.
        if let Some(t) = words(&kind, text(&r, "messages__trasnlated_content").as_deref()) {
            if original.as_deref() != Some(t.as_str()) {
                original = Some(match original {
                    Some(o) => format!("{o}\n[{t}]"),
                    None => format!("[{t}]"),
                });
            }
        }
        store.messages.push(Message {
            chat: thread,
            row: i as i64 + 1,
            id: text(&r, "messages__id"),
            from_me,
            sender_name: sender.as_ref().and_then(|s| names.get(s).cloned()),
            sender,
            sent,
            kind: if original.is_some() {
                MessageKind::Text
            } else {
                MessageKind::Other(0)
            },
            text: original,
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }
    // A conversation is named by the person it is with.
    for c in &mut chats {
        c.name = c.members.first().and_then(|m| m.name.clone());
    }
    store.chats = chats;
    store
}

#[cfg(test)]
mod tests;
