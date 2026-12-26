//! Venmo on Android (`com.venmo`): `…/databases/venmo.sqlite`, a plain SQLite **cache of the feed** (what
//! the screen showed, not the account's whole history: a payment made **privately** by the person, and
//! the comments of others on it, are not there).
//!
//! - `marvin_stories`: one story per payment or request, `story_blob` its JSON -- `actor` (who made it),
//!   `action` (`pay`, `charge` a request for money), `amount` (dollars, as text), `note`, `status`,
//!   `date_created` (UTC, no zone), `target.user` (the other person) -- and `story_audience`;
//! - `comments`: `comment_story_owner` the story's identifier, `comment_message`, `created_time` (an ISO
//!   date, UTC), `comment_user_blob` (JSON: who wrote it);
//! - `table_person`: the people (`fullname`, `username`, `phones_list`, `emails_list`).
//!
//! The account is not in the store: `shared_prefs/Venmo.xml` holds `username`, `full_name`,
//! `user_email`. **A conversation is the other person of a payment**; a payment is a message in it, the
//! comments follow.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "venmo";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Venmo's feed cache on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/com.venmo/databases/venmo.sqlite")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The account's preferences file of the store at `path`.
pub fn preferences_path(path: &str) -> Option<String> {
    Some(format!("{}/shared_prefs/Venmo.xml", app_folder(path)?))
}

/// The account `(user name, full name, e-mail address)` the preferences file says.
pub fn owner_of(prefs: &str) -> (Option<String>, Option<String>, Option<String>) {
    let value = |name: &str| super::pref_value(prefs, name);
    (value("username"), value("full_name"), value("user_email"))
}

/// `2020-02-14T01:49:46.000Z` or `…T01:50:48.276000` as `2020-02-14 01:49:46` (UTC).
fn utc_of(iso: &str) -> Option<String> {
    let head = iso.get(..19)?;
    let b = head.as_bytes();
    (b[4] == b'-' && b[10] == b'T' && b[13] == b':').then(|| head.replacen('T', " ", 1))
}

fn json_of(cell: Option<String>) -> Option<Json> {
    serde_json::from_str(&cell?).ok()
}

/// The name a person goes by: the display name, else the user name.
fn shown(user: &Json) -> Option<String> {
    let s = |k: &str| {
        user.get(k)?
            .as_str()
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    s("display_name").or_else(|| s("username"))
}

/// The conversations and messages of `db`; `owner` is the account ([`owner_of`]).
pub fn read(db: &Database, owner: (Option<String>, Option<String>, Option<String>)) -> Store {
    let (me, full_name, email) = owner;
    let is_me = |u: &Json| {
        me.as_deref().is_some_and(|m| {
            u.get("username")
                .and_then(Json::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case(m))
        })
    };
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    // The other person of each story, for its comments.
    let mut story_chat: HashMap<String, String> = HashMap::new();
    let mut chat_of = |u: &Json, chats: &mut Vec<Chat>| -> Option<String> {
        let key = u
            .get("username")
            .and_then(Json::as_str)
            .or_else(|| u.get("id").and_then(Json::as_str))?
            .to_string();
        if !at.contains_key(&key) {
            at.insert(key.clone(), chats.len());
            chats.push(Chat::new(key.clone(), ChatKind::Direct, shown(u)));
        }
        Some(key)
    };
    for r in super::store_rows(db, "marvin_stories", Some("_id")) {
        let (Some(row), Some(story)) = (int(&r, "_id"), json_of(text(&r, "story_blob"))) else {
            continue;
        };
        let actor = story.get("actor").unwrap_or(&Json::Null);
        let target = story
            .pointer("/target/user")
            .filter(|t| t.is_object())
            .unwrap_or(&Json::Null);
        let from_me = is_me(actor);
        // The other person: the target of what the account made, the actor of the rest.
        let other = if from_me { target } else { actor };
        let Some(chat) = chat_of(other, &mut chats) else {
            continue;
        };
        if let Some(id) = text(&r, "story_id") {
            story_chat.insert(id, chat.clone());
        }
        let amount = story
            .get("amount")
            .and_then(Json::as_str)
            .and_then(|a| a.parse::<f64>().ok())
            .map(|a| format!("${a:.2}"));
        let action = story.get("action").and_then(Json::as_str).unwrap_or("");
        let verb = match (action, from_me) {
            ("pay", true) => "paid",
            ("pay", false) => "received payment",
            ("charge", true) => "requested",
            ("charge", false) => "was asked for",
            _ => "payment",
        };
        let mut line = verb.to_string();
        if let Some(a) = amount {
            line.push(' ');
            line.push_str(&a);
        }
        let mut notes = Vec::new();
        for k in ["status"] {
            if let Some(v) = story.get(k).and_then(Json::as_str) {
                notes.push(v.to_string());
            }
        }
        if let Some(a) = text(&r, "story_audience").filter(|a| !a.is_empty()) {
            notes.push(a);
        }
        if !notes.is_empty() {
            line.push_str(&format!(" ({})", notes.join(", ")));
        }
        if let Some(n) = story
            .get("note")
            .and_then(Json::as_str)
            .filter(|n| !n.is_empty())
        {
            line.push('\n');
            line.push_str(n);
        }
        messages.push(Message {
            chat: chat.clone(),
            row,
            id: text(&r, "story_id"),
            from_me,
            sender: (!from_me).then(|| chat.clone()),
            sender_name: (!from_me).then(|| shown(actor)).flatten(),
            sent: story
                .get("date_created")
                .and_then(Json::as_str)
                .and_then(utc_of),
            kind: MessageKind::Text,
            text: Some(line.chars().take(MAX_TEXT).collect()),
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
    for r in super::store_rows(db, "comments", Some("_id")) {
        let Some(row) = int(&r, "_id") else { continue };
        let Some(chat) = text(&r, "comment_story_owner").and_then(|s| story_chat.get(&s).cloned())
        else {
            continue;
        };
        let author = json_of(text(&r, "comment_user_blob")).unwrap_or(Json::Null);
        let from_me = is_me(&author);
        messages.push(Message {
            chat: chat.clone(),
            row: row + 1_000_000,
            id: text(&r, "comment_id"),
            from_me,
            sender: (!from_me).then(|| chat.clone()),
            sender_name: (!from_me).then(|| shown(&author)).flatten(),
            sent: text(&r, "created_time").as_deref().and_then(utc_of),
            kind: MessageKind::Text,
            text: text(&r, "comment_message")
                .map(|t| t.trim().chars().take(MAX_TEXT).collect::<String>())
                .filter(|t| !t.is_empty()),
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
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(&i) = at.get(&m.chat) {
            if m.sent > chats[i].last_message {
                chats[i].last_message = m.sent.clone();
            }
        }
    }
    let mut facts = Vec::new();
    if let Some(e) = email {
        facts.push(Fact {
            key: "email".into(),
            value: e,
        });
    }
    let mut contacts: Vec<Contact> = super::store_rows(db, "table_person", Some("_id"))
        .iter()
        .filter_map(|r| {
            let name = text(r, "fullname").filter(|n| !n.is_empty());
            let username = text(r, "username").filter(|n| !n.is_empty());
            let phone = text(r, "phones_list").filter(|n| !n.is_empty());
            let id = username.clone().or_else(|| phone.clone())?;
            Some(Contact {
                id,
                name,
                push_name: username,
                phone,
                address_book: int(r, "address_book_id").is_some_and(|a| a > 0),
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: me,
            name: full_name,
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
