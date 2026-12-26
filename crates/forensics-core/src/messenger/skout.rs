//! Skout on Android (`com.skout.android`): `…/databases/skoutDatabase`, a plain SQLite store.
//!
//! - `skoutMessagesTable`: `messageID`, `timestamp` (milliseconds since 1970 UTC), `fromUserID`,
//!   `toUserID`, **`chatId` the other person's id** (so a message is sent when it is not from them),
//!   `type` (`NORMAL` words, `PICTURE`, `RICH` and `AUTOINTRO` the application's own notices), `message`,
//!   `pictureUrl` (the server's address of a picture; `message` then holds a `<skout type="img" src=…>`
//!   markup, not words);
//! - `skoutUsersTable`: `userId`, `userName`, `picUrl`.
//!
//! The account is not in the store: `shared_prefs/USERIDPREFS.xml` holds `USERID` and `username`.
//! **A picture's file is not found**: the application's image cache (`cache/.cache/c1/<32 hexadecimal
//! digits>`) is not named by any hash of the picture's address that was tried (MD5, SHA-1, SHA-256 of
//! the address, the name, the identifier), and a file is never linked by its date or size.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "skout";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Skout's message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/com.skout.android/databases/skoutdatabase")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The account's preferences file of the store at `path`.
pub fn preferences_path(path: &str) -> Option<String> {
    Some(format!(
        "{}/shared_prefs/USERIDPREFS.xml",
        app_folder(path)?
    ))
}

/// The account `(user id, user name)` the preferences file says.
pub fn owner_of(prefs: &str) -> (Option<String>, Option<String>) {
    (
        super::pref_value(prefs, "USERID"),
        super::pref_value(prefs, "username"),
    )
}

/// The conversations and messages of `db`; `owner` is the account ([`owner_of`]).
pub fn read(db: &Database, owner: (Option<String>, Option<String>)) -> Store {
    let user_rows = super::store_rows(db, "skoutUsersTable", Some("userId"));
    let names: HashMap<String, String> = user_rows
        .iter()
        .filter_map(|r| Some((text(r, "userId")?, text(r, "userName")?)))
        .collect();
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    for r in super::store_rows(db, "skoutMessagesTable", Some("messageID")) {
        let (Some(chat), Some(from)) = (text(&r, "chatId"), text(&r, "fromUserID")) else {
            continue;
        };
        if !at.contains_key(&chat) {
            at.insert(chat.clone(), chats.len());
            chats.push(Chat::new(
                chat.clone(),
                ChatKind::Direct,
                names.get(&chat).cloned(),
            ));
        }
        let from_me = from != chat;
        let kind = text(&r, "type").unwrap_or_default();
        let url = text(&r, "pictureUrl").filter(|u| !u.is_empty());
        let mut m = Message {
            chat: chat.clone(),
            row: int(&r, "messageID").unwrap_or_default(),
            id: text(&r, "messageID"),
            from_me,
            sender: (!from_me).then(|| chat.clone()),
            sender_name: (!from_me).then(|| names.get(&chat).cloned()).flatten(),
            sent: super::utc_millis(int(&r, "timestamp").filter(|t| *t > 0)),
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
        let words = text(&r, "message").map(|t| t.chars().take(MAX_TEXT).collect::<String>());
        if kind == "PICTURE" || url.is_some() {
            m.kind = MessageKind::Image;
            m.attachment = Some(Attachment {
                title: url
                    .as_deref()
                    .and_then(|u| u.rsplit('/').next())
                    .map(str::to_string),
                url,
                ..Default::default()
            });
        } else if kind == "AUTOINTRO" {
            m.kind = MessageKind::System;
            m.text = words;
        } else {
            m.text = words;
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
    let pictures = messages.iter().filter(|m| m.attachment.is_some()).count();
    let mut facts = Vec::new();
    if pictures > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("0 of {pictures} with a file the application names (addresses only)"),
        });
    }
    let (id, name) = owner;
    let mut contacts: Vec<Contact> = names
        .iter()
        .filter(|(id_, _)| Some(*id_) != id.as_ref())
        .map(|(id_, n)| Contact {
            id: id_.clone(),
            name: Some(n.clone()),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id,
            name,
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
