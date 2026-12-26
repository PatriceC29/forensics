//! Snapchat 10.x on Android (`com.snapchat.android`, 2020): `…/databases/main.db`, a plain SQLite store (its
//! write-ahead log beside it). The later `arroyo.db` has no message of that version.
//!
//! - `Feed`: a conversation, `key` `<user name>~<user name>` (the two people), `friendRowId` the other one
//!   in a one-to-one chat; `Friend` (`username`, `displayName`, `userId`);
//! - `Message`: `feedRowId`, `senderId` (a `Friend` row), `timestamp` in milliseconds, `type` `text`,
//!   `snap`, `media_v4`, **`content` a FlatBuffers table** -- for a text the words are the string its first
//!   field points at: read by the table's own offsets -- (the deprecated columns `media*` are empty).
//!
//! The account is the person every conversation has in its key. **A snap's picture and a media's file are
//! not here**: the message holds only encrypted references (a snap says how it was delivered), so a snap
//! is a message of no words, as the application's own screen shows it once seen.

use std::collections::HashMap;

use super::{Account, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, int, text};
use crate::sqlite::Database;

pub const APP: &str = super::snapchat::APP;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Snapchat's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/com.snapchat.android/databases/main.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// The first string a FlatBuffers table points at, by the table's own offsets (`None` for a table with
/// none, or one that is not valid): the root is a `u32` offset to the table, which begins with the signed
/// offset back to its vtable (`size`, `table size`, then one `u16` offset per field).
pub(crate) fn first_string(b: &[u8]) -> Option<String> {
    let table = usize::try_from(u32_at(b, 0)?).ok()?;
    let back = i64::from(u32_at(b, table)? as i32);
    let vtable = usize::try_from(i64::try_from(table).ok()?.checked_sub(back)?).ok()?;
    let size = usize::from(u16_at(b, vtable)?);
    if !(4..=4096).contains(&size) {
        return None;
    }
    for slot in (4..size).step_by(2) {
        let off = usize::from(u16_at(b, vtable + slot)?);
        if off == 0 {
            continue;
        }
        let pos = table.checked_add(off)?;
        let target = pos.checked_add(usize::try_from(u32_at(b, pos)?).ok()?)?;
        let Some(len) = u32_at(b, target).and_then(|l| usize::try_from(l).ok()) else {
            continue;
        };
        let end = target.checked_add(4)?.checked_add(len)?;
        // A string is followed by a zero byte.
        if len == 0 || b.get(end) != Some(&0) {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(&b[target + 4..end]) {
            return Some(s.to_string());
        }
    }
    None
}

/// The conversations and messages of `db`.
pub fn read(db: &Database) -> Store {
    let friends = super::store_rows(db, "Friend", Some("_id"));
    let mut by_row: HashMap<i64, (String, Option<String>, Option<String>)> = HashMap::new();
    for r in &friends {
        if let (Some(id), Some(user)) = (int(r, "_id"), text(r, "username")) {
            by_row.insert(
                id,
                (
                    user,
                    text(r, "displayName").filter(|n| !n.is_empty()),
                    text(r, "userId"),
                ),
            );
        }
    }
    let shown = |row: i64| -> Option<String> {
        by_row
            .get(&row)
            .map(|(user, name, _)| name.clone().unwrap_or_else(|| user.clone()))
    };
    let feeds = super::store_rows(db, "Feed", Some("_id"));
    // The account: the user name every conversation's key has.
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let keys: Vec<String> = feeds.iter().filter_map(|r| text(r, "key")).collect();
    for k in &keys {
        for part in k.split('~') {
            *seen.entry(part).or_default() += 1;
        }
    }
    let owner = seen
        .into_iter()
        .filter(|(_, n)| *n == keys.len() && !keys.is_empty())
        .map(|(u, _)| u.to_string())
        .min();
    let owner_row = owner.as_ref().and_then(|o| {
        by_row
            .iter()
            .find(|(_, (user, _, _))| user == o)
            .map(|(row, _)| *row)
    });

    let mut chats: Vec<Chat> = Vec::new();
    let mut chat_of: HashMap<i64, String> = HashMap::new();
    for r in &feeds {
        let (Some(id), Some(key)) = (int(r, "_id"), text(r, "key")) else {
            continue;
        };
        let kind = if int(r, "participantsSize").unwrap_or(2) > 2 {
            ChatKind::Group
        } else {
            ChatKind::Direct
        };
        let name = text(r, "specifiedName")
            .filter(|n| !n.is_empty())
            .or_else(|| int(r, "friendRowId").and_then(&shown));
        let mut chat = Chat::new(key.clone(), kind, name);
        chat.last_message =
            super::utc_millis(int(r, "lastInteractionTimestamp").filter(|t| *t > 0));
        chat_of.insert(id, key);
        chats.push(chat);
    }
    let mut messages: Vec<Message> = Vec::new();
    let mut unread = 0usize;
    for r in super::store_rows(db, "Message", Some("_id")) {
        let (Some(row), Some(chat)) = (
            int(&r, "_id"),
            int(&r, "feedRowId").and_then(|f| chat_of.get(&f)),
        ) else {
            continue;
        };
        let sender_row = int(&r, "senderId");
        let from_me = sender_row.is_some() && sender_row == owner_row;
        let kind = text(&r, "type").unwrap_or_default();
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: text(&r, "key"),
            from_me,
            sender: (!from_me)
                .then(|| sender_row.and_then(|s| by_row.get(&s).map(|(u, _, _)| u.clone())))
                .flatten(),
            sender_name: (!from_me).then(|| sender_row.and_then(&shown)).flatten(),
            sent: super::utc_millis(int(&r, "timestamp").filter(|t| *t > 0)),
            kind: MessageKind::Text,
            text: None,
            status: None,
            starred: int(&r, "preserved") == Some(1),
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        match kind.as_str() {
            "text" => {
                m.text = blob(&r, "content")
                    .and_then(first_string)
                    .map(|t| t.chars().take(MAX_TEXT).collect());
                if m.text.is_none() {
                    unread += 1;
                }
            }
            "snap" => {
                m.kind = MessageKind::Image;
                m.text = Some(format!(
                    "snap{}",
                    text(&r, "snapServerStatus")
                        .map_or(String::new(), |s| format!(": {}", s.to_lowercase()))
                ));
            }
            "media_v4" => m.kind = MessageKind::Image,
            _ => {
                m.kind = MessageKind::Other(0);
                m.text = Some(format!("[{kind}]"));
            }
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(c) = chats.iter_mut().find(|c| c.key == m.chat) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }
    let mut facts = Vec::new();
    if unread > 0 {
        facts.push(Fact {
            key: "unreadable".into(),
            value: format!("{unread} texts of a layout this reader does not follow"),
        });
    }
    let (id, name) =
        owner_row
            .and_then(|row| by_row.get(&row))
            .map_or((None, None), |(user, display, id)| {
                (
                    id.clone().or_else(|| Some(user.clone())),
                    display.clone().or_else(|| Some(user.clone())),
                )
            });
    let mut contacts: Vec<Contact> = by_row
        .iter()
        .filter(|(row, _)| Some(**row) != owner_row)
        .map(|(_, (user, display, uid))| Contact {
            id: uid.clone().unwrap_or_else(|| user.clone()),
            name: display.clone(),
            push_name: Some(user.clone()),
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
