//! Google Chat on Android (`com.google.android.apps.dynamite`):
//! `…/databases/user_accounts/<account>/dynamite.db`, a plain SQLite store of the account's
//! conversations; the records are protobufs in blobs.
//!
//! - `Groups` (`group_id`, `type` 1 a space, 2 a direct conversation, `name`, `create_time`,
//!   `creator_id`, `primary_dm_partner_user_id`), `members` (`group_id`, `user_id`), `users`
//!   (`user_id`, `name`, `email`: the directory's bots included);
//! - `topic_messages`: a message -- `id`, `group_id`, `creator_id` (the string `tombstone` for a message
//!   deleted: its row stays, its words gone, `delete_time` says when), `create_time` and `edit_time` in
//!   microseconds since 1970 UTC, `text_body`, `message_type` (1 a message, 2 a notice of the space);
//! - `reactions` (protobuf: `1.1.1.1` the emoji, `1.1.2` how many, `1.1.3` 1 when **the owner** reacted);
//! - `quoted_message_metadata` (protobuf): `2` the **creation time of the message quoted**, `4.1` its
//!   author -- the application's own key of a message --, `5` the words it showed;
//! - `annotation` (protobuf): `1.1` the kind (13 a picture: `1.10.3` its name, `1.10.4` its type; 17 a
//!   call, joined through Google Meet: `1.16.6.1.1.2` the link, `1.16.6.3` when it ended).
//!
//! **A picture's file** is not in the store: the application keeps it in an opaque cache. The files the
//! owner saved or picked carry the name the message states, which is how they are linked -- by that name
//! only, and only when one file bears it.

use std::collections::HashMap;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::protobuf::{bytes_of, int_of, wire};
use crate::sqlite::rows::{int, text, text_of, Row};
use crate::sqlite::Database;

pub const APP: &str = "google_chat";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Google Chat's store: Android's `…/com.google.android.apps.dynamite/databases/
/// user_accounts/<address>/dynamite.db`, an iPhone's `…/Documents/user_accounts/<id>/dynamite.db`.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/user_accounts/") && lower.ends_with("/dynamite.db")
}

/// The application's folder: above `databases/` on Android, above `user_accounts/` on an iPhone.
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path)
        .map(|(folder, _)| folder)
        .or_else(|| path.rfind("/user_accounts/").map(|at| &path[..at]))
}

/// What the store's folder is named by (`user_accounts/<name>/dynamite.db`): the account's address on
/// Android, its id on an iPhone.
pub fn account_of(path: &str) -> Option<&str> {
    let (dir, _) = path.rsplit_once('/')?;
    let name = dir.rsplit('/').next()?;
    (name.contains('@') || (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit())))
        .then_some(name)
}

/// The value at `path` of a protobuf record: nested records by their field numbers.
fn nested<'a>(mut record: &'a [u8], path: &[u64]) -> Option<&'a [u8]> {
    for field in path {
        record = bytes_of(&wire(record)?, *field)?;
    }
    Some(record)
}

fn number_at(record: &[u8], path: &[u64]) -> Option<u64> {
    let (last, parents) = path.split_last()?;
    int_of(&wire(nested(record, parents)?)?, *last)
}

fn string_at(record: &[u8], path: &[u64]) -> Option<String> {
    let (last, parents) = path.split_last()?;
    let b = bytes_of(&wire(nested(record, parents)?)?, *last)?;
    String::from_utf8(b.to_vec()).ok().filter(|s| !s.is_empty())
}

fn blob(r: &Row, column: &str) -> Option<Vec<u8>> {
    match r.get(column)? {
        crate::sqlite::Value::Blob(b) if !b.is_empty() => Some(b.to_vec()),
        _ => None,
    }
}

fn micros(us: Option<i64>) -> Option<String> {
    super::utc_millis(us.filter(|t| *t > 0).map(|t| t / 1000))
}

/// The conversations and messages of `db`; `account` the address that names the store's folder. `files` are the files of the folders the owner saves or
/// picks pictures in (`Download`, `Pictures`, the photo picker's), by their paths.
pub fn read(db: &Database, account: Option<&str>, files: &[String]) -> Store {
    let users = super::store_rows(db, "users", Some("row_id"));
    let mut emails: HashMap<String, String> = HashMap::new();
    let mut names: HashMap<String, String> = HashMap::new();
    for u in &users {
        let Some(id) = text(u, "user_id") else {
            continue;
        };
        if let Some(n) = text(u, "name").filter(|n| !n.trim().is_empty()) {
            names.insert(id.clone(), n);
        }
        if let Some(e) = text(u, "email").filter(|e| !e.is_empty()) {
            emails.insert(id, e);
        }
    }
    let name_of = |id: &str| names.get(id).cloned();

    let members = super::store_rows(db, "members", Some("row_id"));
    let rows = super::store_rows(db, "topic_messages", Some("row_id"));
    // The account: the folder of the store is named by its address (Android) or its id (iPhone).
    let owner = account.and_then(|a| {
        emails
            .iter()
            .find(|(_, e)| e.eq_ignore_ascii_case(a))
            .map(|(id, _)| id.clone())
            .or_else(|| names.contains_key(a).then(|| a.to_string()))
            .or_else(|| {
                users
                    .iter()
                    .find_map(|u| text(u, "user_id").filter(|id| id == a))
            })
    });

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for g in super::store_rows(db, "Groups", Some("row_id")) {
        let Some(key) = text(&g, "group_id") else {
            continue;
        };
        let space = int(&g, "type") == Some(1);
        let partner = text(&g, "primary_dm_partner_user_id");
        let name = text(&g, "name")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| partner.as_deref().and_then(&name_of));
        let mut chat = Chat::new(
            key.clone(),
            if space {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name,
        );
        chat.created = micros(int(&g, "create_time"));
        chat.creator = text(&g, "creator_id").and_then(|c| name_of(&c).or(Some(c)));
        if space {
            chat.members = members
                .iter()
                .filter(|m| text(m, "group_id").as_deref() == Some(key.as_str()))
                .filter_map(|m| text(m, "user_id"))
                .map(|id| Member {
                    name: name_of(&id),
                    admin: text(&g, "creator_id").as_deref() == Some(id.as_str()),
                    active: true,
                    id,
                })
                .collect();
        }
        at.insert(key, chats.len());
        chats.push(chat);
    }

    // The message of a group created at a given microsecond, by whom: what a reply quotes.
    let by_time: HashMap<(String, i64), &Row> = rows
        .iter()
        .filter_map(|r| Some(((text(r, "group_id")?, int(r, "create_time")?), r)))
        .collect();
    let mut by_name: HashMap<String, Vec<&String>> = HashMap::new();
    for f in files {
        if let Some(n) = f.rsplit('/').next() {
            by_name.entry(n.to_string()).or_default().push(f);
        }
    }

    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(group)) = (int(r, "row_id"), text(r, "group_id")) else {
            continue;
        };
        if !at.contains_key(&group) {
            at.insert(group.clone(), chats.len());
            chats.push(Chat::new(group.clone(), ChatKind::Direct, None));
        }
        let creator = text(r, "creator_id").unwrap_or_default();
        let deleted = creator == "tombstone" || int(r, "is_tombstone") == Some(1);
        let from_me = owner.as_deref() == Some(creator.as_str());
        let mut m = Message {
            chat: group.clone(),
            row,
            id: text(r, "id"),
            from_me,
            sender_name: (!from_me && !deleted).then(|| name_of(&creator)).flatten(),
            sender: (!from_me && !deleted && !creator.is_empty()).then(|| creator.clone()),
            sent: micros(int(r, "create_time")),
            kind: MessageKind::Text,
            text: text_of(r.get("text_body"), MAX_TEXT),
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
        if deleted {
            m.kind = MessageKind::Deleted;
            m.receipts = micros(int(r, "delete_time")).map(|t| format!("Deleted {t} UTC"));
            messages.push(m);
            continue;
        }
        if let Some(t) = micros(int(r, "edit_time")) {
            m.edits = Some(format!("edited {t} UTC"));
        }
        if int(r, "message_type") == Some(2) {
            m.kind = MessageKind::System;
        }
        // The reaction: the emoji, who (the owner when the record says so).
        if let Some(rec) = blob(r, "reactions") {
            if let (Some(emoji), count) = (
                string_at(&rec, &[1, 1, 1, 1]),
                number_at(&rec, &[1, 1, 2]).unwrap_or(1),
            ) {
                let by = if number_at(&rec, &[1, 1, 3]) == Some(1) {
                    "me".to_string()
                } else if count > 1 {
                    format!("x{count}")
                } else {
                    chats[at[&group]].name.clone().unwrap_or_default()
                };
                m.reactions = Some(format!("{emoji} {by}").trim().to_string());
            }
        }
        // A reply: the quoted message is found by its creation time, else the words the record kept.
        if let Some(q) = blob(r, "quoted_message_metadata") {
            let key = number_at(&q, &[2]).and_then(|t| i64::try_from(t).ok());
            let quoted = key.and_then(|t| by_time.get(&(group.clone(), t)));
            let (mine, words) = match quoted {
                Some(qr) => (
                    owner.as_deref() == text(qr, "creator_id").as_deref(),
                    text_of(qr.get("text_body"), 200),
                ),
                None => (
                    owner.as_deref() == string_at(&q, &[4, 1]).as_deref(),
                    string_at(&q, &[5]),
                ),
            };
            let who = if mine {
                "me".to_string()
            } else {
                chats[at[&group]].name.clone().unwrap_or_default()
            };
            m.quote = Some(format!("{who}: {}", words.unwrap_or_default()));
        }
        if let Some(a) = blob(r, "annotation") {
            match number_at(&a, &[1, 1]) {
                // A picture.
                Some(13) => {
                    media += 1;
                    m.kind = MessageKind::Image;
                    let name = string_at(&a, &[1, 10, 3]);
                    let mime = string_at(&a, &[1, 10, 4]).unwrap_or_default();
                    if !mime.starts_with("image/") && !mime.is_empty() {
                        m.kind = MessageKind::Document;
                    }
                    let path = name
                        .as_deref()
                        .and_then(|n| by_name.get(n))
                        .filter(|v| v.len() == 1)
                        .map(|v| v[0].clone());
                    if path.is_some() {
                        media_found += 1;
                    }
                    m.attachment = Some(Attachment {
                        path,
                        title: name,
                        ..Default::default()
                    });
                }
                // A call joined through Google Meet: when it ended.
                Some(17) => {
                    m.kind = MessageKind::Call;
                    let ended = number_at(&a, &[1, 16, 6, 3, 1])
                        .and_then(|s| i64::try_from(s).ok())
                        .and_then(|s| super::utc_millis(s.checked_mul(1000)));
                    m.text = Some(match ended {
                        Some(t) => format!("call: Google Meet, ended {t} UTC"),
                        None => "call: Google Meet".into(),
                    });
                }
                _ => {}
            }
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
            value: format!("{media_found} of {media} with a file bearing its name"),
        });
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        facts.push(Fact {
            key: "recoveredDeleted".into(),
            value: format!("{deleted} (deleted: the words are gone, the row stays)"),
        });
    }
    // The people met in conversations (the directory's bots are not).
    let met: std::collections::HashSet<String> = members
        .iter()
        .filter_map(|m| text(m, "user_id"))
        .chain(rows.iter().filter_map(|r| text(r, "creator_id")))
        .collect();
    let mut contacts: Vec<Contact> = users
        .iter()
        .filter_map(|u| {
            let id = text(u, "user_id")?;
            (met.contains(&id) && Some(&id) != owner.as_ref()).then(|| Contact {
                name: names.get(&id).cloned(),
                phone: None,
                push_name: emails.get(&id).cloned(),
                id,
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(&name_of),
            id: owner
                .as_ref()
                .and_then(|o| emails.get(o).cloned().or(Some(o.clone()))),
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
