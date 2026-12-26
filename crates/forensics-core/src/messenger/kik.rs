//! Kik on iOS (`com.kik.chat`): `…/AppGroup/<uuid>/cores/private/<hash>/kik.sqlite`, a Core Data
//! store, beside the folders the application keeps its files in:
//! `content_manager/data_cache/<uuid>` (the picture itself), `content_manager/metadata_cache/` and
//! `attachments/<uuid>` (what the message said of it), `profpix/` (the people's pictures).
//!
//! - `ZKIKMESSAGE`: `Z_PK` (an `INTEGER PRIMARY KEY`, stored NULL: read as the rowid), `ZTYPE`
//!   (1 received, 2 sent, 5 a notice of the application), `ZBODY`, `ZTIMESTAMP` (the sender's
//!   clock, seconds since 2001-01-01 UTC), `ZRECEIVEDTIMESTAMP`, `ZSTATE` (the application's code),
//!   `ZUSER` (the conversation's person; in a group the sender is `ZINITIATINGUSER`);
//! - `ZKIKATTACHMENT`: `ZMESSAGE` (its message), `ZCONTENT` (the file's identifier, as text),
//!   `ZTYPE` 6 for what a message carries (pictures in this store);
//! - `ZKIKUSER` (`ZJID`, `ZUSERNAME`, `ZDISPLAYNAME`), `ZKIKCHAT` (`ZUSER`, `ZLASTMESSAGE`).
//!
//! A message the user deleted is gone from the table: the rows SQLite left in the file (in its
//! write-ahead log and free pages) are read too, as `Deleted` messages with the words they had.

use std::collections::{HashMap, HashSet};

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, deleted_rows, int, real, text, text_of, Row};
use crate::sqlite::Database;

pub const APP: &str = "kik";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Seconds between 1970-01-01 and Core Data's reference date, 2001-01-01.
const COCOA: f64 = 978_307_200.0;

/// Whether `path` is Kik's store.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/kik.sqlite") && lower.contains("/cores/private/")
}

fn when(secs: Option<f64>) -> Option<String> {
    let s = secs.filter(|s| s.is_finite() && *s != 0.0)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

/// The identifier of a file the attachment row names (its `ZCONTENT`, the text of a UUID).
fn content_of(r: &Row) -> Option<String> {
    let id = match blob(r, "ZCONTENT") {
        Some(b) => String::from_utf8_lossy(b).trim().to_string(),
        None => text(r, "ZCONTENT")?,
    };
    // A file name: nothing that could leave the folder.
    (!id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).then_some(id)
}

/// The conversations and messages of `db`.
pub fn read(db: &Database) -> Store {
    let users: HashMap<i64, Row> = super::store_rows(db, "ZKIKUSER", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "Z_PK")?, r)))
        .collect();
    let label = |pk: i64| {
        users.get(&pk).and_then(|u| {
            text(u, "ZDISPLAYNAME")
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .or_else(|| text(u, "ZUSERNAME"))
                .or_else(|| text(u, "ZJID"))
        })
    };
    let jid = |pk: i64| users.get(&pk).and_then(|u| text(u, "ZJID"));

    // The conversations: one per person (or group) the chat table names.
    let chat_rows = super::store_rows(db, "ZKIKCHAT", Some("Z_PK"));
    let chat_users: HashSet<i64> = chat_rows.iter().filter_map(|r| int(r, "ZUSER")).collect();
    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<i64, usize> = HashMap::new();
    let mut ensure = |pk: i64, chats: &mut Vec<Chat>| -> usize {
        *by_key.entry(pk).or_insert_with(|| {
            let group = users
                .get(&pk)
                .and_then(|u| text(u, "ZJID"))
                .is_some_and(|j| j.contains("@groups."));
            let mut c = Chat::new(
                jid(pk).unwrap_or_else(|| format!("user:{pk}")),
                if group {
                    ChatKind::Group
                } else {
                    ChatKind::Direct
                },
                label(pk),
            );
            c.created = None;
            chats.push(c);
            chats.len() - 1
        })
    };
    for r in &chat_rows {
        if let Some(pk) = int(r, "ZUSER") {
            let at = ensure(pk, &mut chats);
            chats[at].last_message = when(real(r, "ZDATEUPDATED").filter(|d| *d > 0.0));
        }
    }

    // The files of the messages.
    let mut files: HashMap<i64, Vec<String>> = HashMap::new();
    let mut attachment_rows = 0usize;
    for r in super::store_rows(db, "ZKIKATTACHMENT", Some("Z_PK")) {
        attachment_rows += 1;
        if let (Some(m), Some(id)) = (int(&r, "ZMESSAGE"), content_of(&r)) {
            files.entry(m).or_default().push(id);
        }
    }

    // Live messages first, then what was deleted and left in the file.
    let live = super::store_rows(db, "ZKIKMESSAGE", Some("Z_PK"));
    let live_keys: HashSet<(i64, i64)> = live
        .iter()
        .filter_map(|r| Some((int(r, "ZUSER")?, (real(r, "ZTIMESTAMP")? * 1000.0) as i64)))
        .collect();
    let mut seen: HashSet<(i64, i64)> = HashSet::new();
    let carved: Vec<Row> = deleted_rows(db, "ZKIKMESSAGE", Some("Z_PK"), super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        // An earlier version of a live message, or a second copy: not a deleted message.
        .filter(|r| match (int(r, "ZUSER"), real(r, "ZTIMESTAMP")) {
            (Some(u), Some(t)) => {
                let key = (u, (t * 1000.0) as i64);
                !live_keys.contains(&key) && seen.insert(key)
            }
            _ => false,
        })
        .collect();

    let owner_ids: HashSet<i64> = users
        .keys()
        .copied()
        .filter(|pk| {
            !chat_users.contains(pk)
                && users
                    .get(pk)
                    .is_some_and(|u| text(u, "ZUSERNAME").is_some())
        })
        .collect();
    let mut messages: Vec<Message> = Vec::new();
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let Some(user) = int(r, "ZUSER") else {
            continue;
        };
        let row = match (int(r, "Z_PK"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            // A carved cell that lost its key: one made from its place, below zero.
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        let at = ensure(user, &mut chats);
        let kind_code = int(r, "ZTYPE").unwrap_or(0);
        let from_me = kind_code == 2;
        let sender_pk = int(r, "ZINITIATINGUSER")
            .filter(|u| *u != user)
            .unwrap_or(user);
        let words = text_of(r.get("ZBODY"), MAX_TEXT);
        let mut m = Message {
            chat: chats[at].key.clone(),
            row,
            id: text(r, "ZSTANZAID"),
            from_me,
            sender: (!from_me && kind_code == 1)
                .then(|| jid(sender_pk))
                .flatten(),
            sender_name: (!from_me && kind_code == 1)
                .then(|| label(sender_pk))
                .flatten(),
            sent: when(real(r, "ZTIMESTAMP")),
            kind: MessageKind::Text,
            text: words,
            status: from_me.then(|| int(r, "ZSTATE")).flatten(),
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        match kind_code {
            1 | 2 => {}
            code => {
                m.kind = MessageKind::System;
                m.event = Some(code);
            }
        }
        if let (false, Some(ids)) = (is_carved, files.get(&row)) {
            // The picture is in `content_manager/data_cache/<id>`, under the store's folder.
            m.kind = MessageKind::Image;
            m.attachment = Some(Attachment {
                path: Some(format!("content_manager/data_cache/{}", ids[0])),
                title: Some(ids[0].clone()),
                ..Default::default()
            });
        }
        if is_carved {
            m.kind = MessageKind::Deleted;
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

    let own = owner_ids.iter().min().and_then(|pk| users.get(pk));
    let mut facts = Vec::new();
    let mut fact = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            facts.push(Fact {
                key: k.into(),
                value: v,
            });
        }
    };
    fact("username", own.and_then(|u| text(u, "ZUSERNAME")));
    fact("jid", own.and_then(|u| text(u, "ZJID")));
    // The media balance: files the store names, how many were linked to a live message.
    if attachment_rows > 0 {
        let linked: usize = messages.iter().filter(|m| m.attachment.is_some()).count();
        fact(
            "attachments",
            Some(format!("{linked} of {attachment_rows} linked to a message")),
        );
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        fact("recoveredDeleted", Some(deleted.to_string()));
    }
    let contacts: Vec<Contact> = users
        .iter()
        .filter(|(pk, _)| !owner_ids.contains(pk))
        .filter_map(|(_, u)| {
            let id = text(u, "ZJID")?;
            (!id.starts_with('@')).then(|| Contact {
                id,
                name: text(u, "ZDISPLAYNAME").map(|n| n.trim().to_string()),
                push_name: text(u, "ZUSERNAME"),
                address_book: false,
                ..Default::default()
            })
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            id: own.and_then(|u| text(u, "ZJID")),
            name: own.and_then(|u| text(u, "ZDISPLAYNAME")),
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
