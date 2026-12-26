//! imo on iOS (`co.babypenguin.imo`): the data container's `Documents/IMODb2.sqlite`, a Core Data store.
//!
//! - `ZIMOCHATMSG`: `ZBUID` the conversation (the other person's id), `ZISSENT` 1 for the owner's,
//!   **`ZTS` nanoseconds since 1970 UTC** (`ZSENDERTS` the sender's clock), `ZTYPE` (0 text, 1 photo, 5 a
//!   notice, 12 a message deleted -- "This message was deleted", 15 **a reply**), `ZALIAS` the sender,
//!   `ZTEXT`, `ZIMDATA` an `NSKeyedArchiver` dictionary (`type`, `replyTo` with the `message` or `photo` it
//!   answers, `photo_urls`);
//! - `ZIMOMEDIALOCALINFO` (`ZCHATMSG` the message's `Z_PK`, `ZMEDIAID`); `ZIMOCONTACT` (`ZBUID`, `ZALIAS`,
//!   `ZDISPLAY`, `ZPHONE`); `ZIMOKEYVAL` (`imo_account_uid`, `imo_account_alias`).
//!
//! **A photo's file is `Library/Caches/videos/<ZMEDIAID>.webp`** (the id begins with a dot): the id is
//! the media's own. A photo the store knows only by its address stays unlinked.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::{Database, Value};

pub const APP: &str = "imo";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is imo's store on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/documents/imodb2.sqlite")
}

/// The data container's folder (above `Documents/`).
pub fn container_of(path: &str) -> Option<&str> {
    path.rfind("/Documents/").map(|i| &path[..i])
}

/// What a message's `ZIMDATA` says, as text values (an `NSKeyedArchiver` dictionary, nested).
fn archived(blob: &[u8]) -> (Option<String>, HashMap<String, String>) {
    let Ok(doc) = crate::util::plist_value(blob) else {
        return (None, HashMap::new());
    };
    let Some(ka) = crate::keyed_archive::KeyedArchive::new(&doc) else {
        return (None, HashMap::new());
    };
    let Some(root) = ka.root() else {
        return (None, HashMap::new());
    };
    let kind = ka.string(ka.field(root, "type"));
    let mut reply = HashMap::new();
    if let Some(r) = ka.field(root, "replyTo") {
        for (k, v) in ka.fields(r) {
            if let Some(s) = ka.string(Some(v)) {
                reply.insert(k.to_string(), s);
            }
        }
    }
    (kind, reply)
}

/// The conversations and messages of `db`; `files` the files of `Library/Caches/videos`, by their paths.
pub fn read(db: &Database, files: &[String]) -> Store {
    let by_name: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let mut kv: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "ZIMOKEYVAL", Some("Z_PK")) {
        if let Some(k) = text(&r, "ZKEY") {
            if let Some(v) =
                text(&r, "ZSTRING_VAL").or_else(|| int(&r, "ZLONG_VAL").map(|n| n.to_string()))
            {
                kv.insert(k, v);
            }
        }
    }
    let owner = kv.get("imo_account_uid").cloned();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    for c in super::store_rows(db, "ZIMOCONTACT", Some("Z_PK")) {
        let Some(id) = text(&c, "ZBUID") else {
            continue;
        };
        let name = text(&c, "ZDISPLAY").or_else(|| text(&c, "ZALIAS"));
        if let Some(n) = &name {
            names.insert(id.clone(), n.clone());
        }
        contacts.push(Contact {
            id,
            name,
            push_name: text(&c, "ZALIAS"),
            phone: text(&c, "ZPHONE"),
            ..Default::default()
        });
    }
    let media_of: HashMap<i64, String> = super::store_rows(db, "ZIMOMEDIALOCALINFO", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "ZCHATMSG")?, text(&r, "ZMEDIAID")?)))
        .collect();

    let rows = super::store_rows(db, "ZIMOCHATMSG", Some("Z_PK"));
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(chat)) = (int(r, "Z_PK"), text(r, "ZBUID")) else {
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
        let from_me = int(r, "ZISSENT") == Some(1);
        let (kind_word, reply) = match r.get("ZIMDATA") {
            Some(Value::Blob(b)) => archived(b),
            _ => (None, HashMap::new()),
        };
        let ts = int(r, "ZTS").filter(|t| *t > 0);
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: None,
            from_me,
            sender_name: (!from_me)
                .then(|| text(r, "ZALIAS").or_else(|| names.get(&chat).cloned()))
                .flatten(),
            sender: (!from_me).then(|| chat.clone()),
            sent: super::utc_millis(ts.map(|t| t / 1_000_000)),
            kind: MessageKind::Text,
            text: text(r, "ZTEXT").map(|t| t.chars().take(MAX_TEXT).collect()),
            status: int(r, "ZSTATE"),
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if !reply.is_empty() {
            let mine = reply.get("author").map(String::as_str) == owner.as_deref();
            let by = if mine {
                "me".to_string()
            } else {
                names.get(&chat).cloned().unwrap_or_default()
            };
            let words = reply
                .get("message")
                .cloned()
                .or_else(|| reply.get("photo").map(|_| "[photo]".to_string()))
                .unwrap_or_default();
            m.quote = Some(format!("{by}: {words}"));
        }
        match (int(r, "ZTYPE").unwrap_or(0), kind_word.as_deref()) {
            (12, _) | (_, Some("__deleted_im")) => m.kind = MessageKind::Deleted,
            (5, _) | (_, Some("just_joined")) => m.kind = MessageKind::System,
            (1, _) | (_, Some("photo_uploaded")) => {
                media += 1;
                m.kind = MessageKind::Image;
                let file = media_of
                    .get(&row)
                    .and_then(|id| by_name.get(&format!("{id}.webp")))
                    .map(|p| (*p).clone());
                if file.is_some() {
                    media_found += 1;
                }
                m.attachment = Some(Attachment {
                    path: file,
                    url: m
                        .text
                        .as_deref()
                        .and_then(|t| t.split_whitespace().find(|w| w.starts_with("http")))
                        .map(str::to_string),
                    ..Default::default()
                });
                m.text = None;
            }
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
            id: owner,
            name: kv.get("imo_account_alias").cloned(),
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
