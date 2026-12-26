//! TikTok on Android (`com.zhiliaoapp.musically`): the direct messages, `…/databases/<uid>_im.db`
//! (`<uid>` is **the account's own id**) and the people, `db_im_contact`, plain SQLite.
//!
//! - `msg`: `conversation_id` (`0:1:<id>:<id>`, the two people's ids), `sender` (an id), `created_time`
//!   milliseconds since 1970 UTC, `type` (7 a text, 15 a "placeholder": a message the application could
//!   not show), `content` (a JSON: `text`), `deleted` (1: the user deleted it -- **the row keeps its
//!   words**), `msg_server_id`;
//! - `msg_property_new`: a reaction to a message -- `key` `e:❤️` (and its name `e:love`, which repeats it),
//!   `sender`, `create_time`;
//! - `participant`, `conversation_list`; `IM_USER_BASE_INFO` (`UID`, `NICK_NAME`, `UNIQUE_ID` the user name).

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Chat, ChatKind, Contact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "tiktok";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is TikTok's message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/com.zhiliaoapp.musically/databases/") && lower.ends_with("_im.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The account's id: the store's file name before `_im.db`.
pub fn account_of(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next()?.strip_suffix("_im.db")?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit())).then_some(name)
}

/// The tables and columns of one platform's store (the same data, named differently).
struct Shape {
    messages: &'static str,
    id: &'static str,
    server_id: &'static str,
    conversation: &'static str,
    sender: &'static str,
    content: &'static str,
    deleted: &'static str,
    properties: &'static str,
    prop_message: &'static str,
    prop_key: &'static str,
    prop_deleted: &'static str,
    conversations: &'static str,
    conversation_id: &'static str,
    unread: &'static str,
    /// The message's time in milliseconds since 1970 UTC.
    millis: fn(&crate::sqlite::rows::Row) -> Option<i64>,
}

const ANDROID: Shape = Shape {
    messages: "msg",
    id: "msg_uuid",
    server_id: "msg_server_id",
    conversation: "conversation_id",
    sender: "sender",
    content: "content",
    deleted: "deleted",
    properties: "msg_property_new",
    prop_message: "msg_uuid",
    prop_key: "key",
    prop_deleted: "deleted",
    conversations: "conversation_list",
    conversation_id: "conversation_id",
    unread: "unread_count",
    millis: |r| int(r, "created_time"),
};

const IOS: Shape = Shape {
    messages: "TIMMessageORM",
    id: "identifier",
    server_id: "serverMessageID",
    conversation: "belongingConversationIdentifier",
    sender: "sender",
    content: "content",
    deleted: "deleted",
    properties: "TIMMessageNewPropertyORM",
    prop_message: "belongingMessageID",
    prop_key: "propertyKey",
    prop_deleted: "needDelete",
    conversations: "TIMConversationORM",
    conversation_id: "identifier",
    unread: "unreadCount",
    // Seconds, with a fraction.
    millis: |r| {
        crate::sqlite::rows::real(r, "serverCreatedAt")
            .filter(|s| s.is_finite() && *s > 0.0)
            .map(|s| (s * 1000.0) as i64)
    },
};

/// Whether `path` is TikTok's store on iOS: `…/Library/Application Support/ChatFiles/<account>/db.sqlite`
/// (the `fts/` one beside it is the search index).
pub fn is_ios_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/application support/chatfiles/") && lower.ends_with("/db.sqlite")
}

/// The account's id: the folder the iOS store is in (`ChatFiles/<account>/db.sqlite`).
pub fn ios_account_of(path: &str) -> Option<&str> {
    let (dir, _) = path.rsplit_once('/')?;
    let name = dir.rsplit('/').next()?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit())).then_some(name)
}

/// The conversations and messages of an iPhone's `db.sqlite` (the names are not on the phone).
pub fn read_ios(db: &Database, account: Option<&str>) -> Store {
    read_shaped(db, account, None, &IOS)
}

/// The conversations and messages of `db`; `contacts` is `db_im_contact`.
pub fn read(db: &Database, account: Option<&str>, contacts: Option<&Database>) -> Store {
    read_shaped(db, account, contacts, &ANDROID)
}

fn read_shaped(
    db: &Database,
    account: Option<&str>,
    contacts: Option<&Database>,
    sh: &Shape,
) -> Store {
    let mut names: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    if let Some(c) = contacts {
        for r in super::store_rows(c, "IM_USER_BASE_INFO", Some("UID")) {
            if let Some(id) = text(&r, "UID") {
                names.insert(id, (text(&r, "NICK_NAME"), text(&r, "UNIQUE_ID")));
            }
        }
    }
    let name_of = |id: &str| {
        names
            .get(id)
            .and_then(|(n, u)| n.clone().or_else(|| u.clone()))
    };
    let rows = super::store_rows(db, sh.messages, None);
    // The reactions: an emoji when the application wrote one, else its name.
    let mut found: HashMap<(String, String), Vec<String>> = HashMap::new();
    for p in super::store_rows(db, sh.properties, None) {
        if let (Some(msg), Some(key), Some(who)) = (
            text(&p, sh.prop_message),
            text(&p, sh.prop_key),
            text(&p, "sender"),
        ) {
            if int(&p, sh.prop_deleted) != Some(1) {
                if let Some(e) = key.strip_prefix("e:") {
                    found.entry((msg, who)).or_default().push(e.to_string());
                }
            }
        }
    }
    let mut reacted: HashMap<String, Vec<String>> = HashMap::new();
    for ((msg, who), keys) in found {
        let emoji: Vec<&String> = keys.iter().filter(|k| !k.is_ascii()).collect();
        let shown = emoji
            .first()
            .copied()
            .or(keys.first())
            .cloned()
            .unwrap_or_default();
        let by = if Some(who.as_str()) == account {
            "me".to_string()
        } else {
            name_of(&who).unwrap_or(who)
        };
        reacted
            .entry(msg)
            .or_default()
            .push(format!("{shown} {by}"));
    }

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, sh.conversations, None) {
        let Some(id) = text(&r, sh.conversation_id) else {
            continue;
        };
        // A conversation of two: `0:1:<a>:<b>`, named by the one who is not the account.
        let other = id
            .split(':')
            .skip(2)
            .find(|p| Some(*p) != account && p.chars().all(|c| c.is_ascii_digit()));
        let mut chat = Chat::new(id.clone(), ChatKind::Direct, other.and_then(&name_of));
        chat.unread = int(&r, sh.unread).map_or(0, |n| n.max(0) as u32);
        at.insert(id, chats.len());
        chats.push(chat);
    }
    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in rows.iter().enumerate() {
        let Some(conv) = text(r, sh.conversation) else {
            continue;
        };
        if !at.contains_key(&conv) {
            at.insert(conv.clone(), chats.len());
            chats.push(Chat::new(conv.clone(), ChatKind::Direct, None));
        }
        let sender = text(r, sh.sender);
        let from_me = sender.is_some() && sender.as_deref() == account;
        let kind = int(r, "type").unwrap_or(0);
        let body: Option<Json> = text(r, sh.content).and_then(|c| serde_json::from_str(&c).ok());
        let words = body
            .as_ref()
            .and_then(|b| b.get("text")?.as_str())
            .filter(|t| !t.is_empty())
            .map(|t| t.chars().take(MAX_TEXT).collect::<String>());
        let uuid = text(r, sh.id);
        let mut m = Message {
            chat: conv,
            row: n as i64 + 1,
            id: text(r, sh.server_id).or_else(|| uuid.clone()),
            from_me,
            sender_name: sender.as_deref().filter(|_| !from_me).and_then(&name_of),
            sender: sender.filter(|_| !from_me),
            sent: super::utc_millis((sh.millis)(r)),
            kind: MessageKind::Text,
            text: words,
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: uuid
                .as_ref()
                .and_then(|u| reacted.get(u))
                .map(|v| v.join("; ")),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if kind != 7 {
            m.kind = MessageKind::Other(kind);
        }
        if int(r, sh.deleted) == Some(1) {
            m.kind = MessageKind::Deleted;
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
    let mut people: Vec<Contact> = names
        .iter()
        .filter(|(id, _)| {
            messages
                .iter()
                .any(|m| m.sender.as_deref() == Some(id.as_str()))
        })
        .map(|(id, (name, user))| Contact {
            id: id.clone(),
            name: name.clone(),
            push_name: user.clone(),
            ..Default::default()
        })
        .collect();
    people.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: account.map(str::to_string),
            name: account.and_then(&name_of),
            facts: Vec::new(),
        },
        chats,
        contacts: people,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
