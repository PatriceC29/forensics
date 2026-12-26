//! Microsoft Teams on Android (`com.microsoft.teams`): `…/databases/SkypeTeams.db`, a plain SQLite
//! store; the markup of a message is the desktop app's (`super::teams::html`).
//!
//! - `Message`: `conversationId`, `messageId` (milliseconds since 1970, **the message's own id**),
//!   `arrivalTime` (milliseconds UTC), `from` (an address `8:live:.cid.<id>`), `userDisplayName`, `content`
//!   (HTML), `messageType` (`Text`, `RichText/Html`, `ThreadActivity/AddMember`...), `type` -- **a sent
//!   message is stored twice** (`Message` and `text`: one is kept) --, `myReaction`, `emotionCount`
//!   (JSON: how many of each emotion), `editTime`, `deleteTime`;
//! - `User` (`mri`, `displayName`, `email`, `objectId`) -- **the account is the user whose `objectId` is
//!   the `tenantId` of the messages** (an account of a person is its own tenant) --, `ChatConversation`
//!   (`conversationId`, `displayName`), `ThreadUser` (`conversationId`, `mri`: who is in it).
//!
//! **A picture is `<MD5 of its address>.1` in `cache/`** (the HTTP cache: `.0` the headers, `.1` the body),
//! the address being the `src` of the message's `<img>`.

use std::collections::{HashMap, HashSet};

use serde_json::Value as Json;

use super::teams::{emoji, html};
use super::{Account, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub use super::teams::APP;
/// The HTTP cache's folder, under the application's own.
pub const CACHE_FOLDER: &str = "cache";

/// Whether `path` is Teams' store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.microsoft.teams/databases/skypeteams.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The conversations and messages of `db`; `cache` are the files of [`CACHE_FOLDER`], by their paths.
pub fn read(db: &Database, cache: &[String]) -> Store {
    let by_name: HashMap<String, &String> = cache
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let users = super::store_rows(db, "User", None);
    let mut names: HashMap<String, String> = HashMap::new();
    for u in &users {
        if let (Some(mri), Some(n)) = (text(u, "mri"), text(u, "displayName")) {
            names.insert(mri, n);
        }
    }
    let rows = super::store_rows(db, "Message", Some("id"));
    // The account: the user whose object id is the tenant of the messages.
    let mut tenants: HashMap<String, usize> = HashMap::new();
    for r in &rows {
        if let Some(t) = text(r, "tenantId") {
            *tenants.entry(t).or_default() += 1;
        }
    }
    let tenant = tenants.into_iter().max_by_key(|(_, n)| *n).map(|(t, _)| t);
    let owner = tenant.as_ref().and_then(|t| {
        users
            .iter()
            .find(|u| text(u, "objectId").as_ref() == Some(t))
            .and_then(|u| text(u, "mri"))
    });
    let name_of = |mri: &str| names.get(mri).cloned();

    let thread_users = super::store_rows(db, "ThreadUser", None);
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let add_chat =
        |chats: &mut Vec<Chat>, at: &mut HashMap<String, usize>, id: &str, name: Option<String>| {
            let members: Vec<String> = thread_users
                .iter()
                .filter(|t| text(t, "conversationId").as_deref() == Some(id))
                .filter_map(|t| text(t, "mri"))
                .collect();
            let mut chat = Chat::new(
                id.to_string(),
                if members.len() > 2 {
                    ChatKind::Group
                } else {
                    ChatKind::Direct
                },
                name,
            );
            if members.len() > 2 {
                chat.members = members
                    .iter()
                    .map(|m| Member {
                        id: m.clone(),
                        name: name_of(m),
                        admin: false,
                        active: true,
                    })
                    .collect();
            }
            at.insert(id.to_string(), chats.len());
            chats.push(chat);
        };
    for c in super::store_rows(db, "ChatConversation", None) {
        if let Some(id) = text(&c, "conversationId") {
            add_chat(&mut chats, &mut at, &id, text(&c, "displayName"));
        }
    }

    let mut seen: HashSet<(String, i64)> = HashSet::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(conv), Some(id)) = (text(r, "conversationId"), int(r, "messageId")) else {
            continue;
        };
        // A sent message is stored twice: the first row is kept.
        if !seen.insert((conv.clone(), id)) {
            continue;
        }
        if !at.contains_key(&conv) {
            add_chat(&mut chats, &mut at, &conv, None);
        }
        let from = text(r, "from").unwrap_or_default();
        let from_me = owner.as_deref() == Some(from.as_str());
        let kind = text(r, "messageType").unwrap_or_default();
        let parsed = html(&text(r, "content").unwrap_or_default());
        let mut m = Message {
            chat: conv,
            row: int(r, "id").unwrap_or(id),
            id: Some(id.to_string()),
            from_me,
            sender_name: (!from_me)
                .then(|| text(r, "userDisplayName").or_else(|| name_of(&from)))
                .flatten(),
            sender: (!from_me && from.starts_with("8:")).then(|| from.clone()),
            sent: super::utc_millis(int(r, "arrivalTime")),
            kind: MessageKind::Text,
            text: parsed.text,
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: parsed.quote,
            reactions: None,
            edits: text(r, "editTime")
                .and_then(|e| e.parse::<i64>().ok())
                .filter(|e| *e > 0)
                .and_then(|e| super::utc_millis(Some(e)))
                .map(|t| format!("edited {t} UTC")),
            receipts: None,
            forwarded: None,
        };
        // What was felt about it: the counts of each emotion, the owner's marked.
        let emotions: Option<Json> =
            text(r, "emotionCount").and_then(|e| serde_json::from_str(&e).ok());
        let mine = text(r, "myReaction").filter(|e| !e.is_empty());
        if let Some(obj) = emotions.as_ref().and_then(Json::as_object) {
            let mut parts: Vec<String> = obj
                .iter()
                .filter(|(k, _)| *k != "messageId" && *k != "myEmotion")
                .filter_map(|(k, v)| Some((k, v.as_i64().filter(|n| *n > 0)?)))
                .map(|(k, n)| {
                    let who = if mine.as_deref() == Some(k.as_str()) {
                        " me".to_string()
                    } else if n > 1 {
                        format!(" x{n}")
                    } else {
                        String::new()
                    };
                    format!("{}{who}", emoji(k))
                })
                .collect();
            parts.sort();
            m.reactions = (!parts.is_empty()).then(|| parts.join("; "));
        }
        if kind.starts_with("ThreadActivity/") || kind.starts_with("Event/") {
            m.kind = MessageKind::System;
            m.text = Some(kind.clone());
        } else if m
            .text
            .as_deref()
            .is_some_and(|t| t.starts_with("Call Logs for Call"))
        {
            m.kind = MessageKind::Call;
        }
        if let Some(mut pic) = parsed.picture {
            media += 1;
            m.kind = if parsed.gif {
                MessageKind::Gif
            } else {
                MessageKind::Image
            };
            pic.path = pic
                .url
                .as_deref()
                .and_then(|u| by_name.get(&format!("{}.1", super::skype::http_cache_name(u))))
                .map(|p| (*p).clone());
            if pic.path.is_some() {
                media_found += 1;
            }
            m.attachment = Some(pic);
        }
        if int(r, "deleteTime").is_some_and(|d| d > 0) || int(r, "isSoftDeleted") == Some(1) {
            m.kind = MessageKind::Deleted;
            m.receipts = int(r, "deleteTime")
                .filter(|d| *d > 0)
                .and_then(|d| super::utc_millis(Some(d)))
                .map(|t| format!("Deleted {t} UTC"));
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
            value: format!("{media_found} of {media} with a file in the HTTP cache"),
        });
    }
    let mut contacts: Vec<Contact> = users
        .iter()
        .filter_map(|u| {
            let mri = text(u, "mri")?;
            (Some(&mri) != owner.as_ref()).then(|| Contact {
                name: text(u, "displayName"),
                push_name: text(u, "email"),
                id: mri,
                ..Default::default()
            })
        })
        .collect();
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
