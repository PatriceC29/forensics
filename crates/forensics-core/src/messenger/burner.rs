//! Burner (`com.adhoclabs.burner`) on Android: `…/databases/com.adhoclabs.burner.messages.db` (the
//! messages) and `burnerDatabase.db` (the contacts and the numbers), plain SQLite.
//!
//! - `DbMessage`: `contactId` is the **other person's number** and the conversation's key,
//!   `burnerId` the owner's number (`BurnerEntity`), `dateCreated` milliseconds since 1970 UTC,
//!   `direction` `Inbound` / `Outbound`, `type` `Text` or `Voice` (a call: `state` `CallCompleted`; the
//!   store has **no duration**), `mediaUrl` the address of a picture sent or received, `text`;
//! - `ContactEntity` (`phoneNumber`, `contactName`, and a JSON `value` with `blocked`, `muted`), `BurnerEntity`
//!   (`phoneNumber`, a JSON `value`: `dateCreated`, the plan).
//!
//! **A picture's file** is in the image library's cache ([`super::glide`]): the SHA-256 of `mediaUrl`.
//! A call the application did not place itself (the phone's own dialer: "calls were made through the
//! native phone app") is not here; a call that went unanswered is not either.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "burner";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// The cache's folder, under the application's own.
pub const CACHE_FOLDER: &str = "cache/image_manager_disk_cache";

/// Whether `path` is Burner's message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.adhoclabs.burner/databases/com.adhoclabs.burner.messages.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The conversations and messages of `db`; `book` is `burnerDatabase.db` (the names), `cache` the files
/// of [`CACHE_FOLDER`], by their paths.
pub fn read(db: &Database, book: Option<&Database>, cache: &[String]) -> Store {
    let by_name: HashMap<String, &String> = cache
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut blocked: HashMap<String, bool> = HashMap::new();
    let mut numbers: Vec<String> = Vec::new();
    if let Some(b) = book {
        for r in super::store_rows(b, "ContactEntity", None) {
            if let (Some(n), Some(name)) = (text(&r, "phoneNumber"), text(&r, "contactName")) {
                names.insert(n.clone(), name);
                let j: Option<Json> = text(&r, "value").and_then(|v| serde_json::from_str(&v).ok());
                blocked.insert(
                    n,
                    j.and_then(|j| j.get("blocked")?.as_bool()).unwrap_or(false),
                );
            }
        }
        numbers = super::store_rows(b, "BurnerEntity", None)
            .iter()
            .filter_map(|r| text(r, "phoneNumber"))
            .collect();
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, "DbConversation", None) {
        let Some(id) = text(&r, "id") else { continue };
        let mut chat = Chat::new(
            id.clone(),
            if int(&r, "isGroup") == Some(1) {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            names.get(&id).cloned(),
        );
        chat.hidden = blocked.get(&id).copied().unwrap_or(false);
        at.insert(id, chats.len());
        chats.push(chat);
    }

    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in super::store_rows(db, "DbMessage", None).iter().enumerate() {
        let Some(contact) = text(r, "contactId") else {
            continue;
        };
        if !at.contains_key(&contact) {
            at.insert(contact.clone(), chats.len());
            chats.push(Chat::new(
                contact.clone(),
                ChatKind::Direct,
                names.get(&contact).cloned(),
            ));
        }
        let from_me = text(r, "direction").is_some_and(|d| d == "Outbound");
        let kind = text(r, "type").unwrap_or_default();
        let url = text(r, "mediaUrl");
        let mut m = Message {
            chat: contact.clone(),
            row: n as i64 + 1,
            id: text(r, "id"),
            from_me,
            sender: (!from_me).then(|| contact.clone()),
            sender_name: (!from_me).then(|| names.get(&contact).cloned()).flatten(),
            sent: super::utc_millis(int(r, "dateCreated")),
            kind: MessageKind::Text,
            text: text(r, "text").map(|t| t.chars().take(MAX_TEXT).collect()),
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
        if kind == "Voice" {
            m.kind = MessageKind::Call;
            m.text = Some(format!(
                "call: {}",
                text(r, "state").map_or("voice".into(), |s| s.to_lowercase())
            ));
        } else if let Some(u) = url {
            media += 1;
            let lower = u.to_lowercase();
            m.kind = if lower.ends_with(".mp4") || lower.ends_with(".3gp") {
                MessageKind::Video
            } else if lower.ends_with(".mp3") || lower.ends_with(".m4a") || lower.ends_with(".amr")
            {
                MessageKind::Audio
            } else {
                MessageKind::Image
            };
            let path = by_name
                .get(&super::glide::cache_name(&u))
                .map(|p| (*p).clone());
            if path.is_some() {
                media_found += 1;
            }
            m.attachment = Some(Attachment {
                path,
                url: Some(u.clone()),
                title: u.rsplit('/').next().map(str::to_string),
                ..Default::default()
            });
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
            value: format!("{media_found} of {media} with a file in the image cache"),
        });
    }
    let mut contacts: Vec<Contact> = names
        .iter()
        .map(|(n, name)| Contact {
            id: n.clone(),
            name: Some(name.clone()),
            phone: Some(n.clone()),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: (numbers.len() == 1).then(|| numbers[0].clone()),
            name: None,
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
