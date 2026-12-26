//! GETTR on iOS (`com.gettr.gettr`): the data container's `Documents/db_<user id>.sqlite`, a plain SQLite
//! store of the chat SDK GETTR is built on (Stream Chat; **the file name's `<user id>` is the account's**).
//!
//! - `messages`: `id`, `message_text`, `type` (`regular`, `deleted` -- **the words are gone, the application
//!   wrote "This message was deleted." in their place, and `deleted_at` says when**), `created_at` seconds
//!   since 1970 UTC, `user_id`, `channel_cid`, `parent_id` (a thread), `quoted_message_id` (a reply),
//!   `attachments` (a JSON array of JSON strings: `type`, `title`, `image_url`, `file_size`, `mime_type`),
//!   `reaction_counts` (`{"1140": 1}`);
//! - `reactions` (`message_id`, `type` -- GETTR's own code --, `user_id`), `channels` (`cid`),
//!   `members` (`channel_cid`, `user_id`), `users` (`id`, `extra_data` a JSON: `nickname`, `username`,
//!   `image`).
//!
//! **The pictures of the conversations are not on the phone**: they are addresses of the chat service's
//! CDN (signed, expiring), not in the image cache. **The people's pictures are**: the Flutter cache
//! manager's `Library/Application Support/libCachedImageData.db` (`cacheObject`: `url` -> `relativePath`
//! in `Library/Caches/libCachedImageData/`) gives the file of each user's `image` address.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, PictureOwner,
    PictureSource, ProfilePicture, Store,
};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "gettr";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is GETTR's chat store: `…/Documents/db_u<24 hexadecimal digits>.sqlite`.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    let Some(name) = lower.rsplit('/').next() else {
        return false;
    };
    lower.contains("/documents/")
        && name
            .strip_prefix("db_u")
            .and_then(|r| r.strip_suffix(".sqlite"))
            .is_some_and(|id| id.len() == 24 && id.chars().all(|c| c.is_ascii_hexdigit()))
}

/// The data container's folder (above `Documents/`).
pub fn container_of(path: &str) -> Option<&str> {
    path.rfind("/Documents/").map(|i| &path[..i])
}

/// The account's id: the store's file name between `db_` and `.sqlite`.
pub fn account_of(path: &str) -> Option<&str> {
    path.rsplit('/')
        .next()?
        .strip_prefix("db_")?
        .strip_suffix(".sqlite")
}

fn json(s: Option<String>) -> Option<Json> {
    serde_json::from_str(&s?).ok()
}

/// The conversations and messages of `db`; `images` are `(address, file)` of the people's pictures the
/// application cached (`libCachedImageData.db`).
pub fn read(db: &Database, account: Option<&str>, images: &[(String, String)]) -> Store {
    let by_url: HashMap<&str, &String> = images.iter().map(|(u, f)| (u.as_str(), f)).collect();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    let mut avatars: Vec<(String, String)> = Vec::new();
    for u in super::store_rows(db, "users", None) {
        let Some(id) = text(&u, "id") else { continue };
        let extra = json(text(&u, "extra_data")).unwrap_or(Json::Null);
        let get = |k: &str| {
            extra
                .get(k)
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
        };
        let nick = get("nickname").or_else(|| get("name"));
        if let Some(n) = nick.or_else(|| get("username")) {
            names.insert(id.clone(), n.to_string());
        }
        if let Some(img) = get("image") {
            avatars.push((id.clone(), img.to_string()));
        }
        if Some(id.as_str()) != account {
            contacts.push(Contact {
                id,
                name: nick.map(str::to_string),
                push_name: get("username").map(str::to_string),
                ..Default::default()
            });
        }
    }
    let name_of = |id: &str| names.get(id).cloned();

    // The people of each conversation: a direct one is named by the other.
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    for m in super::store_rows(db, "members", None) {
        if let (Some(c), Some(u)) = (text(&m, "channel_cid"), text(&m, "user_id")) {
            members.entry(c).or_default().push(u);
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for c in super::store_rows(db, "channels", None) {
        let Some(cid) = text(&c, "cid") else { continue };
        let others: Vec<&String> = members
            .get(&cid)
            .map(|m| m.iter().filter(|u| Some(u.as_str()) != account).collect())
            .unwrap_or_default();
        let name = (others.len() == 1).then(|| name_of(others[0])).flatten();
        let mut chat = Chat::new(
            cid.clone(),
            if others.len() > 1 {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name,
        );
        chat.last_message =
            super::utc_millis(int(&c, "last_message_at").and_then(|s| s.checked_mul(1000)));
        at.insert(cid, chats.len());
        chats.push(chat);
    }

    let rows = super::store_rows(db, "messages", None);
    let said: HashMap<String, (bool, Option<String>)> = rows
        .iter()
        .filter_map(|r| {
            Some((
                text(r, "id")?,
                (
                    account.is_some() && text(r, "user_id").as_deref() == account,
                    text(r, "message_text"),
                ),
            ))
        })
        .collect();
    let mut reacted: HashMap<String, Vec<String>> = HashMap::new();
    for r in super::store_rows(db, "reactions", None) {
        if let (Some(m), Some(kind)) = (text(&r, "message_id"), text(&r, "type")) {
            let by = match text(&r, "user_id") {
                Some(u) if Some(u.as_str()) == account => "me".to_string(),
                Some(u) => name_of(&u).unwrap_or(u),
                None => String::new(),
            };
            reacted
                .entry(m)
                .or_default()
                .push(format!("reaction {kind} {by}").trim().to_string());
        }
    }
    let mut messages: Vec<Message> = Vec::new();
    let mut media = 0usize;
    for (n, r) in rows.iter().enumerate() {
        let Some(cid) = text(r, "channel_cid") else {
            continue;
        };
        if !at.contains_key(&cid) {
            at.insert(cid.clone(), chats.len());
            chats.push(Chat::new(cid.clone(), ChatKind::Direct, None));
        }
        let user = text(r, "user_id");
        let from_me = account.is_some() && user.as_deref() == account;
        let id = text(r, "id");
        let mut m = Message {
            chat: cid.clone(),
            row: n as i64 + 1,
            id: id.clone(),
            from_me,
            sender_name: user.as_deref().filter(|_| !from_me).and_then(&name_of),
            sender: user.filter(|_| !from_me),
            sent: super::utc_millis(int(r, "created_at").and_then(|s| s.checked_mul(1000))),
            kind: MessageKind::Text,
            text: text(r, "message_text").map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: id
                .as_ref()
                .and_then(|i| reacted.get(i))
                .map(|v| v.join("; ")),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if let Some((mine, words)) =
            text(r, "quoted_message_id").and_then(|q| said.get(&q).cloned())
        {
            let who = if mine {
                "me".to_string()
            } else {
                at.get(&cid)
                    .and_then(|i| chats[*i].name.clone())
                    .unwrap_or_default()
            };
            m.quote = Some(format!("{who}: {}", words.unwrap_or_default()));
        }
        // The first attachment: its address is the service's, not a file of the phone.
        if let Some(a) = json(text(r, "attachments"))
            .and_then(|a| a.as_array().and_then(|l| l.first().cloned()))
            .and_then(|first| match first {
                Json::String(s) => serde_json::from_str::<Json>(&s).ok(),
                other => Some(other),
            })
        {
            media += 1;
            let mime = a
                .get("mime_type")
                .and_then(Json::as_str)
                .unwrap_or_default();
            m.kind = match a.get("type").and_then(Json::as_str) {
                Some("video") => MessageKind::Video,
                Some("audio") => MessageKind::Audio,
                Some("file") if !mime.starts_with("image/") => MessageKind::Document,
                _ => MessageKind::Image,
            };
            m.attachment = Some(Attachment {
                url: a
                    .get("image_url")
                    .or_else(|| a.get("asset_url"))
                    .and_then(Json::as_str)
                    .map(str::to_string),
                title: a.get("title").and_then(Json::as_str).map(str::to_string),
                size: a.get("file_size").and_then(Json::as_u64),
                ..Default::default()
            });
        }
        if text(r, "type").as_deref() == Some("deleted") || int(r, "deleted_at").is_some() {
            m.kind = MessageKind::Deleted;
            m.receipts = int(r, "deleted_at")
                .and_then(|s| super::utc_millis(s.checked_mul(1000)))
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
    let pictures: Vec<ProfilePicture> = avatars
        .into_iter()
        .filter_map(|(id, url)| {
            let file = by_url.get(url.as_str())?;
            let is_owner = Some(id.as_str()) == account;
            Some(ProfilePicture {
                owner: if is_owner {
                    PictureOwner::Account
                } else {
                    PictureOwner::Contact
                },
                key: if is_owner { String::new() } else { id },
                source: PictureSource::Path(vec![(*file).clone()]),
            })
        })
        .collect();
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("0 of {media} with a file (the conversations' pictures are the service's addresses)"),
        });
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: account.and_then(&name_of),
            id: account.map(str::to_string),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

#[cfg(test)]
mod tests;
