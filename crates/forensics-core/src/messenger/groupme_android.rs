//! GroupMe on Android (`com.groupme.android`): `…/databases/groupme.db`, a plain SQLite store.
//!
//! - `groups` (`group_id`, `name`, `creator_user_id`, `created_at`, `share_url`), `members`
//!   (`group_id`, `user_id`, `nickname`, `role` `admin,owner`), `relationships` (the contacts);
//! - `messages`: `conversation_id` is the group's id, or -- for a direct message -- **the other
//!   person's** id; `user_id` the sender (`system` for a notice), `created_at` seconds since 1970
//!   UTC, `message_id` what a reply (`reply_id`) and the read mark name, `favorited_by` who liked it,
//!   `is_system` and `system_event_type` (`group.call.started`) a notice of the group,
//!   `deleted_at` / `deletion_actor` a message deleted for both sides (the row stays, its words
//!   replaced), `photo_url`, `photo_uri` (the phone's own picture a sent one came from),
//!   `video_url`, `location_lat`, `location_lng`, `location_name`;
//! - `chats` (a direct conversation's `read_receipt_message_id` / `read_receipt_timestamp`: the last
//!   message the other person read).
//!
//! **The pictures are in the application's image cache**, on the shared storage:
//! `Android/data/com.groupme.android/cache/groupme_image_cache/`, a `DiskLruCache` whose files are
//! named `<key>0`, **the key being Java's `String.hashCode()` of the address the application
//! showed** -- the picture's `i.groupme.com` address with `.large` (what a conversation shows) or
//! `.preview` after it, or the bare address, or the `content://` address of the phone's own file a
//! sent picture was chosen from. Found by hashing every address of the store and comparing with the
//! cache's `journal`: 14 of the 24 files of the image examined, named by exactly these.

use std::collections::{HashMap, HashSet};

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{int, real, text, text_of, Row};
use crate::sqlite::Database;

pub use super::groupme::APP;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// The folder of the cache, under the shared storage.
pub const CACHE_UNDER_MEDIA: &str = "Android/data/com.groupme.android/cache/groupme_image_cache";

/// Whether `path` is GroupMe's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.groupme.android/databases/groupme.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// Java's `String.hashCode()`: the key the image cache files its entries under.
pub fn java_hash(s: &str) -> i32 {
    s.encode_utf16()
        .fold(0i32, |h, u| h.wrapping_mul(31).wrapping_add(i32::from(u)))
}

fn when(secs: Option<i64>) -> Option<String> {
    let s = secs.filter(|s| *s > 0)?;
    super::utc_millis(s.checked_mul(1000))
}

/// A coordinate the store writes as text (`35.66`).
fn coordinate(r: &Row, key: &str) -> Option<f64> {
    real(r, key)
        .or_else(|| text(r, key)?.trim().parse().ok())
        .filter(|c| c.is_finite() && *c != 0.0)
}

/// The people a `favorited_by` names (ids, separated by commas or spaces).
fn people_of(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace() || c == '[' || c == ']' || c == '"')
        .filter(|p| !p.is_empty() && p.len() <= 40)
        .take(1000)
        .map(str::to_string)
        .collect()
}

/// The conversations and messages of `db`. `cache` are the files of the image cache the volume
/// has (their paths): a picture's file is the one named by the hash of its address.
pub fn read(db: &Database, cache: &[String]) -> Store {
    let group_rows = super::store_rows(db, "groups", Some("_id"));
    let member_rows = super::store_rows(db, "members", Some("_id"));
    let relationships = super::store_rows(db, "relationships", Some("_id"));
    let live = super::store_rows(db, "messages", Some("_id"));
    let chat_rows = super::store_rows(db, "chats", Some("_id"));

    let group_ids: HashSet<String> = group_rows
        .iter()
        .filter_map(|r| text(r, "group_id"))
        .collect();
    let is_direct = |r: &Row| text(r, "conversation_id").is_some_and(|c| !group_ids.contains(&c));

    // The owner: who talks in every direct conversation without being its other person.
    let mut speakers: HashMap<String, HashSet<String>> = HashMap::new();
    for r in live.iter().filter(|r| is_direct(r)) {
        if let (Some(conv), Some(sender)) = (text(r, "conversation_id"), text(r, "user_id")) {
            if sender != conv && sender.chars().all(|c| c.is_ascii_digit()) {
                speakers.entry(sender).or_default().insert(conv);
            }
        }
    }
    let owner: Option<String> = speakers
        .into_iter()
        .max_by_key(|(id, convs)| (convs.len(), std::cmp::Reverse(id.clone())))
        .map(|(id, _)| id);

    // Who is who.
    let mut names: HashMap<String, String> = HashMap::new();
    let mut put = |id: Option<String>, n: Option<String>| {
        if let (Some(id), Some(n)) = (id, n.map(|n| n.trim().to_string())) {
            if !n.is_empty() {
                names.entry(id).or_insert(n);
            }
        }
    };
    for r in &relationships {
        put(text(r, "user_id"), text(r, "name"));
    }
    for r in &member_rows {
        put(
            text(r, "user_id"),
            text(r, "nickname").or_else(|| text(r, "user_real_name")),
        );
    }
    for r in live.iter().filter(|r| int(r, "is_system") != Some(1)) {
        put(text(r, "user_id"), text(r, "name"));
    }
    let name_of = |id: &str| names.get(id).cloned().unwrap_or_else(|| id.to_string());

    // The conversations: the groups, then one per person a direct message names.
    let mut chats: Vec<Chat> = Vec::new();
    let mut at_of: HashMap<String, usize> = HashMap::new();
    for r in &group_rows {
        let Some(id) = text(r, "group_id") else {
            continue;
        };
        let mut chat = Chat::new(format!("group-{id}"), ChatKind::Group, text(r, "name"));
        chat.created = when(int(r, "created_at"));
        chat.creator = text(r, "creator_user_id");
        chat.hidden = int(r, "is_hidden") == Some(1);
        chat.unread = int(r, "unread_count").map_or(0, |n| n.max(0) as u32);
        chat.members = member_rows
            .iter()
            .filter(|m| text(m, "group_id").as_deref() == Some(id.as_str()))
            .filter_map(|m| {
                Some(Member {
                    id: text(m, "user_id")?,
                    name: text(m, "nickname").or_else(|| text(m, "user_real_name")),
                    admin: text(m, "role")
                        .is_some_and(|r| r.contains("admin") || r.contains("owner")),
                    active: text(m, "state").as_deref() != Some("removed"),
                })
            })
            .collect();
        at_of.insert(id, chats.len());
        chats.push(chat);
    }
    let mut chat_for = |r: &Row, chats: &mut Vec<Chat>| -> Option<usize> {
        let conv = text(r, "conversation_id")?;
        Some(*at_of.entry(conv.clone()).or_insert_with(|| {
            let direct = !group_ids.contains(&conv);
            let key = if direct {
                format!("user-{conv}")
            } else {
                format!("group-{conv}")
            };
            let kind = if direct {
                ChatKind::Direct
            } else {
                ChatKind::Group
            };
            chats.push(Chat::new(key, kind, names.get(&conv).cloned()));
            chats.len() - 1
        }))
    };

    // The cache's files, by the key in their name (`<key>0`).
    let files: HashMap<String, &String> = cache
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let file_for = |address: &str, suffix: &str| -> Option<String> {
        let key = java_hash(&format!("{address}{suffix}"));
        files.get(&format!("{key}0")).map(|p| (*p).clone())
    };

    let mut messages: Vec<Message> = Vec::new();
    let mut ids: Vec<Option<String>> = Vec::new();
    let mut replies: Vec<Option<String>> = Vec::new();
    let (mut pictures, mut linked, mut hidden) = (0usize, 0usize, 0usize);
    for r in &live {
        let (Some(row), Some(at)) = (int(r, "_id"), chat_for(r, &mut chats)) else {
            continue;
        };
        let sender = text(r, "user_id");
        let system = int(r, "is_system") == Some(1);
        let from_me = !system && sender.is_some() && sender == owner;
        let mut m = Message {
            chat: chats[at].key.clone(),
            row,
            id: text(r, "message_id"),
            from_me,
            sender: (!from_me && !system).then(|| sender.clone()).flatten(),
            sender_name: (!from_me && !system)
                .then(|| sender.as_deref().map(&name_of))
                .flatten(),
            sent: when(int(r, "created_at")),
            kind: MessageKind::Text,
            text: text_of(r.get("message_text"), MAX_TEXT).filter(|t| !t.is_empty()),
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
        if int(r, "hidden") == Some(1) {
            hidden += 1;
        }
        if system {
            m.kind = if text(r, "system_event_type").is_some_and(|t| t.contains("call")) {
                MessageKind::Call
            } else {
                MessageKind::System
            };
        } else if int(r, "deleted_at").is_some_and(|d| d > 0) {
            // The row stays, its words are the application's.
            m.kind = MessageKind::Deleted;
            m.text = None;
        } else if let Some(url) = text(r, "photo_url").filter(|u| !u.is_empty()) {
            pictures += 1;
            m.kind = MessageKind::Image;
            // What a conversation shows is `<address>.large`; the phone's own file a sent picture
            // was chosen from is under its `content://` address.
            let own = text(r, "photo_uri").filter(|u| !u.is_empty());
            let path = file_for(&url, ".large")
                .or_else(|| file_for(&url, ""))
                .or_else(|| own.as_deref().and_then(|u| file_for(u, "")));
            if path.is_some() {
                linked += 1;
            }
            m.attachment = Some(Attachment {
                path,
                thumbnail: file_for(&url, ".preview"),
                url: Some(url),
                ..Default::default()
            });
        } else if let Some(url) = text(r, "video_url").filter(|u| !u.is_empty()) {
            m.kind = MessageKind::Video;
            m.attachment = Some(Attachment {
                url: Some(url),
                ..Default::default()
            });
        } else if let (Some(lat), Some(lng)) =
            (coordinate(r, "location_lat"), coordinate(r, "location_lng"))
        {
            m.kind = MessageKind::Location;
            m.attachment = Some(Attachment {
                title: text(r, "location_name"),
                latitude: Some(lat),
                longitude: Some(lng),
                ..Default::default()
            });
        }
        if let Some(likers) = text(r, "favorited_by")
            .map(|s| people_of(&s))
            .filter(|l| !l.is_empty())
        {
            let who: Vec<String> = likers.iter().map(|id| name_of(id)).collect();
            m.reactions = Some(format!("❤️ {}", who.join(", ")));
        }
        ids.push(m.id.clone());
        replies.push(text(r, "reply_id").filter(|i| i != "0" && !i.is_empty()));
        messages.push(m);
    }

    // What a reply answers, and what the other person has read.
    let by_id: HashMap<&str, usize> = ids
        .iter()
        .enumerate()
        .filter_map(|(i, id)| Some((id.as_deref()?, i)))
        .collect();
    for (i, reply) in replies.iter().enumerate() {
        if let Some(&to) = reply.as_deref().and_then(|id| by_id.get(id)) {
            let who = if messages[to].from_me {
                owner.as_deref().map(&name_of)
            } else {
                messages[to].sender_name.clone()
            };
            messages[i].quote = super::quote_line(who, Some(super::words_of(&messages[to])));
        }
    }
    for r in &chat_rows {
        let (Some(read_id), Some(partner)) =
            (text(r, "read_receipt_message_id"), text(r, "user_id"))
        else {
            continue;
        };
        if let Some(&i) = by_id.get(read_id.as_str()) {
            if messages[i].from_me {
                let who = name_of(&partner);
                messages[i].receipts = Some(match when(int(r, "read_receipt_timestamp")) {
                    Some(t) => format!("{who}: Read {t} UTC"),
                    None => format!("{who}: Read"),
                });
            }
        }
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
    let mut fact = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            facts.push(Fact {
                key: k.into(),
                value: v,
            });
        }
    };
    fact("userId", owner.clone());
    if pictures > 0 {
        fact(
            "attachments",
            Some(format!(
                "{pictures} pictures, {linked} found in the application's image cache"
            )),
        );
    }
    if hidden > 0 {
        fact("hiddenMessages", Some(hidden.to_string()));
    }
    let mut contacts: Vec<Contact> = relationships
        .iter()
        .filter_map(|r| {
            let id = text(r, "user_id")?;
            (Some(&id) != owner.as_ref()).then(|| Contact {
                id,
                name: text(r, "name"),
                phone: text(r, "phone_number"),
                address_book: false,
                ..Default::default()
            })
        })
        .collect();
    let known: HashSet<String> = contacts.iter().map(|c| c.id.clone()).collect();
    for (id, n) in &names {
        if Some(id) != owner.as_ref()
            && !known.contains(id)
            && id.chars().all(|c| c.is_ascii_digit())
        {
            contacts.push(Contact {
                id: id.clone(),
                name: Some(n.clone()),
                address_book: false,
                ..Default::default()
            });
        }
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(|o| names.get(o).cloned()),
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
