//! Instagram on Android (`com.instagram.android`, and Threads, `com.instagram.threadsapp`, which keeps the
//! same store): `…/databases/direct.db`, a plain SQLite store of the direct messages the application still
//! holds in its cache.
//!
//! - `threads` (`thread_id`, `recipient_ids`, `last_activity_time`, `thread_info`, a JSON: `recipients`
//!   -- the other people, `pk`, `username`, `full_name` --, `inviter`, `thread_title`, `is_group`,
//!   `left_users`, `thread_admins`);
//! - `messages` (`user_id` is the **account's** id, `thread_id`, `timestamp` in microseconds since 1970
//!   UTC, `message_type`, `message` a JSON: `item_type`, `user_id` the *sender*, `is_sent_by_viewer`,
//!   `text`, `video_call_event` (`action`, `description`, `call_end_time`), `link`, `action_log`,
//!   `reply`...);
//! - `session` (the inbox's own state).
//!
//! **A picture's file** is in `cache/images/<hex>.clean` (the image library's disk cache, a JPEG as it came):
//! the name is `Integer.toHexString` of the Java `String.hashCode` of **`ig_cache_prefix` + the decoded
//! `ig_cache_key`** from the picture's address (`full_size_MjE2…==.2`) -- found on the 5 pictures of the
//! Android 10 image, every one linked by it.
//!
//! **Only what the cache still has**: the application loads the recent part of a conversation, so an
//! older message is not here whatever was said -- the store gives no count of what is missing. The
//! newer `ig_msys_database_*` store (the engine Messenger uses) held no message at all on the image
//! examined.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{int, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "instagram";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// A JSON read is at most this long.
const MAX_JSON: usize = 4 << 20;

/// Whether `path` is Instagram's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.instagram.android/databases/direct.db")
        || lower.ends_with("/com.instagram.threadsapp/databases/direct.db")
}

/// The name of the cache file of a picture's address: `<hex>.clean`.
pub fn cache_name(url: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
    };
    let key = crate::util::percent_decode(param("ig_cache_key")?, false);
    let prefix = param("ig_cache_prefix").unwrap_or_default();
    let hash = format!("{prefix}{key}")
        .encode_utf16()
        .fold(0u32, |h, c| h.wrapping_mul(31).wrapping_add(u32::from(c)));
    Some(format!("{hash:x}.clean"))
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

fn json(r: &Row, column: &str) -> Option<Json> {
    let s = text(r, column).filter(|s| s.len() <= MAX_JSON)?;
    serde_json::from_str(&s).ok()
}

fn str_of<'a>(j: &'a Json, key: &str) -> Option<&'a str> {
    j.get(key)?.as_str().filter(|s| !s.is_empty())
}

/// The id of a person, as the store writes it (a string or a number).
fn id_of(j: &Json, key: &str) -> Option<String> {
    match j.get(key)? {
        Json::String(s) if !s.is_empty() => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A person of a thread: the id, the name shown, the user name.
fn person(j: &Json) -> Option<(String, Option<String>, Option<String>)> {
    let id = id_of(j, "pk").or_else(|| id_of(j, "id"))?;
    let username = str_of(j, "username").map(str::to_string);
    let name = str_of(j, "full_name").map(str::to_string);
    Some((id, name, username))
}

/// The conversations and messages of `db`.
/// `cache` are the paths of the files of `cache/images/`.
pub fn read(db: &Database, cache: &[String]) -> Store {
    let by_name: HashMap<&str, &String> = cache
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?, p)))
        .collect();
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut people: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, "threads", Some("_id")) {
        let Some(key) = text(&r, "thread_id") else {
            continue;
        };
        let info = json(&r, "thread_info");
        let list = |k: &str| -> Vec<Json> {
            info.as_ref()
                .and_then(|i| i.get(k)?.as_array().cloned())
                .unwrap_or_default()
        };
        let recipients: Vec<_> = list("recipients").iter().filter_map(person).collect();
        for (id, name, username) in &recipients {
            people.insert(id.clone(), (name.clone(), username.clone()));
        }
        if let Some(who) = info
            .as_ref()
            .and_then(|i| i.get("inviter"))
            .and_then(person)
        {
            people.entry(who.0).or_insert((who.1, who.2));
        }
        let group = info
            .as_ref()
            .and_then(|i| i.get("is_group")?.as_bool())
            .unwrap_or(false);
        let title = info
            .as_ref()
            .and_then(|i| str_of(i, "thread_title"))
            .map(str::to_string)
            .or_else(|| {
                (recipients.len() == 1)
                    .then(|| recipients[0].1.clone().or_else(|| recipients[0].2.clone()))
                    .flatten()
            });
        let mut chat = Chat::new(
            key.clone(),
            if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            title,
        );
        chat.last_message = super::utc_millis(int(&r, "last_activity_time").map(|us| us / 1000));
        if group {
            chat.members = recipients
                .iter()
                .map(|(id, name, username)| Member {
                    id: id.clone(),
                    name: name.clone().or_else(|| username.clone()),
                    admin: false,
                    active: true,
                })
                .collect();
        }
        at.insert(key, chats.len());
        chats.push(chat);
    }

    let rows = super::store_rows(db, "messages", Some("_id"));
    // The account: the id the store files every message under.
    let owner = rows.iter().find_map(|r| text(r, "user_id"));
    let name_of = |id: &str| {
        people
            .get(id)
            .and_then(|(n, u)| n.clone().or_else(|| u.clone()))
    };

    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(thread)) = (int(r, "_id"), text(r, "thread_id")) else {
            continue;
        };
        let Some(j) = json(r, "message") else {
            continue;
        };
        at.entry(thread.clone()).or_insert_with(|| {
            chats.push(Chat::new(thread.clone(), ChatKind::Direct, None));
            chats.len() - 1
        });
        let sender = id_of(&j, "user_id");
        let from_me = j
            .get("is_sent_by_viewer")
            .and_then(Json::as_bool)
            .unwrap_or_else(|| sender.is_some() && sender == owner);
        let kind = str_of(&j, "item_type")
            .map(str::to_string)
            .or_else(|| text(r, "message_type"))
            .unwrap_or_default();
        let mut m = Message {
            chat: thread,
            row,
            id: id_of(&j, "item_id").or_else(|| text(r, "server_item_id")),
            from_me,
            sender_name: sender.as_deref().filter(|_| !from_me).and_then(&name_of),
            sender: sender.filter(|_| !from_me),
            sent: super::utc_millis(int(r, "timestamp").map(|us| us / 1000)),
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
        match kind.as_str() {
            "text" => {
                m.text = str_of(&j, "text").map(|t| t.chars().take(MAX_TEXT).collect());
            }
            // "link": its words, and the address it carries.
            "link" => {
                let link = j.get("link");
                m.kind = MessageKind::Link;
                let words = link.and_then(|l| str_of(l, "text"));
                let url = link
                    .and_then(|l| l.get("link_context")?.get("link_url")?.as_str())
                    .filter(|u| !u.is_empty());
                m.text = match (words, url) {
                    (Some(w), Some(u)) if w != u => Some(format!("{w}\n{u}")),
                    (Some(w), _) => Some(w.to_string()),
                    (None, Some(u)) => Some(u.to_string()),
                    _ => None,
                };
            }
            "video_call_event" => {
                m.kind = MessageKind::Call;
                let e = j.get("video_call_event");
                let action = e.and_then(|e| str_of(e, "action")).unwrap_or_default();
                m.event = Some(match action {
                    "video_call_started" => 1,
                    "video_call_ended" => 2,
                    _ => 0,
                });
                m.text = Some(
                    e.and_then(|e| str_of(e, "description"))
                        .map_or_else(|| action.to_string(), str::to_string),
                );
            }
            // A notice the application writes into the conversation ("you unsent a message").
            "action_log" => {
                m.kind = MessageKind::System;
                m.text = j
                    .get("action_log")
                    .and_then(|a| str_of(a, "description"))
                    .map(str::to_string);
            }
            // A heart sent as a message.
            "like" => m.text = Some("❤️".into()),
            // A picture: its addresses, the largest first; the file is the one the cache named.
            "media" => {
                let urls: Vec<&str> = j
                    .pointer("/media/image_versions2/candidates")
                    .and_then(Json::as_array)
                    .map(|c| c.iter().filter_map(|c| str_of(c, "url")).collect())
                    .unwrap_or_default();
                if let Some(first) = urls.first() {
                    media += 1;
                    let path = urls
                        .iter()
                        .find_map(|u| by_name.get(cache_name(u)?.as_str()).map(|p| (*p).clone()));
                    if path.is_some() {
                        media_found += 1;
                    }
                    m.kind = MessageKind::Image;
                    m.attachment = Some(Attachment {
                        path,
                        url: Some((*first).to_string()),
                        ..Default::default()
                    });
                } else {
                    m.kind = MessageKind::Other(0);
                    m.text = Some("[media]".into());
                }
            }
            other => {
                m.kind = MessageKind::Other(0);
                m.text = Some(format!("[{other}]"));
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

    let mut contacts: Vec<Contact> = people
        .iter()
        .filter(|(id, _)| Some(id.as_str()) != owner.as_deref())
        .map(|(id, (name, username))| Contact {
            id: id.clone(),
            name: name.clone(),
            push_name: username.clone(),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(&name_of),
            id: owner,
            facts: if media > 0 {
                vec![Fact {
                    key: "attachments".into(),
                    value: format!("{media_found} of {media} with a file in the image cache"),
                }]
            } else {
                Vec::new()
            },
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
