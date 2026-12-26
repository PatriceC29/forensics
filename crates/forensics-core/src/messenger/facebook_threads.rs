//! Facebook Messenger on Android before the "msys" mailbox (`com.facebook.orca`, version 219 of 2020):
//! `…/databases/threads_db2`, a plain SQLite store.
//!
//! - `messages`: `msg_id`, `thread_key` (`ONE_TO_ONE:<id>:<id>`), `text`, `sender` (a JSON: `user_key`
//!   `FACEBOOK:<id>`, `name`), `timestamp_ms` (UTC), `msg_type` (0 a message, 8 a notice of the
//!   application, 9 a call -- `generic_admin_message_extensible_data`: `event`, `video`,
//!   **`call_duration` in seconds** --, -1 the placeholder row a conversation begins with), `attachments` a
//!   JSON array (`fbid`, `mime_type`, `filename`, `file_size`, `urls`: the server's addresses), `shares` (a
//!   live location: its `href` is a map link with the coordinates), `snippet`;
//! - `thread_users` (`user_key`, `name`, `username`).
//!
//! The account is not in the store: the application names its other databases after it
//! (`omnistore_<id>_v01.db`, `call_logs_db_<id>`). **A picture saved with "Save" is
//! `Pictures/Messenger/received_<fbid>.jpeg`**: the attachment's own identifier names it.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub use super::facebook::APP;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Messenger's older message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/com.facebook.orca/databases/threads_db2")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The account's id from the names of the application's databases (`omnistore_<id>_v01.db`,
/// `call_logs_db_<id>`, `tincan_db_<id>`).
pub fn owner_of(names: &[String]) -> Option<String> {
    names.iter().find_map(|n| {
        let rest = n
            .strip_prefix("omnistore_")
            .map(|r| r.split('_').next().unwrap_or_default())
            .or_else(|| n.strip_prefix("call_logs_db_"))
            .or_else(|| n.strip_prefix("tincan_db_"))?;
        (rest.len() >= 5 && rest.bytes().all(|b| b.is_ascii_digit())).then(|| rest.to_string())
    })
}

fn json_of(cell: Option<String>) -> Option<Json> {
    serde_json::from_str(&cell?).ok()
}

/// The coordinates of a map link (`…maps.google.com/maps?q=35.66%2C-78.88…`, itself percent-encoded in
/// the link Facebook wraps it in).
fn map_point(href: &str) -> Option<(f64, f64)> {
    // Undone twice: the wrapper's own query, then the map's.
    let once = crate::util::percent_decode(href, false);
    let twice = crate::util::percent_decode(&once, false);
    let at = twice.find("maps?q=")? + "maps?q=".len();
    let rest = &twice[at..];
    let q = rest.split(['&', '#']).next()?;
    let (lat, lon) = q.split_once(',')?;
    let (lat, lon) = (
        lat.trim().parse::<f64>().ok()?,
        lon.trim().parse::<f64>().ok()?,
    );
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)).then_some((lat, lon))
}

/// The conversations and messages of `db`; `owner` is the account's id ([`owner_of`]), `files` the files
/// of `Pictures/Messenger/` that exist, by their paths.
pub fn read(db: &Database, owner: Option<&str>, files: &[String]) -> Store {
    let by_stem: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| {
            let name = p.rsplit('/').next()?;
            let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
            Some((stem.to_string(), p))
        })
        .collect();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    let me = owner.map(|o| format!("FACEBOOK:{o}"));
    for r in super::store_rows(db, "thread_users", Some("_id")) {
        let Some(key) = text(&r, "user_key") else {
            continue;
        };
        let name = text(&r, "name").filter(|n| !n.is_empty());
        if let Some(n) = &name {
            names.insert(key.clone(), n.clone());
        }
        if Some(&key) != me.as_ref() {
            contacts.push(Contact {
                id: key.strip_prefix("FACEBOOK:").unwrap_or(&key).to_string(),
                name,
                push_name: text(&r, "username").filter(|n| !n.is_empty()),
                ..Default::default()
            });
        }
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for r in super::store_rows(db, "messages", Some("_id")) {
        let (Some(row), Some(thread)) = (int(&r, "_id"), text(&r, "thread_key")) else {
            continue;
        };
        let sent_ms = int(&r, "timestamp_ms").filter(|t| *t > 0);
        // The placeholder a conversation begins with.
        let code = int(&r, "msg_type").unwrap_or(0);
        if code == -1 || sent_ms.is_none() {
            continue;
        }
        if !at.contains_key(&thread) {
            // `ONE_TO_ONE:<a>:<b>`: the other person is the one who is not the account.
            let other = thread.strip_prefix("ONE_TO_ONE:").and_then(|ids| {
                ids.split(':')
                    .find(|id| Some(format!("FACEBOOK:{id}")) != me)
                    .map(|id| format!("FACEBOOK:{id}"))
            });
            at.insert(thread.clone(), chats.len());
            chats.push(Chat::new(
                thread.clone(),
                ChatKind::Direct,
                other.and_then(|o| names.get(&o).cloned()),
            ));
        }
        let sender = json_of(text(&r, "sender"));
        let sender_key = sender
            .as_ref()
            .and_then(|s| s.get("user_key")?.as_str().map(str::to_string));
        let from_me = sender_key.is_some() && sender_key == me;
        let mut m = Message {
            chat: thread.clone(),
            row,
            id: text(&r, "msg_id"),
            from_me,
            sender: (!from_me)
                .then(|| {
                    sender_key
                        .as_deref()
                        .map(|k| k.strip_prefix("FACEBOOK:").unwrap_or(k).to_string())
                })
                .flatten(),
            sender_name: (!from_me)
                .then(|| {
                    sender
                        .as_ref()
                        .and_then(|s| s.get("name")?.as_str().map(str::to_string))
                        .or_else(|| sender_key.as_ref().and_then(|k| names.get(k).cloned()))
                })
                .flatten(),
            sent: super::utc_millis(sent_ms),
            kind: MessageKind::Text,
            text: text(&r, "text")
                .filter(|t| !t.is_empty())
                .map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: Some(code),
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        match code {
            0 => {}
            8 => m.kind = MessageKind::System,
            9 => {
                let info = json_of(text(&r, "generic_admin_message_extensible_data"));
                let video = info
                    .as_ref()
                    .and_then(|i| i.get("video")?.as_bool())
                    .unwrap_or(false);
                let secs = info
                    .as_ref()
                    .and_then(|i| i.get("call_duration")?.as_i64())
                    .filter(|s| *s > 0);
                m.kind = MessageKind::Call;
                m.text = Some(format!(
                    "call: {}{}",
                    if video { "video" } else { "audio" },
                    secs.map(|s| format!(", {s} s")).unwrap_or_default()
                ));
            }
            other => {
                m.kind = MessageKind::Other(other);
            }
        }
        // A picture or a file.
        if let Some(a) = json_of(text(&r, "attachments"))
            .and_then(|a| a.as_array().and_then(|a| a.first().cloned()))
        {
            media += 1;
            let mime = a
                .get("mime_type")
                .and_then(Json::as_str)
                .unwrap_or_default();
            m.kind = if mime.starts_with("image/") {
                MessageKind::Image
            } else if mime.starts_with("video/") {
                MessageKind::Video
            } else if mime.starts_with("audio/") {
                MessageKind::Audio
            } else {
                MessageKind::Document
            };
            let fbid = a
                .get("fbid")
                .or_else(|| a.get("id"))
                .and_then(Json::as_str)
                .filter(|f| f.bytes().all(|b| b.is_ascii_digit()));
            let path = fbid
                .and_then(|f| by_stem.get(&format!("received_{f}")))
                .map(|p| (*p).clone());
            if path.is_some() {
                media_found += 1;
            }
            // The server's address of the full picture: `urls` is a JSON object whose values are JSON.
            let url = a
                .get("urls")
                .and_then(Json::as_str)
                .and_then(|u| serde_json::from_str::<Json>(u).ok())
                .and_then(|u| {
                    let one = u
                        .get("FULL_SCREEN")
                        .or_else(|| u.as_object()?.values().next())?;
                    let inner: Json = serde_json::from_str(one.as_str()?).ok()?;
                    inner.get("src")?.as_str().map(str::to_string)
                });
            m.attachment = Some(Attachment {
                path,
                url,
                title: a.get("filename").and_then(Json::as_str).map(str::to_string),
                size: a.get("file_size").and_then(Json::as_u64),
                ..Default::default()
            });
        } else if let Some(share) =
            json_of(text(&r, "shares")).and_then(|s| s.as_array().and_then(|a| a.first().cloned()))
        {
            // A location shared live: the map's link carries the point.
            if let Some((lat, lon)) = share.get("href").and_then(Json::as_str).and_then(map_point) {
                m.kind = MessageKind::Location;
                m.text = share
                    .get("description")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .or(m.text.take());
                m.attachment = Some(Attachment {
                    latitude: Some(lat),
                    longitude: Some(lon),
                    title: share.get("name").and_then(Json::as_str).map(str::to_string),
                    ..Default::default()
                });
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
        facts.push(super::Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file in Pictures/Messenger"),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: owner.map(str::to_string),
            name: me.as_ref().and_then(|m| names.get(m).cloned()),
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
