//! Slack on Android (`com.Slack`): `…/databases/org_<team>`, a plain SQLite store of one workspace.
//!
//! - `messages`: `ts` (`<seconds>.<counter>`: the message's own id **and** its time, seconds since 1970
//!   UTC), `channel_id`, `user_id`, `subtype` (`CHANNEL_JOIN`, `HUDDLE_THREAD`... -- `NULL` a message),
//!   `thread_ts`, `message_json` (Slack's API object: `text` in Slack's markup, `files`, `reactions`
//!   `[{name, users, count}]`, `edited`);
//! - `conversation` (`conversation_id`, `name_or_user` -- a channel's name, a direct conversation's *user id*
//!   --, `type` `PUBLIC` / `PRIVATE` / `DM` / `MPDM`), `users` (`id`, `name`, `profile_real_name`),
//!   `userRole` (**the account's user id**), `teams`.
//!
//! **A picture's file** is `cache/slack_image_cache/org_<team>/<SHA-256 of its address>.1`: the address is
//! the file's `url_private`, else its largest miniature (`thumb_1024` ... `thumb_64`). The message history
//! kept is the plan's (a free workspace keeps 90 days): older messages are not here.

use std::collections::HashMap;

use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use super::slack::plain;
use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub use super::slack::APP;
/// The cache's folder, under the application's own (`org_<team>` inside).
pub const CACHE_FOLDER: &str = "cache/slack_image_cache";

/// Whether `path` is a Slack workspace store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/com.slack/databases/org_")
        && !lower.ends_with("-wal")
        && !lower.ends_with("-shm")
        && !lower.ends_with("-journal")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The workspace's name in the store's file name (`org_T0123`).
pub fn workspace_of(path: &str) -> Option<&str> {
    path.rsplit('/').next().filter(|n| n.starts_with("org_"))
}

/// The address of a file's picture the application loaded, best first.
fn addresses(file: &Json) -> Vec<String> {
    let mut out = Vec::new();
    for key in [
        "url_private",
        "thumb_1024",
        "thumb_960",
        "thumb_800",
        "thumb_720",
        "thumb_480",
        "thumb_360",
        "thumb_160",
        "thumb_80",
        "thumb_64",
    ] {
        if let Some(u) = file
            .get(key)
            .and_then(Json::as_str)
            .filter(|u| !u.is_empty())
        {
            out.push(u.to_string());
        }
    }
    out
}

/// The time of a Slack timestamp (`1714584962.419299`).
fn when(ts: &str) -> Option<String> {
    let (secs, _) = ts.split_once('.').unwrap_or((ts, ""));
    super::utc_millis(secs.parse::<i64>().ok()?.checked_mul(1000))
}

/// The conversations and messages of `db`; `cache` are the files of the workspace's cache folder, by
/// their paths.
pub fn read(db: &Database, cache: &[String]) -> Store {
    let by_name: HashMap<String, &String> = cache
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let users = super::store_rows(db, "users", None);
    let mut names: HashMap<String, String> = HashMap::new();
    for u in &users {
        if let Some(id) = text(u, "id") {
            let name = text(u, "profile_display_name")
                .filter(|n| !n.trim().is_empty())
                .or_else(|| text(u, "profile_real_name"))
                .or_else(|| text(u, "name"));
            if let Some(n) = name {
                names.insert(id, n);
            }
        }
    }
    let owner = super::store_rows(db, "userRole", None)
        .iter()
        .find_map(|r| text(r, "user_id"));
    let mut channel_names: HashMap<String, String> = HashMap::new();
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for c in super::store_rows(db, "conversation", None) {
        let (Some(id), Some(label), Some(kind)) = (
            text(&c, "conversation_id"),
            text(&c, "name_or_user"),
            text(&c, "type"),
        ) else {
            continue;
        };
        let direct = kind == "DM";
        let name = if direct {
            names.get(&label).cloned().or(Some(label.clone()))
        } else {
            channel_names.insert(id.clone(), label.clone());
            Some(label)
        };
        let mut chat = Chat::new(
            id.clone(),
            if direct {
                ChatKind::Direct
            } else {
                ChatKind::Group
            },
            name,
        );
        chat.hidden = int(&c, "is_open") == Some(0);
        at.insert(id, chats.len());
        chats.push(chat);
    }

    let rows = super::store_rows(db, "messages", None);
    let parent_text: HashMap<(String, String), Option<String>> = rows
        .iter()
        .filter_map(|r| {
            let json: Json = serde_json::from_str(&text(r, "message_json")?).ok()?;
            Some((
                (text(r, "channel_id")?, text(r, "ts")?),
                json.get("text").and_then(Json::as_str).map(str::to_string),
            ))
        })
        .collect();
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in rows.iter().enumerate() {
        let (Some(channel), Some(ts)) = (text(r, "channel_id"), text(r, "ts")) else {
            continue;
        };
        let Some(json) =
            text(r, "message_json").and_then(|j| serde_json::from_str::<Json>(&j).ok())
        else {
            continue;
        };
        if !at.contains_key(&channel) {
            at.insert(channel.clone(), chats.len());
            chats.push(Chat::new(channel.clone(), ChatKind::Direct, None));
        }
        let user = text(r, "user_id").or_else(|| json.get("user")?.as_str().map(str::to_string));
        let from_me = user.is_some() && user == owner;
        let words = json
            .get("text")
            .and_then(Json::as_str)
            .map(|t| plain(t, &names, &channel_names))
            .filter(|t| !t.trim().is_empty());
        let mut m = Message {
            chat: channel.clone(),
            row: n as i64 + 1,
            id: Some(ts.clone()),
            from_me,
            sender_name: user
                .as_deref()
                .filter(|_| !from_me)
                .and_then(|u| names.get(u).cloned()),
            sender: user.filter(|_| !from_me),
            sent: when(&ts),
            kind: MessageKind::Text,
            text: words,
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: json
                .get("edited")
                .and_then(|e| e.get("ts")?.as_str())
                .and_then(when)
                .map(|t| format!("edited {t} UTC")),
            receipts: None,
            forwarded: None,
        };
        match text(r, "subtype").as_deref() {
            Some("CHANNEL_JOIN") | Some("UNKNOWN") => m.kind = MessageKind::System,
            Some("HUDDLE_THREAD") => {
                m.kind = MessageKind::Call;
                m.text = Some("huddle".into());
            }
            _ => {}
        }
        // A reply: the message the thread starts with.
        if let Some(parent) = text(r, "thread_ts").filter(|t| *t != ts) {
            if let Some(words) = parent_text.get(&(channel.clone(), parent)) {
                m.quote = Some(plain(
                    words.as_deref().unwrap_or_default(),
                    &names,
                    &channel_names,
                ));
            }
        }
        if let Some(rs) = json.get("reactions").and_then(Json::as_array) {
            let parts: Vec<String> = rs
                .iter()
                .filter_map(|x| {
                    let name = x.get("name")?.as_str()?;
                    let who: Vec<String> = x
                        .get("users")
                        .and_then(Json::as_array)
                        .map(|us| {
                            us.iter()
                                .filter_map(Json::as_str)
                                .map(|u| {
                                    if Some(u) == owner.as_deref() {
                                        "me".to_string()
                                    } else {
                                        names.get(u).cloned().unwrap_or_else(|| u.to_string())
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(format!(":{name}: {}", who.join(", ")).trim().to_string())
                })
                .collect();
            m.reactions = (!parts.is_empty()).then(|| parts.join("; "));
        }
        if let Some(file) = json
            .get("files")
            .and_then(Json::as_array)
            .and_then(|f| f.first())
        {
            media += 1;
            let mime = file
                .get("mimetype")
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
            let path = addresses(file).iter().find_map(|u| {
                by_name
                    .get(&format!("{:x}.1", Sha256::digest(u.as_bytes())))
                    .map(|p| (*p).clone())
            });
            if path.is_some() {
                media_found += 1;
            }
            m.attachment = Some(Attachment {
                path,
                url: file
                    .get("url_private")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                title: file.get("name").and_then(Json::as_str).map(str::to_string),
                size: file.get("size").and_then(Json::as_u64),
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
    let mut contacts: Vec<Contact> = users
        .iter()
        .filter_map(|u| {
            let id = text(u, "id")?;
            (Some(&id) != owner.as_ref() && id != "USLACKBOT").then(|| Contact {
                name: names.get(&id).cloned(),
                push_name: text(u, "name"),
                id,
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_ref().and_then(|o| names.get(o).cloned()),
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
