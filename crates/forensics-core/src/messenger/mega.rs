//! MEGA's chat (`mega.ios` on the iPhone, `mega.privacy.android.app` on Android): `karere-<session>.db`, the
//! store of its chat library (MEGAchat), **plain SQLite whose messages are kept decrypted**.
//!
//! - `history`: `chatid`, `msgid`, `userid` (who wrote it: the account's is `vars.my_handle`), `ts` (seconds
//!   since 1970 UTC), `type`, `updated` (an edit or a deletion: a deleted message keeps no data), `data` --
//!   the words for type 1; `0x00 0x10` then a JSON array of the files for an attachment (101: `h` the file's
//!   handle, `name`, `s` its size); `0x00 0x13`, a byte (1 a place, 0 a link) and a JSON for a message with
//!   metadata (104: `textMessage`, `extra[0]` -- `la`, `lng`, `img` the map's picture); for a call that ended
//!   (6) the call's id, **its length in seconds** (4 bytes) and why it ended (1 hung up, 3 failed); 7 a call
//!   that started; 2 a member added or removed;
//! - `chats` (`chatid`, `peer` the other person of a one-to-one, -1 a group, `title` after a zero byte),
//!   `chat_peers`, `contacts`
//!   (`userid`, `email`), `userattrs` (1 the first name, 2 the last name, as text), `chat_reactions` (`msgid`,
//!   `userid`, `reaction` an emoji), `vars` (`my_handle`, `my_email`).
//!
//! **A file is found by its handle**: the application's cache keeps the original (`Library/Caches/
//! originalV3/<handle>/<name>`), its preview (`previewsV3/<handle>`) and its miniature (`thumbnailsV3/
//! <handle>`) -- in its app group on the iPhone.

use std::collections::HashMap;

use base64::Engine;
use serde_json::Value as Json;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{blob, int, text};
use crate::sqlite::{Database, Value};

pub const APP: &str = "mega";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// A map's picture kept at most.
const MAX_PICTURE: usize = 2 << 20;

/// Whether `path` is MEGA's chat store: the application's own copy (not the notification extension's).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or_default();
    name.starts_with("karere-")
        && name.ends_with(".db")
        && (lower.contains("/library/application support/")
            || lower.contains("/mega.privacy.android.app/"))
}

/// The folder of the applications' app groups, from the store's path (iPhone).
pub fn app_groups(path: &str) -> Option<String> {
    let at = path
        .to_ascii_lowercase()
        .find("/containers/data/application/")?;
    Some(format!("{}/Containers/Shared/AppGroup", &path[..at]))
}

/// A cell as text, whether the store wrote it as text or as bytes.
fn cell_text(r: &crate::sqlite::rows::Row, col: &str) -> Option<String> {
    match r.get(col)? {
        Value::Text(t) => Some(t.clone()),
        Value::Blob(b) => String::from_utf8(b.clone()).ok(),
        Value::Int(i) => Some(i.to_string()),
        _ => None,
    }
}

/// What the cache holds of a file: the original, the preview, the miniature.
type Cached = (Option<String>, Option<String>, Option<String>);

/// The conversations and messages of `db`; `files` are the files of the cache's `originalV3/<handle>/`,
/// `previewsV3/` and `thumbnailsV3/` that exist, by their paths.
pub fn read(db: &Database, files: &[String]) -> Store {
    // handle -> (original, preview, miniature)
    let mut by_handle: HashMap<String, Cached> = HashMap::new();
    for p in files {
        let mut parts = p.rsplit('/');
        let (Some(last), Some(parent)) = (parts.next(), parts.next()) else {
            continue;
        };
        let grand = parts.next().unwrap_or_default();
        if grand.eq_ignore_ascii_case("originalV3") {
            by_handle.entry(parent.to_string()).or_default().0 = Some(p.clone());
        } else if parent.eq_ignore_ascii_case("previewsV3") {
            by_handle.entry(last.to_string()).or_default().1 = Some(p.clone());
        } else if parent.eq_ignore_ascii_case("thumbnailsV3") {
            by_handle.entry(last.to_string()).or_default().2 = Some(p.clone());
        }
    }
    let vars: HashMap<String, String> = super::store_rows(db, "vars", None)
        .iter()
        .filter_map(|r| Some((text(r, "name")?, cell_text(r, "value")?)))
        .collect();
    let me = vars.get("my_handle").cloned();
    // Names: the first and last names the store cached, else the address.
    let mut first: HashMap<String, String> = HashMap::new();
    let mut last: HashMap<String, String> = HashMap::new();
    let mut mails: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "userattrs", None) {
        let (Some(user), Some(kind), Some(v)) = (
            cell_text(&r, "userid"),
            int(&r, "type"),
            cell_text(&r, "data"),
        ) else {
            continue;
        };
        let v = v.trim().to_string();
        if v.is_empty() || v.chars().any(char::is_control) {
            continue;
        }
        match kind {
            1 => {
                first.insert(user, v);
            }
            2 => {
                last.insert(user, v);
            }
            65 => {
                mails.insert(user, v);
            }
            _ => {}
        }
    }
    for r in super::store_rows(db, "contacts", None) {
        if let (Some(u), Some(e)) = (cell_text(&r, "userid"), text(&r, "email")) {
            mails.entry(u).or_insert(e);
        }
    }
    let name_of = |u: &str| -> Option<String> {
        let full = [first.get(u), last.get(u)]
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        Some(full)
            .filter(|f| !f.is_empty())
            .or_else(|| mails.get(u).cloned())
    };
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    for r in super::store_rows(db, "chat_peers", None) {
        if let (Some(c), Some(u)) = (cell_text(&r, "chatid"), cell_text(&r, "userid")) {
            members.entry(c).or_default().push(u);
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, "chats", None) {
        let Some(id) = cell_text(&r, "chatid") else {
            continue;
        };
        let peer = int(&r, "peer").filter(|p| *p != -1).map(|p| p.to_string());
        let (kind, name) = match &peer {
            Some(p) => (ChatKind::Direct, name_of(p)),
            // The title is written after a zero byte.
            None => (
                ChatKind::Group,
                cell_text(&r, "title")
                    .map(|t| t.trim_start_matches('\0').trim().to_string())
                    .filter(|t| !t.is_empty()),
            ),
        };
        let mut chat = Chat::new(id.clone(), kind, name);
        chat.created = super::utc_millis(
            int(&r, "ts_created")
                .filter(|t| *t > 0)
                .and_then(|t| t.checked_mul(1000)),
        );
        chat.archived = int(&r, "archived") == Some(1);
        if kind == ChatKind::Group {
            chat.members = members
                .get(&id)
                .into_iter()
                .flatten()
                .map(|u| Member {
                    id: u.clone(),
                    name: name_of(u),
                    admin: false,
                    active: true,
                })
                .collect();
        }
        at.insert(id, chats.len());
        chats.push(chat);
    }
    let mut reacted: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
    for r in super::store_rows(db, "chat_reactions", None) {
        if let (Some(c), Some(m), Some(u), Some(e)) = (
            cell_text(&r, "chatid"),
            cell_text(&r, "msgid"),
            cell_text(&r, "userid"),
            text(&r, "reaction"),
        ) {
            let who = if Some(&u) == me.as_ref() {
                "me".to_string()
            } else {
                name_of(&u).unwrap_or(u)
            };
            reacted.entry((c, m)).or_default().push((e, who));
        }
    }
    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for (n, r) in super::store_rows(db, "history", None).iter().enumerate() {
        let (Some(chat), Some(id)) = (cell_text(r, "chatid"), cell_text(r, "msgid")) else {
            continue;
        };
        if !at.contains_key(&chat) {
            at.insert(chat.clone(), chats.len());
            chats.push(Chat::new(chat.clone(), ChatKind::Group, None));
        }
        let user = cell_text(r, "userid");
        let from_me = user.is_some() && user == me;
        let code = int(r, "type").unwrap_or(0);
        let data: &[u8] = blob(r, "data").unwrap_or_default();
        let updated = int(r, "updated").unwrap_or(0);
        let mut m = Message {
            chat: chat.clone(),
            row: n as i64 + 1,
            id: Some(id.clone()),
            from_me,
            sender_name: (!from_me)
                .then(|| user.as_deref().and_then(&name_of))
                .flatten(),
            sender: (!from_me).then(|| user.clone()).flatten(),
            sent: super::utc_millis(
                int(r, "ts")
                    .filter(|t| *t > 0)
                    .and_then(|t| t.checked_mul(1000)),
            ),
            kind: MessageKind::Text,
            text: None,
            status: None,
            starred: false,
            event: Some(code),
            attachment: None,
            quote: None,
            reactions: reacted
                .get(&(chat.clone(), id.clone()))
                .and_then(|s| super::reactions_text(s)),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        // The JSON of an attachment or of a message with metadata, after its two (or three) bytes.
        let json = |skip: usize| {
            data.get(skip..)
                .and_then(|j| serde_json::from_slice::<Json>(j).ok())
        };
        match code {
            1 => {
                if data.is_empty() && updated != 0 {
                    // Deleted by its sender: the store keeps that it was, not what it said.
                    m.kind = MessageKind::Deleted;
                } else {
                    m.text = Some(
                        String::from_utf8_lossy(data)
                            .chars()
                            .take(MAX_TEXT)
                            .collect(),
                    );
                    if updated != 0 {
                        m.edits = Some("edited (the earlier text is not kept)".into());
                    }
                }
            }
            101 | 105 => {
                let node = json(2).and_then(|j| j.as_array().and_then(|a| a.first().cloned()));
                media += 1;
                let handle = node
                    .as_ref()
                    .and_then(|n| n.get("h")?.as_str().map(str::to_string));
                let name = node
                    .as_ref()
                    .and_then(|n| n.get("name")?.as_str().map(str::to_string));
                let cached = handle
                    .as_ref()
                    .and_then(|h| by_handle.get(h))
                    .cloned()
                    .unwrap_or_default();
                let path = cached.0.or(cached.1.clone());
                if path.is_some() || cached.2.is_some() {
                    media_found += 1;
                }
                let lower = name.clone().unwrap_or_default().to_ascii_lowercase();
                m.kind = if code == 105 {
                    MessageKind::Audio
                } else if [".jpg", ".jpeg", ".png", ".gif", ".heic", ".webp"]
                    .iter()
                    .any(|e| lower.ends_with(e))
                {
                    MessageKind::Image
                } else if [".mp4", ".mov", ".m4v"].iter().any(|e| lower.ends_with(e)) {
                    MessageKind::Video
                } else {
                    MessageKind::Document
                };
                m.attachment = Some(Attachment {
                    path,
                    thumbnail: cached.2,
                    title: name,
                    size: node.as_ref().and_then(|n| n.get("s")?.as_u64()),
                    ..Default::default()
                });
            }
            104 => {
                // `0x00 0x13`, then what the metadata is: 1 a place.
                let meta = json(3);
                let words = meta
                    .as_ref()
                    .and_then(|j| j.get("textMessage")?.as_str().map(str::to_string));
                let extra = meta.as_ref().and_then(|j| j.pointer("/extra/0").cloned());
                let num = |k: &str| {
                    extra.as_ref().and_then(|e| match e.get(k)? {
                        Json::String(s) => s.parse::<f64>().ok(),
                        Json::Number(n) => n.as_f64(),
                        _ => None,
                    })
                };
                if data.get(2) == Some(&1) {
                    m.kind = MessageKind::Location;
                    let picture = extra
                        .as_ref()
                        .and_then(|e| e.get("img")?.as_str().map(str::to_string))
                        .filter(|s| s.len() <= MAX_PICTURE * 2)
                        .and_then(|s| {
                            let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
                            base64::engine::general_purpose::STANDARD.decode(clean).ok()
                        })
                        .filter(|b| b.len() <= MAX_PICTURE);
                    m.attachment = Some(Attachment {
                        latitude: num("la").filter(|v| v.abs() <= 90.0),
                        longitude: num("lng").filter(|v| v.abs() <= 180.0),
                        url: words.clone(),
                        thumbnail_data: picture.map(std::sync::Arc::from),
                        ..Default::default()
                    });
                } else {
                    m.kind = MessageKind::Link;
                    m.text = words;
                }
            }
            6 => {
                m.kind = MessageKind::Call;
                let secs = data
                    .get(8..12)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .filter(|s| *s > 0);
                let why = match data.get(12) {
                    Some(1) => "ended",
                    Some(3) => "failed",
                    Some(_) | None => "ended",
                };
                m.text = Some(format!(
                    "call {why}{}",
                    secs.map(|s| format!(", {s} s")).unwrap_or_default()
                ));
            }
            7 => {
                m.kind = MessageKind::Call;
                m.text = Some("call started".into());
            }
            2 => {
                m.kind = MessageKind::System;
                let who = data
                    .get(..8)
                    .map(|b| i64::from_le_bytes(b.try_into().unwrap_or([0; 8])).to_string());
                m.text = Some(format!(
                    "members changed{}",
                    who.as_deref()
                        .and_then(&name_of)
                        .map(|n| format!(": {n}"))
                        .unwrap_or_default()
                ));
            }
            3 => {
                m.kind = MessageKind::System;
                m.text = Some("history cleared".into());
            }
            c => {
                m.kind = MessageKind::System;
                m.text = Some(format!("event {c}"));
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
    if let Some(e) = vars.get("my_email") {
        facts.push(Fact {
            key: "email".into(),
            value: e.clone(),
        });
    }
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file in the application's cache"),
        });
    }
    let mut ids: Vec<String> = first
        .keys()
        .chain(last.keys())
        .chain(mails.keys())
        .cloned()
        .collect();
    ids.sort();
    ids.dedup();
    let contacts: Vec<Contact> = ids
        .into_iter()
        .filter(|u| Some(u) != me.as_ref())
        .map(|u| Contact {
            name: name_of(&u),
            id: u,
            ..Default::default()
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            name: me.as_deref().and_then(&name_of),
            id: me,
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
