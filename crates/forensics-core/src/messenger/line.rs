//! LINE on Android (`jp.naver.line.android`): `…/databases/naver_line` (the conversations), `contact`
//! (the people), both plain SQLite. **On iOS** (`read_ios`): `…/PrivateStore/P_<mid>/Messages/Line.sqlite`, a
//! Core Data store (`ZMESSAGE`: `ZSENDER` is a `ZUSER` and **null for the owner's**, `ZCONTENTTYPE`, `ZTEXT`,
//! `ZTIMESTAMP` in ms; a call's or a reply's details in `ZCONTENTMETADATA`, an `NSKeyedArchiver` dictionary).
//!
//! - `chat_history`: one row per message. `chat_id` is the conversation (`u…` one person, `c…` a
//!   group, `r…` a room), **`from_mid` is empty for a message the owner sent** and the sender's id for
//!   a received one; `content` the words (`NULL` for a picture or a place); `created_time` and
//!   `delivered_time` are text, milliseconds since 1970 UTC; **`attachement_type` is the kind of
//!   content** (LINE's own `ContentType`: 0 text, 1 picture, 2 video, 3 audio, 6 call, 7 sticker,
//!   13 contact, 14 file, 15 place) -- `type` is the row's own (1 a message, 4 a call, 33 an event of the
//!   application: no message); `location_*` a place (the coordinates times 10^6); `parameter` is
//!   *tab-separated* pairs: a call's `TYPE` (`A` audio, `V` video), `DURATION` (ms) and `RESULT`, a
//!   reply's `message_relation_server_message_id` (the `server_id` of the message it answers);
//! - `reactions` (`server_message_id`, `member_id`, `reaction_type`, `reaction_time_millis`);
//! - `chat` (`chat_id`, `chat_name`, `owner_mid`), `groups`; `contact` -> `contacts`
//!   (`mid`, `profile_name`, `overridden_name` the name the owner gave).
//!
//! **A picture is `files/chats/<chat_id>/messages/<id>`** on the shared storage -- `<id>` the row's own
//! `id` --, its miniature `<id>.thumb`: a link the store states, nothing guessed. The pictures the
//! owner saved to the gallery (`Pictures/LINE/<time>.jpg`) are copies, not linked.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "line";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Where a conversation's files are, under the shared storage.
pub const CHATS_UNDER_MEDIA: &str = "Android/data/jp.naver.line.android/files/chats";

/// Whether `path` is LINE's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/jp.naver.line.android/databases/naver_line")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// A row's text column holding milliseconds.
fn millis(r: &Row, column: &str) -> Option<i64> {
    let v = r.get(column)?;
    match v {
        crate::sqlite::Value::Int(i) => Some(*i),
        crate::sqlite::Value::Text(t) => t.trim().parse().ok(),
        _ => None,
    }
    .filter(|ms| *ms > 0)
}

/// The tab-separated `name value name value ...` of a row's `parameter`.
fn parameters(r: &Row) -> HashMap<String, String> {
    let p = text(r, "parameter").unwrap_or_default();
    let parts: Vec<&str> = p.split('\t').collect();
    parts
        .chunks(2)
        .filter(|c| c.len() == 2 && !c[0].is_empty())
        .map(|c| (c[0].to_string(), c[1].to_string()))
        .collect()
}

/// The conversations and messages of `naver_line`. `contacts` is the `contact` store (the names),
/// `files` the files of `CHATS_UNDER_MEDIA`'s conversations that exist, by their paths.
pub fn read_android(db: &Database, contacts: Option<&Database>, files: &[String]) -> Store {
    // Who is who.
    let mut names: HashMap<String, String> = HashMap::new();
    let mut people: Vec<Contact> = Vec::new();
    if let Some(c) = contacts {
        for r in super::store_rows(c, "contacts", None) {
            let Some(mid) = text(&r, "mid") else { continue };
            let given = text(&r, "overridden_name").filter(|n| !n.trim().is_empty());
            let own = text(&r, "profile_name").filter(|n| !n.trim().is_empty());
            if let Some(n) = given.clone().or_else(|| own.clone()) {
                names.insert(mid.clone(), n);
            }
            people.push(Contact {
                id: mid,
                name: given,
                push_name: own,
                ..Default::default()
            });
        }
    }
    let name_of = |mid: &str| names.get(mid).cloned();

    let rows = super::store_rows(db, "chat_history", Some("id"));
    // The account: the conversation holding nothing but the application's own events is the
    // owner's own (LINE's "my memo"): its id is the owner's.
    let mut kinds: HashMap<String, (usize, usize)> = HashMap::new();
    for r in &rows {
        if let Some(c) = text(r, "chat_id") {
            let e = kinds.entry(c).or_default();
            e.0 += 1;
            e.1 += usize::from(int(r, "type") == Some(33));
        }
    }
    let own_chats: Vec<&String> = kinds
        .iter()
        .filter(|(_, (all, events))| all == events)
        .map(|(c, _)| c)
        .collect();
    let owner = (own_chats.len() == 1).then(|| own_chats[0].clone());

    // The conversations.
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let group_names: HashMap<String, String> = super::store_rows(db, "groups", None)
        .into_iter()
        .filter_map(|r| Some((text(&r, "id")?, text(&r, "name")?)))
        .collect();
    for r in super::store_rows(db, "chat", None) {
        let Some(key) = text(&r, "chat_id") else {
            continue;
        };
        if Some(&key) == owner.as_ref() {
            continue;
        }
        let kind = match key.chars().next() {
            Some('c' | 'r') => ChatKind::Group,
            _ => ChatKind::Direct,
        };
        let name = text(&r, "chat_name")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| group_names.get(&key).cloned())
            .or_else(|| name_of(&key));
        let mut chat = Chat::new(key.clone(), kind, name);
        chat.archived = int(&r, "is_archived") == Some(1);
        chat.last_message = super::utc_millis(millis(&r, "last_created_time"));
        at.insert(key, chats.len());
        chats.push(chat);
    }

    // What each message said, by its `server_id`, for the replies; the reactions to each.
    let said: HashMap<String, (bool, Option<String>)> = rows
        .iter()
        .filter_map(|r| {
            Some((
                text(r, "server_id")?,
                (
                    text(r, "from_mid").is_none_or(|m| m.is_empty()),
                    text(r, "content"),
                ),
            ))
        })
        .collect();
    let mut reacted: HashMap<String, Vec<String>> = HashMap::new();
    for r in super::store_rows(db, "reactions", None) {
        if let (Some(msg), Some(who), Some(kind)) = (
            text(&r, "server_message_id"),
            text(&r, "member_id"),
            text(&r, "reaction_type"),
        ) {
            let by = if Some(&who) == owner.as_ref() {
                "me".to_string()
            } else {
                name_of(&who).unwrap_or(who)
            };
            reacted.entry(msg).or_default().push(format!("{kind} {by}"));
        }
    }

    let by_path: HashMap<&str, &String> = files
        .iter()
        .filter_map(|p| Some((p.split("/chats/").nth(1)?, p)))
        .collect();
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        // An event of the application is no message.
        if int(r, "type") == Some(33) {
            continue;
        }
        let (Some(row), Some(chat)) = (int(r, "id"), text(r, "chat_id")) else {
            continue;
        };
        if !at.contains_key(&chat) {
            at.insert(chat.clone(), chats.len());
            chats.push(Chat::new(chat.clone(), ChatKind::Direct, name_of(&chat)));
        }
        let sender = text(r, "from_mid").filter(|m| !m.is_empty());
        let from_me = sender.is_none();
        let server_id = text(r, "server_id");
        let params = parameters(r);
        let content = int(r, "attachement_type").unwrap_or(0);
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: server_id.clone(),
            from_me,
            sender_name: sender.as_deref().and_then(&name_of),
            sender,
            sent: super::utc_millis(millis(r, "created_time")),
            kind: MessageKind::Text,
            text: text(r, "content").map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: server_id
                .as_ref()
                .and_then(|s| reacted.get(s))
                .map(|v| v.join("; ")),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if from_me {
            if let Some(d) = millis(r, "delivered_time") {
                m.receipts = super::utc_millis(Some(d)).map(|t| format!("Delivered {t} UTC"));
            }
        }
        if let Some((mine, words)) = params
            .get("message_relation_server_message_id")
            .filter(|s| !s.is_empty())
            .and_then(|s| said.get(s))
        {
            let by = if *mine {
                "me".to_string()
            } else {
                m.chat.clone()
            };
            let by = if *mine {
                by
            } else {
                name_of(&m.chat).unwrap_or(by)
            };
            m.quote = Some(format!("{by}: {}", words.clone().unwrap_or_default()));
        }
        match content {
            1..=3 | 14 => {
                m.kind = match content {
                    1 => MessageKind::Image,
                    2 => MessageKind::Video,
                    3 => MessageKind::Audio,
                    _ => MessageKind::Document,
                };
                media += 1;
                let id = format!("{chat}/messages/{row}");
                let path = by_path.get(id.as_str()).map(|p| (*p).clone());
                let thumb = by_path
                    .get(format!("{id}.thumb").as_str())
                    .map(|p| (*p).clone());
                if path.is_some() || thumb.is_some() {
                    media_found += 1;
                }
                // A picture sent from the phone names the file it was taken from (`attachement_local_uri`,
                // a path of the shared storage): kept, the engine finds it in the extraction.
                let sent_from = text(r, "attachement_local_uri")
                    .filter(|p| p.starts_with('/') && !p.contains(".."));
                m.attachment = Some(Attachment {
                    path: path.or(sent_from),
                    thumbnail: thumb,
                    size: int(r, "attachement_image_size").and_then(|s| u64::try_from(s).ok()),
                    ..Default::default()
                });
            }
            6 => {
                m.kind = MessageKind::Call;
                let video = params.get("TYPE").is_some_and(|t| t == "V");
                let secs = params
                    .get("DURATION")
                    .and_then(|d| d.parse::<i64>().ok())
                    .map(|ms| ms / 1000);
                let result = params.get("RESULT").map_or("", String::as_str);
                m.text = Some(format!(
                    "call: {}{}{}",
                    if video { "video" } else { "audio" },
                    secs.map(|s| format!(", {s} s")).unwrap_or_default(),
                    if result.is_empty() || result == "NORMAL" {
                        String::new()
                    } else {
                        format!(", {}", result.to_lowercase())
                    }
                ));
            }
            15 => {
                m.kind = MessageKind::Location;
                let coord = |c: &str| {
                    int(r, c)
                        .filter(|v| *v != 0)
                        .map(|v| v as f64 / 1_000_000.0)
                };
                m.attachment = Some(Attachment {
                    latitude: coord("location_latitude"),
                    longitude: coord("location_longitude"),
                    title: text(r, "location_address").or_else(|| text(r, "location_name")),
                    ..Default::default()
                });
            }
            0 => {}
            7 => m.kind = MessageKind::Sticker,
            13 => m.kind = MessageKind::Contact,
            other => m.kind = MessageKind::Other(other),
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
            value: format!("{media_found} of {media} with a file in the volume"),
        });
    }
    people.retain(|p| Some(&p.id) != owner.as_ref());
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(&name_of),
            id: owner,
            facts,
        },
        chats,
        contacts: people,
        messages,
        pictures: Vec::new(),
    }
}

// ---- iOS ---------------------------------------------------------------------------------------

/// Whether `path` is LINE's store on iOS: `…/PrivateStore/P_<mid>/Messages/Line.sqlite` in the app group.
pub fn is_ios_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/privatestore/p_") && lower.ends_with("/messages/line.sqlite")
}

/// The owner's id: `P_<mid>` in the store's path.
pub fn ios_account(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase();
    let at = lower.find("/privatestore/p_")? + "/privatestore/p_".len();
    let rest = &path[at..];
    rest.split('/').next().filter(|m| !m.is_empty())
}

/// The folder the pictures of the app group are in (`…/Application Support/PrivateStore/P_<mid>`).
pub fn ios_folder(path: &str) -> Option<&str> {
    path.rfind("/Messages/").map(|i| &path[..i])
}

/// The keys and values of a message's `ZCONTENTMETADATA` (an `NSKeyedArchiver` dictionary: a call's `TYPE`,
/// `DURATION`, `RESULT`, a reply's `replyOriginalMessageId`).
fn archived(blob: &[u8]) -> HashMap<String, String> {
    let Ok(doc) = crate::util::plist_value(blob) else {
        return HashMap::new();
    };
    let Some(ka) = crate::keyed_archive::KeyedArchive::new(&doc) else {
        return HashMap::new();
    };
    let Some(root) = ka.root() else {
        return HashMap::new();
    };
    ka.fields(root)
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_string(), ka.string(Some(v))?)))
        .collect()
}

/// The conversations and messages of an iPhone's `Line.sqlite`. `owner` is the account's id (from the path),
/// `files` the files of `Message Attachments/<chat>/` and `Message Thumbnails/<chat>/` that exist: **a
/// picture is `<chat id>/<message id>.<extension>`**, its miniature the same under `Message Thumbnails`.
pub fn read_ios(db: &Database, owner: Option<&str>, files: &[String]) -> Store {
    let users = super::store_rows(db, "ZUSER", Some("Z_PK"));
    let mut mids: HashMap<i64, String> = HashMap::new();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut people: Vec<Contact> = Vec::new();
    for u in &users {
        let (Some(pk), Some(mid)) = (int(u, "Z_PK"), text(u, "ZMID")) else {
            continue;
        };
        mids.insert(pk, mid.clone());
        let given = text(u, "ZCUSTOMNAME").or_else(|| text(u, "ZADDRESSBOOKNAME"));
        let own = text(u, "ZNAME");
        if let Some(n) = given.clone().or_else(|| own.clone()) {
            names.insert(mid.clone(), n);
        }
        if Some(mid.as_str()) != owner {
            people.push(Contact {
                id: mid,
                name: given,
                push_name: own,
                ..Default::default()
            });
        }
    }
    let group_names: HashMap<String, String> = super::store_rows(db, "ZGROUP", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((text(&r, "ZID")?, text(&r, "ZNAME")?)))
        .collect();
    let mut chats: Vec<Chat> = Vec::new();
    let mut chat_key: HashMap<i64, String> = HashMap::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for c in super::store_rows(db, "ZCHAT", Some("Z_PK")) {
        let (Some(pk), Some(mid)) = (int(&c, "Z_PK"), text(&c, "ZMID")) else {
            continue;
        };
        let group = matches!(mid.chars().next(), Some('c' | 'r'));
        let own_notes = int(&c, "ZTYPE") == Some(100) || Some(mid.as_str()) == owner;
        let name = group_names
            .get(&mid)
            .cloned()
            .or_else(|| names.get(&mid).cloned())
            .or_else(|| own_notes.then(|| "Keep (the owner's own notes)".to_string()));
        let mut chat = Chat::new(
            mid.clone(),
            if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name,
        );
        chat.unread = int(&c, "ZUNREAD").map_or(0, |n| n.max(0) as u32);
        chat_key.insert(pk, mid.clone());
        at.insert(mid, chats.len());
        chats.push(chat);
    }

    let rows = super::store_rows(db, "ZMESSAGE", Some("Z_PK"));
    let said: HashMap<String, (bool, Option<String>)> = rows
        .iter()
        .filter_map(|r| {
            Some((
                text(r, "ZID")?,
                (int(r, "ZSENDER").is_none(), text(r, "ZTEXT")),
            ))
        })
        .collect();
    // `<chat>/<id>` -> the file, apart for the pictures and their miniatures.
    let mut pictures_of: HashMap<String, &String> = HashMap::new();
    let mut thumbs_of: HashMap<String, &String> = HashMap::new();
    for f in files {
        let mut parts = f.rsplit('/');
        let (Some(name), Some(chat)) = (parts.next(), parts.next()) else {
            continue;
        };
        let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
        let key = format!("{chat}/{stem}");
        if f.contains("/Message Thumbnails/") {
            thumbs_of.insert(key, f);
        } else {
            pictures_of.insert(key, f);
        }
    }
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(chat_pk)) = (int(r, "Z_PK"), int(r, "ZCHAT")) else {
            continue;
        };
        let Some(chat) = chat_key.get(&chat_pk).cloned() else {
            continue;
        };
        let sender_pk = int(r, "ZSENDER");
        let from_me = sender_pk.is_none();
        let sender = sender_pk.and_then(|p| mids.get(&p).cloned());
        let meta = r
            .get("ZCONTENTMETADATA")
            .and_then(|v| match v {
                crate::sqlite::Value::Blob(b) => Some(archived(b)),
                _ => None,
            })
            .unwrap_or_default();
        let id = text(r, "ZID");
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: id.clone(),
            from_me,
            sender_name: sender.as_deref().and_then(&|m: &str| names.get(m).cloned()),
            sender: sender.filter(|_| !from_me),
            sent: super::utc_millis(int(r, "ZTIMESTAMP").filter(|t| *t > 0)),
            kind: MessageKind::Text,
            text: text(r, "ZTEXT").map(|t| t.chars().take(MAX_TEXT).collect()),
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
        if let Some((mine, words)) = meta.get("replyOriginalMessageId").and_then(|q| said.get(q)) {
            let by = if *mine {
                "me".to_string()
            } else {
                at.get(&chat)
                    .and_then(|i| chats[*i].name.clone())
                    .unwrap_or_default()
            };
            m.quote = Some(format!("{by}: {}", words.clone().unwrap_or_default()));
        }
        match int(r, "ZCONTENTTYPE").unwrap_or(0) {
            0 => {}
            t @ (1 | 2 | 3 | 14) => {
                m.kind = match t {
                    1 => MessageKind::Image,
                    2 => MessageKind::Video,
                    3 => MessageKind::Audio,
                    _ => MessageKind::Document,
                };
                media += 1;
                let key = id.as_ref().map(|i| format!("{chat}/{i}"));
                let path = key
                    .as_ref()
                    .and_then(|k| pictures_of.get(k))
                    .map(|p| (*p).clone());
                let thumb = key
                    .as_ref()
                    .and_then(|k| thumbs_of.get(k))
                    .map(|p| (*p).clone());
                if path.is_some() || thumb.is_some() {
                    media_found += 1;
                }
                let inline = match r.get("ZTHUMBNAIL") {
                    Some(crate::sqlite::Value::Blob(b)) if !b.is_empty() => {
                        Some(std::sync::Arc::<[u8]>::from(b.to_vec()))
                    }
                    _ => None,
                };
                m.attachment = Some(Attachment {
                    path,
                    thumbnail: thumb,
                    thumbnail_data: inline,
                    ..Default::default()
                });
            }
            6 => {
                m.kind = MessageKind::Call;
                let secs = meta
                    .get("DURATION")
                    .and_then(|d| d.parse::<i64>().ok())
                    .map(|ms| ms / 1000);
                let video = meta.get("TYPE").is_some_and(|t| t == "V");
                m.text = Some(format!(
                    "call: {}{}",
                    if video { "video" } else { "audio" },
                    secs.map(|s| format!(", {s} s")).unwrap_or_default()
                ));
            }
            // A place: its address is the words (after a tab).
            100 | 15 => {
                m.kind = MessageKind::Location;
                let coord = |c: &str| match r.get(c) {
                    Some(crate::sqlite::Value::Real(f)) if *f != 0.0 => Some(*f),
                    _ => None,
                };
                m.attachment = Some(Attachment {
                    latitude: coord("ZLATITUDE"),
                    longitude: coord("ZLONGITUDE"),
                    title: m.text.as_deref().map(|t| t.trim().to_string()),
                    ..Default::default()
                });
                m.text = None;
            }
            7 => m.kind = MessageKind::Sticker,
            13 => m.kind = MessageKind::Contact,
            other => m.kind = MessageKind::Other(other),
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
            value: format!("{media_found} of {media} with a file or a miniature"),
        });
    }
    people.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.and_then(|o| names.get(o).cloned()),
            id: owner.map(str::to_string),
            facts,
        },
        chats,
        contacts: people,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
