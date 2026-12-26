//! MeWe on Android (`com.mewe`): `…/databases/app_v3.db` (`app_database` in 2020), a plain SQLite store
//! (Room).
//!
//! - `CHAT_THREAD` (`id`, `name`, `chatType` `USERCHAT`, `groupId`, `participantIds`) and
//!   `CHAT_THREAD_PARTICIPANT` (`id`, `chatThreadId`, `name`, `handle`, `isOwner`);
//! - `CHAT_MESSAGE`: `threadId`, `ownerId` / `ownerName`, **`currentUserMessage`** 1 for the owner's,
//!   `createdAt` in seconds since 1970 UTC, `textPlain`, `attachmentType` (`PHOTO`...), `attachmentUrl`
//!   (`/api/v2/photo/<token>/{imageSize}/image`), `attachmentName`, `eventType` and `callWithVideo` /
//!   `callDuration` for a call, `deleted`, `editedAt`, `replyId` / `replyText` / `replyAuthorName` for a
//!   reply, `messageType`;
//! - `EMOJI_CHAT_MESSAGE` (`chatMessageId`, `key` -- `orange_heart` --, `count`, `userReacted`).
//!
//! **A place** is a link in the words (`https://www.openstreetmap.org/?mlat=..&mlon=..`). **A picture's
//! file** is in the image library's disk cache, `cache/image_manager_disk_cache/<hash>.0`, **the hash being
//! the SHA-256 of the address the application loaded**: `https://img.mewe.com` and the store's path with
//! `{imageSize}` replaced by the size shown (`800x800` in a conversation, `400x400` a thumbnail, `300x300` in the version of 2020; a profile
//! picture `150x150`) -- found by hashing the store's addresses and comparing with the cache's files.

use std::collections::HashMap;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, PictureOwner,
    PictureSource, ProfilePicture, Store,
};
use crate::sqlite::rows::{int, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "mewe";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// The host the application loads its pictures from.
const HOST: &str = "https://img.mewe.com";
/// The cache's folder, under the application's own.
pub const CACHE_FOLDER: &str = "cache/image_manager_disk_cache";

/// Whether `path` is MeWe's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    // `app_database` is the same Room store in the version of 2020 (6.0).
    lower.ends_with("/com.mewe/databases/app_v3.db")
        || lower.ends_with("/com.mewe/databases/app_database")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The cache file holding what `path` (a store's address with `{imageSize}`) shows, among `files` by
/// name, for the first of `sizes` that is there.
fn cached(path: &str, sizes: &[&str], by_name: &HashMap<String, &String>) -> Option<String> {
    sizes.iter().find_map(|size| {
        let url = format!("{HOST}{}", path.replace("{imageSize}", size));
        by_name
            .get(&super::glide::cache_name(&url))
            .map(|p| (*p).clone())
    })
}

/// The coordinates of a place a message shares as a map link.
fn place(words: &str) -> Option<(f64, f64)> {
    let query = words.split_once('?')?.1;
    let get = |key: &str| {
        query
            .split(['&', ' '])
            .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
            .and_then(|v| v.parse::<f64>().ok())
    };
    Some((get("mlat")?, get("mlon")?)).filter(|(la, lo)| la.abs() <= 90.0 && lo.abs() <= 180.0)
}

fn emoji_of(key: &str) -> String {
    match key {
        "orange_heart" => "🧡".into(),
        "heart" | "red_heart" => "❤️".into(),
        "thumbs_up" | "+1" => "👍".into(),
        other => other.replace('_', " "),
    }
}

/// The conversations and messages of `db`; `cache` are the files of [`CACHE_FOLDER`], by their paths.
pub fn read(db: &Database, cache: &[String]) -> Store {
    let by_name: HashMap<String, &String> = cache
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let participants = super::store_rows(db, "CHAT_THREAD_PARTICIPANT", None);
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for t in super::store_rows(db, "CHAT_THREAD", None) {
        let Some(id) = text(&t, "id") else { continue };
        let group = text(&t, "chatType").is_some_and(|k| k != "USERCHAT");
        let mut chat = Chat::new(
            id.clone(),
            if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            text(&t, "name"),
        );
        chat.last_message =
            super::utc_millis(int(&t, "lastMessageAt").and_then(|s| s.checked_mul(1000)));
        chat.unread = int(&t, "unread").map_or(0, |n| n.max(0) as u32);
        if group {
            chat.members = participants
                .iter()
                .filter(|p| text(p, "chatThreadId").as_deref() == Some(id.as_str()))
                .filter_map(|p| {
                    Some(Member {
                        id: text(p, "id")?,
                        name: text(p, "name"),
                        admin: int(p, "isAdmin") == Some(1),
                        active: true,
                    })
                })
                .collect();
        }
        at.insert(id, chats.len());
        chats.push(chat);
    }

    let rows = super::store_rows(db, "CHAT_MESSAGE", None);
    let mut reactions: HashMap<String, Vec<String>> = HashMap::new();
    for e in super::store_rows(db, "EMOJI_CHAT_MESSAGE", None) {
        if let (Some(msg), Some(key)) = (text(&e, "chatMessageId"), text(&e, "key")) {
            let count = int(&e, "count").unwrap_or(1);
            let who = if int(&e, "userReacted") == Some(1) {
                "me".to_string()
            } else {
                // A conversation of two: the other person.
                text(&e, "chatMessageId")
                    .and_then(|m| {
                        rows.iter()
                            .find(|r| text(r, "id").as_deref() == Some(m.as_str()))
                    })
                    .and_then(|r| text(r, "threadId"))
                    .and_then(|t| at.get(&t).and_then(|i| chats[*i].name.clone()))
                    .unwrap_or_default()
            };
            let who = if count > 1 {
                format!("{who} x{count}")
            } else {
                who
            };
            reactions
                .entry(msg)
                .or_default()
                .push(format!("{} {who}", emoji_of(&key)).trim().to_string());
        }
    }

    let mut owner: Option<(String, Option<String>)> = None;
    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in rows.iter().enumerate() {
        let (Some(id), Some(thread)) = (text(r, "id"), text(r, "threadId")) else {
            continue;
        };
        if !at.contains_key(&thread) {
            at.insert(thread.clone(), chats.len());
            chats.push(Chat::new(thread.clone(), ChatKind::Direct, None));
        }
        let from_me = int(r, "currentUserMessage") == Some(1) || int(r, "authorIsOwner") == Some(1);
        let author = text(r, "ownerId");
        if from_me && owner.is_none() {
            owner = author.clone().map(|a| (a, text(r, "ownerName")));
        }
        let words: Option<String> =
            text(r, "textPlain").map(|t| t.chars().take(MAX_TEXT).collect());
        let mut m = Message {
            chat: thread,
            row: n as i64 + 1,
            id: Some(id.clone()),
            from_me,
            sender_name: (!from_me).then(|| text(r, "ownerName")).flatten(),
            sender: author.filter(|_| !from_me),
            sent: super::utc_millis(int(r, "createdAt").and_then(|s| s.checked_mul(1000))),
            kind: MessageKind::Text,
            text: words.clone(),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: reactions.get(&id).map(|v| v.join("; ")),
            edits: int(r, "editedAt")
                .filter(|e| *e > 0)
                .and_then(|e| super::utc_millis(e.checked_mul(1000)))
                .map(|t| format!("edited {t} UTC")),
            receipts: None,
            forwarded: None,
        };
        if let Some(reply) = text(r, "replyId") {
            let who = if text(r, "replyAuthorId") == owner.as_ref().map(|o| o.0.clone()) {
                "me".to_string()
            } else {
                text(r, "replyAuthorName").unwrap_or_default()
            };
            let _ = reply;
            m.quote = Some(format!(
                "{who}: {}",
                text(r, "replyText").unwrap_or_default()
            ));
        }
        let attachment = text(r, "attachmentType").unwrap_or_default();
        if let Some(event) = text(r, "eventType").filter(|e| !e.is_empty()) {
            m.kind = MessageKind::Call;
            let secs = int(r, "callDuration").filter(|d| *d > 0);
            m.text = Some(format!(
                "call: {}{}, {}",
                if int(r, "callWithVideo") == Some(1) {
                    "video"
                } else {
                    "audio"
                },
                secs.map(|s| format!(", {s} s")).unwrap_or_default(),
                event.to_lowercase()
            ));
        } else if attachment == "PHOTO" {
            media += 1;
            m.kind = MessageKind::Image;
            let path = text(r, "attachmentUrl")
                .and_then(|u| cached(&u, &["800x800", "400x400", "300x300"], &by_name));
            if path.is_some() {
                media_found += 1;
            }
            m.attachment = Some(Attachment {
                path,
                title: text(r, "attachmentName"),
                ..Default::default()
            });
        } else if let Some((lat, lon)) = words.as_deref().and_then(place) {
            m.kind = MessageKind::Location;
            m.attachment = Some(Attachment {
                latitude: Some(lat),
                longitude: Some(lon),
                ..Default::default()
            });
        } else if text(r, "documentName").is_some() {
            m.kind = MessageKind::Document;
        }
        if int(r, "deleted") == Some(1) {
            m.kind = MessageKind::Deleted;
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));

    // The people and their pictures (the address of a profile picture is `…/profile/{imageSize}/<id>?…`).
    let mut contacts: Vec<Contact> = Vec::new();
    let mut pictures: Vec<ProfilePicture> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut person =
        |r: &Row, id_col: &str, avatar_col: &str, name_col: &str, handle: Option<String>| {
            let Some(id) = text(r, id_col) else { return };
            if !seen.insert(id.clone()) {
                return;
            }
            let is_owner = owner.as_ref().is_some_and(|(o, _)| *o == id);
            if let Some(path) = text(r, avatar_col).and_then(|a| cached(&a, &["150x150"], &by_name))
            {
                pictures.push(ProfilePicture {
                    owner: if is_owner {
                        PictureOwner::Account
                    } else {
                        PictureOwner::Contact
                    },
                    key: if is_owner { String::new() } else { id.clone() },
                    source: PictureSource::Path(vec![path]),
                });
            }
            if !is_owner {
                contacts.push(Contact {
                    id,
                    name: text(r, name_col),
                    push_name: handle,
                    ..Default::default()
                });
            }
        };
    for p in &participants {
        person(p, "id", "avatar", "name", text(p, "handle"));
    }
    for r in &rows {
        person(
            r,
            "ownerId",
            "ownerAvatar",
            "ownerName",
            text(r, "ownerHandle"),
        );
    }

    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file in the image cache"),
        });
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: owner.as_ref().map(|o| o.0.clone()),
            name: owner.and_then(|o| o.1),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

// ---- iOS ---------------------------------------------------------------------------------------

/// Whether `path` is MeWe's store on iOS: the data container's `Documents/sgrouplesdb.sqlite`.
pub fn is_ios_database(path: &str) -> bool {
    path.to_lowercase()
        .replace('\\', "/")
        .ends_with("/documents/sgrouplesdb.sqlite")
}

/// The data container's folder (above `Documents/`).
pub fn container_of(path: &str) -> Option<&str> {
    path.rfind("/Documents/").map(|i| &path[..i])
}

/// Seconds between 1970-01-01 and Core Data's reference date.
const COCOA: i64 = 978_307_200;

/// The conversations and messages of an iPhone's `sgrouplesdb.sqlite`, a Core Data store: `ZCHATMESSAGE`
/// (`ZTHREADID` the conversation, `ZSENDER` a user's id, `ZISSENDEROWNER`, `ZDATE` seconds since 2001,
/// `ZTEXT`, `ZREPLYTARGET` the row of the message answered, `ZCALLDURATION`), `ZCHATATTACHMENT`
/// (`ZCHATMESSAGE`, `ZATYPE`, `ZFILENAME`, `ZURL`), `ZUSER` (`ZUSERID`, `ZNAME`, `ZCURRENTUSER` the
/// account). **A row an answer points to is the copy the application keeps of the message answered**
/// (its own `ZMESSAGEID` is the answer's): it is the quote, not a message. The pictures' files are in
/// an image cache whose keys are not the addresses the store holds: not linked.
pub fn read_ios(db: &Database) -> Store {
    let users = super::store_rows(db, "ZUSER", Some("Z_PK"));
    let mut names: HashMap<String, String> = HashMap::new();
    let mut owner: Option<String> = None;
    for u in &users {
        let Some(id) = text(u, "ZUSERID") else {
            continue;
        };
        if let Some(n) = text(u, "ZNAME") {
            names.insert(id.clone(), n);
        }
        if int(u, "ZCURRENTUSER") == Some(1) {
            owner = Some(id);
        }
    }
    let name_of = |id: &str| names.get(id).cloned();
    let rows = super::store_rows(db, "ZCHATMESSAGE", Some("Z_PK"));
    let stubs: std::collections::HashSet<i64> =
        rows.iter().filter_map(|r| int(r, "ZREPLYTARGET")).collect();
    let by_pk: HashMap<i64, &crate::sqlite::rows::Row> = rows
        .iter()
        .filter_map(|r| Some((int(r, "Z_PK")?, r)))
        .collect();
    let attachments = super::store_rows(db, "ZCHATATTACHMENT", Some("Z_PK"));

    // The other person of each conversation: who talks in it and is not the account.
    let mut others: HashMap<String, String> = HashMap::new();
    for r in &rows {
        if let (Some(t), Some(s)) = (text(r, "ZTHREADID"), text(r, "ZSENDER")) {
            if Some(&s) != owner.as_ref() && int(r, "ZISSENDEROWNER") != Some(1) {
                others.entry(t).or_insert(s);
            }
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let mut media = 0usize;
    for r in &rows {
        let (Some(row), Some(thread)) = (int(r, "Z_PK"), text(r, "ZTHREADID")) else {
            continue;
        };
        if stubs.contains(&row) {
            continue;
        }
        if !at.contains_key(&thread) {
            let name = others.get(&thread).and_then(|o| name_of(o));
            at.insert(thread.clone(), chats.len());
            chats.push(Chat::new(thread.clone(), ChatKind::Direct, name));
        }
        let sender = text(r, "ZSENDER");
        let from_me = int(r, "ZISSENDEROWNER") == Some(1) || (sender.is_some() && sender == owner);
        let words: Option<String> = text(r, "ZTEXT").map(|t| t.chars().take(MAX_TEXT).collect());
        let mut m = Message {
            chat: thread.clone(),
            row,
            id: text(r, "ZMESSAGEID"),
            from_me,
            sender_name: sender.as_deref().filter(|_| !from_me).and_then(&name_of),
            sender: sender.filter(|_| !from_me),
            sent: int(r, "ZDATE")
                .or_else(|| crate::sqlite::rows::real(r, "ZDATE").map(|f| f as i64))
                .and_then(|s| super::utc_millis(s.checked_add(COCOA)?.checked_mul(1000))),
            kind: MessageKind::Text,
            text: words.clone(),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: super::utc_millis(
                int(r, "ZEDITEDDATE")
                    .filter(|d| *d > 0)
                    .and_then(|s| s.checked_add(COCOA)?.checked_mul(1000)),
            )
            .map(|t| format!("edited {t} UTC")),
            receipts: None,
            forwarded: None,
        };
        if let Some(target) = int(r, "ZREPLYTARGET").and_then(|p| by_pk.get(&p)) {
            // The copy has no sender of its own: the message it copies (`ZREPLYMESSAGEID`) has.
            let original = text(target, "ZREPLYMESSAGEID")
                .and_then(|id| {
                    rows.iter()
                        .find(|x| text(x, "ZMESSAGEID").as_deref() == Some(id.as_str()))
                })
                .unwrap_or(target);
            let author = text(original, "ZSENDER").or_else(|| text(target, "ZSENDER"));
            let mine =
                int(original, "ZISSENDEROWNER") == Some(1) || (author.is_some() && author == owner);
            let who = if mine {
                "me".to_string()
            } else {
                author.as_deref().and_then(&name_of).unwrap_or_default()
            };
            m.quote = Some(format!(
                "{who}: {}",
                text(target, "ZTEXT").unwrap_or_default()
            ));
        }
        if let Some(a) = attachments
            .iter()
            .find(|a| int(a, "ZCHATMESSAGE") == Some(row))
        {
            media += 1;
            m.kind = match text(a, "ZATYPE").as_deref() {
                Some("video") => MessageKind::Video,
                Some("audio") => MessageKind::Audio,
                Some("document" | "file") => MessageKind::Document,
                _ => MessageKind::Image,
            };
            m.attachment = Some(Attachment {
                title: text(a, "ZFILENAME"),
                ..Default::default()
            });
        } else if let Some(secs) = int(r, "ZCALLDURATION").filter(|d| *d > 0) {
            m.kind = MessageKind::Call;
            m.text = Some(format!(
                "call: {}, {secs} s",
                if int(r, "ZCALLHASVIDEO") == Some(1) {
                    "video"
                } else {
                    "audio"
                }
            ));
        } else if let Some((lat, lon)) = words.as_deref().and_then(place) {
            m.kind = MessageKind::Location;
            m.attachment = Some(Attachment {
                latitude: Some(lat),
                longitude: Some(lon),
                ..Default::default()
            });
        }
        if int(r, "ZDELETEDBYSENDER") == Some(1) {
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
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!(
                "0 of {media} with a file (the image cache's keys are not the store's addresses)"
            ),
        });
    }
    let mut contacts: Vec<Contact> = users
        .iter()
        .filter_map(|u| {
            let id = text(u, "ZUSERID")?;
            (Some(&id) != owner.as_ref() && others.values().any(|o| *o == id)).then(|| Contact {
                name: text(u, "ZNAME"),
                push_name: text(u, "ZHANDLE"),
                id,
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
