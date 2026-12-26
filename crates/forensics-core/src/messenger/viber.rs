//! Viber, on an iPhone (`com.viber`) and on Android (`com.viber.voip`).
//!
//! **iPhone**: `…/Shared/AppGroup/<uuid>/com.viber/database/Contacts.data`, a Core Data store.
//! `ZVIBERMESSAGE` (`ZDATE` seconds since 2001 UTC, `ZSTATE` `received` or what the owner sent,
//! `ZTEXT`, `ZSYSTEMTYPE` `systemCallLog` / `customLocation` / `formatted` -- a bot's message, a JSON
//! list of parts --, `ZCALLTYPE`, `ZMETADATA` and `ZCLIENTMETADATA` JSON: `fileInfo`, `quote`,
//! `interlocutorReaction`), `ZCONVERSATION` (`ZINTERLOCUTOR` the person, `ZNAME`), `ZMEMBER` (the people),
//! `ZPHONENUMBER` (a received message's `ZPHONENUMINDEX` is its sender's), `ZATTACHMENT` (`ZNAME` the file's name,
//! `ZFILESIZE`, `ZTYPE`) and `ZVIBERLOCATION`. A picture's file is `Documents/Attachments/<ZNAME>`
//! in the application's *data* container, its preview `com.viber/AttachmentsPreview/<ZNAME>` beside
//! the store.
//!
//! **Android**: `…/com.viber.voip/databases/viber_messages`, a plain SQLite store: `messages`
//! (`msg_date` milliseconds, `send_type` 1 the owner's, `participant_id`, `body` -- a content address for
//! a picture, `call` words for a call --, `extra_uri`, `extra_mime`, `extra_duration` a call's seconds,
//! `location_lat` / `location_lng` in ten millionths of a degree, `likes_count`, `my_reaction`, `msg_info`
//! JSON with the `quote`, `deleted`), `conversations`, `participants`, `participants_info`. The pictures are
//! on the shared storage, `Android/data/com.viber.voip/files/`: `.image/IMG-<md5>-V.jpg` and
//! `.thumbnails/IMG-<md5>-V.jpg`, **the MD5 being that of the last segment of the content address**
//! (`extra_uri` for the picture, `body` for the miniature), a link found by hashing every segment of
//! the store and comparing with the file names.

use std::collections::{HashMap, HashSet};

use md5::{Digest, Md5};
use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{deleted_rows, int, real, text, text_of, Row};
use crate::sqlite::Database;

pub const APP: &str = "viber";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Seconds between 1970-01-01 and Core Data's reference date.
const COCOA: f64 = 978_307_200.0;
/// A JSON blob read at most this big.
const MAX_JSON: usize = 1 << 20;
/// The folder of an Android phone's pictures, under the shared storage.
pub const ANDROID_FILES_UNDER_MEDIA: &str = "Android/data/com.viber.voip/files";

/// Whether `path` is Viber's store on an iPhone.
pub fn is_ios_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.viber/database/contacts.data")
}

/// Whether `path` is Viber's store on Android.
pub fn is_android_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.viber.voip/databases/viber_messages")
}

/// The application's folder on Android (above `databases/`).
pub fn android_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The folder an iPhone's store keeps its previews beside (`…/com.viber/`).
pub fn ios_folder(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let at = lower.rfind("/database/")?;
    Some(&path[..at])
}

fn json(b: Option<&[u8]>) -> Option<Json> {
    let b = b.filter(|b| b.len() <= MAX_JSON)?;
    serde_json::from_slice(b).ok()
}

fn json_text(r: &Row, col: &str) -> Option<Json> {
    match r.get(col)? {
        crate::sqlite::Value::Blob(b) => json(Some(b)),
        crate::sqlite::Value::Text(t) => json(Some(t.as_bytes())),
        _ => None,
    }
}

/// The text of a bot's formatted message (`[{"Type":"txt","Text":…},{"Type":"btn","Caption":…}]`).
fn formatted_text(raw: &str) -> Option<String> {
    let parts: Vec<Json> = serde_json::from_str(raw.get(..MAX_JSON.min(raw.len()))?).ok()?;
    let words: Vec<String> = parts
        .iter()
        .filter(|p| p.get("Type").and_then(Json::as_str) == Some("txt"))
        .filter_map(|p| p.get("Text")?.as_str().map(String::from))
        .collect();
    (!words.is_empty()).then(|| words.join("\n"))
}

/// A call's words (`outgoing_viber_with_video`, `missed_call_video`) as a short sentence.
fn call_words(code: &str) -> String {
    let video = code.contains("video");
    let way = if code.contains("missed") {
        "missed"
    } else if code.contains("outgoing") {
        "outgoing"
    } else if code.contains("incoming") {
        "incoming"
    } else {
        "call"
    };
    format!("{way} {} call", if video { "video" } else { "audio" })
}

/// `quote` of a message's JSON: who and what it quotes.
fn quote_of(info: &Json, name_of: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let q = info.get("quote")?;
    let words = q.get("text").and_then(Json::as_str).map(String::from);
    let who = q
        .get("name")
        .and_then(Json::as_str)
        .map(String::from)
        .or_else(|| name_of(q.get("memberID")?.as_str()?));
    super::quote_line(who, words)
}

// ---- iPhone -----------------------------------------------------------------

/// The files of an iPhone's pictures that exist: the full pictures (the data container's
/// `Documents/Attachments`) and their previews (`AttachmentsPreview`), by their paths.
#[derive(Default)]
pub struct IosFiles {
    pub full: Vec<String>,
    pub previews: Vec<String>,
}

fn by_name(paths: &[String]) -> HashMap<&str, &String> {
    paths
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?, p)))
        .collect()
}

/// The conversations and messages of an iPhone's `Contacts.data`.
pub fn read_ios(db: &Database, files: &IosFiles) -> Store {
    let members: HashMap<i64, Row> = super::store_rows(db, "ZMEMBER", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "Z_PK")?, r)))
        .collect();
    let member_name = |pk: i64| {
        members.get(&pk).and_then(|m| {
            text(m, "ZDISPLAYFULLNAME")
                .filter(|n| !n.trim().is_empty())
                .or_else(|| text(m, "ZNAME").filter(|n| !n.trim().is_empty()))
        })
    };
    // The phone numbers: a received message names its sender's.
    let numbers: HashMap<i64, (i64, String)> = super::store_rows(db, "ZPHONENUMBER", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "Z_PK")?, (int(&r, "ZMEMBER")?, text(&r, "ZPHONE")?))))
        .collect();
    let attachments: HashMap<i64, Row> = super::store_rows(db, "ZATTACHMENT", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "Z_PK")?, r)))
        .collect();
    let locations: HashMap<i64, Row> = super::store_rows(db, "ZVIBERLOCATION", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "ZMESSAGE")?, r)))
        .collect();

    let mut chats: Vec<Chat> = Vec::new();
    let mut at_of: HashMap<i64, usize> = HashMap::new();
    let mut partner_of: HashMap<i64, i64> = HashMap::new();
    for r in super::store_rows(db, "ZCONVERSATION", Some("Z_PK")) {
        let Some(pk) = int(&r, "Z_PK") else { continue };
        let partner = int(&r, "ZINTERLOCUTOR");
        if let Some(p) = partner {
            partner_of.insert(pk, p);
        }
        let group = text(&r, "ZGROUPID").is_some() && partner.is_none();
        let name = text(&r, "ZNAME")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| partner.and_then(member_name));
        let mut chat = Chat::new(
            format!("viber-{pk}"),
            if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name,
        );
        chat.unread = int(&r, "ZUNREADCOUNT").map_or(0, |n| n.max(0) as u32);
        at_of.insert(pk, chats.len());
        chats.push(chat);
    }

    let live = super::store_rows(db, "ZVIBERMESSAGE", Some("Z_PK"));
    let live_keys: HashSet<(i64, i64)> = live
        .iter()
        .filter_map(|r| {
            Some((
                int(r, "ZCONVERSATION")?,
                (real(r, "ZDATE")? * 1000.0) as i64,
            ))
        })
        .collect();
    let mut seen: HashSet<(i64, i64)> = HashSet::new();
    let carved: Vec<Row> = deleted_rows(db, "ZVIBERMESSAGE", Some("Z_PK"), super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| match (int(r, "ZCONVERSATION"), real(r, "ZDATE")) {
            (Some(c), Some(d)) => {
                let key = (c, (d * 1000.0) as i64);
                !live_keys.contains(&key) && seen.insert(key)
            }
            _ => false,
        })
        .collect();

    let full = by_name(&files.full);
    let previews = by_name(&files.previews);
    let (mut pictures, mut linked) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let Some(conv) = int(r, "ZCONVERSATION") else {
            continue;
        };
        let Some(&at) = at_of.get(&conv) else {
            continue;
        };
        let row = match (int(r, "Z_PK"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        let state = text(r, "ZSTATE").unwrap_or_default();
        let from_me = state != "received";
        let partner = partner_of.get(&conv).copied();
        let sender_pk = int(r, "ZPHONENUMINDEX")
            .and_then(|p| numbers.get(&p))
            .map(|(m, _)| *m)
            .or(partner);
        let sender_name = (!from_me)
            .then(|| sender_pk.and_then(member_name))
            .flatten();
        let system = text(r, "ZSYSTEMTYPE").unwrap_or_default();
        let meta = json_text(r, "ZMETADATA");
        let client = json_text(r, "ZCLIENTMETADATA");
        let raw = text_of(r.get("ZTEXT"), MAX_TEXT).filter(|t| !t.is_empty());
        let mut m = Message {
            chat: chats[at].key.clone(),
            row,
            id: int(r, "ZSEQ").map(|s| s.to_string()),
            from_me,
            sender: (!from_me)
                .then(|| sender_pk.map(|p| format!("member-{p}")))
                .flatten(),
            sender_name,
            sent: real(r, "ZDATE")
                .filter(|d| *d > 0.0)
                .and_then(|d| super::utc_millis(Some(((d + COCOA) * 1000.0) as i64))),
            kind: MessageKind::Text,
            text: raw.clone(),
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
        if system == "formatted" {
            m.text = raw.as_deref().and_then(formatted_text).or(raw);
        } else if system == "systemCallLog" {
            m.kind = MessageKind::Call;
            m.text = Some(call_words(&text(r, "ZCALLTYPE").unwrap_or_default()));
        } else if system == "customLocation" || int(r, "ZLOCATION").is_some() {
            let place = int(r, "Z_PK").and_then(|pk| locations.get(&pk));
            m.kind = MessageKind::Location;
            m.attachment = Some(Attachment {
                title: place.and_then(|p| text(p, "ZADDRESS")).or_else(|| {
                    meta.as_ref()?
                        .get("locationInfo")?
                        .get("address")?
                        .as_str()
                        .map(String::from)
                }),
                latitude: place
                    .and_then(|p| real(p, "ZLATITUDE"))
                    .filter(|l| *l != 0.0),
                longitude: place
                    .and_then(|p| real(p, "ZLONGITUDE"))
                    .filter(|l| *l != 0.0),
                ..Default::default()
            });
        } else if let Some(a) = int(r, "ZATTACHMENT").and_then(|a| attachments.get(&a)) {
            let kind = text(a, "ZTYPE").unwrap_or_default();
            // A file name: nothing that could leave the folder.
            let name = text(a, "ZNAME")
                .filter(|n| !n.is_empty())
                .or_else(|| text(a, "ZFILENAME"))
                .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains(".."));
            if kind == "picture" {
                pictures += 1;
                m.kind = MessageKind::Image;
                let big = name
                    .as_deref()
                    .and_then(|n| full.get(n))
                    .map(|p| (*p).clone());
                let small = name
                    .as_deref()
                    .and_then(|n| previews.get(n))
                    .map(|p| (*p).clone());
                // Only the preview was kept: it is the picture the application has.
                let (path, thumbnail) = match (big, small) {
                    (None, Some(p)) => (Some(p), None),
                    both => both,
                };
                if path.is_some() {
                    linked += 1;
                }
                m.attachment = Some(Attachment {
                    path,
                    thumbnail,
                    title: name,
                    size: int(a, "ZFILESIZE").and_then(|s| u64::try_from(s).ok()),
                    ..Default::default()
                });
            } else if kind == "sticker" {
                m.kind = MessageKind::Sticker;
            }
        }
        if let Some(info) = &meta {
            m.quote = quote_of(info, &|_| None);
        }
        // The interlocutor liked it (`type` 1).
        if client.as_ref().and_then(|c| {
            c.get("Reactions1on1OnMessageMetadata")?
                .get("interlocutorReaction")?
                .get("type")?
                .as_i64()
        }) == Some(1)
        {
            let who = partner.and_then(member_name).unwrap_or_default();
            m.reactions = Some(format!("❤️ {who}").trim().to_string());
        }
        if is_carved {
            m.kind = MessageKind::Deleted;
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
    let contacts: Vec<Contact> = members
        .iter()
        .filter(|(_, m)| text(m, "ZMEMBERID").as_deref() != Some("Viber"))
        .map(|(pk, m)| Contact {
            id: format!("member-{pk}"),
            name: member_name(*pk),
            phone: numbers
                .values()
                .find(|(mem, _)| mem == pk)
                .map(|(_, p)| p.clone()),
            push_name: None,
            address_book: text(m, "ZDISPLAYFULLNAME").is_some(),
            ..Default::default()
        })
        .collect();
    let mut facts = Vec::new();
    if pictures > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{pictures} pictures, {linked} found in the application's folders"),
        });
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        facts.push(Fact {
            key: "recoveredDeleted".into(),
            value: deleted.to_string(),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: None,
            name: None,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

// ---- Android ----------------------------------------------------------------

/// `IMG-<md5 of the last segment of address>-V.jpg`: the name a picture or a miniature has.
fn android_name(address: &str) -> Option<String> {
    let segment = address.split('?').next()?.rsplit('/').next()?;
    // Viber 12 (2020) writes the miniature's own name in the message: `IMG-<32 digits>-V.jpg`.
    let named = segment
        .strip_prefix("IMG-")
        .and_then(|r| r.strip_suffix("-V.jpg"));
    if named.is_some_and(|d| d.len() == 32 && d.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Some(segment.to_string());
    }
    (!segment.is_empty()).then(|| {
        let digest: String = Md5::digest(segment.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("IMG-{digest}-V.jpg")
    })
}

/// The conversations and messages of an Android `viber_messages`. `files` are the files of the
/// pictures' folder that exist (`.image/…`, `.thumbnails/…`), by their paths.
pub fn read_android(db: &Database, files: &[String]) -> Store {
    let infos: HashMap<i64, Row> = super::store_rows(db, "participants_info", Some("_id"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "_id")?, r)))
        .collect();
    let info_name = |pk: i64| {
        infos.get(&pk).and_then(|r| {
            [
                text(r, "contact_name"),
                text(r, "viber_name"),
                text(r, "display_name"),
            ]
            .into_iter()
            .flatten()
            .find(|n| !n.trim().is_empty())
        })
    };
    // A participant (a conversation's person) -> the person.
    let participant_info: HashMap<i64, i64> = super::store_rows(db, "participants", Some("_id"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "_id")?, int(&r, "participant_info_id")?)))
        .collect();
    let live = super::store_rows(db, "messages", Some("_id"));
    // The owner: the person of the participants that send (`send_type` 1).
    let mut sending: HashMap<i64, usize> = HashMap::new();
    for r in live.iter().filter(|r| int(r, "send_type") == Some(1)) {
        if let Some(info) = int(r, "participant_id").and_then(|p| participant_info.get(&p)) {
            *sending.entry(*info).or_default() += 1;
        }
    }
    let owner: Option<i64> = sending
        .into_iter()
        .max_by_key(|(id, n)| (*n, -*id))
        .map(|(id, _)| id);

    let mut chats: Vec<Chat> = Vec::new();
    let mut at_of: HashMap<i64, usize> = HashMap::new();
    let participants = super::store_rows(db, "participants", Some("_id"));
    for r in super::store_rows(db, "conversations", Some("_id")) {
        let Some(pk) = int(&r, "_id") else { continue };
        let group = int(&r, "conversation_type").is_some_and(|t| t != 0);
        let others: Vec<i64> = participants
            .iter()
            .filter(|p| int(p, "conversation_id") == Some(pk))
            .filter_map(|p| int(p, "participant_info_id"))
            .filter(|i| Some(*i) != owner)
            .collect();
        let name = text(&r, "name")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                (!group)
                    .then(|| others.first().copied().and_then(info_name))
                    .flatten()
            });
        let mut chat = Chat::new(
            format!("viber-{pk}"),
            if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name,
        );
        chat.unread = int(&r, "unread_events_count").map_or(0, |n| n.max(0) as u32);
        at_of.insert(pk, chats.len());
        chats.push(chat);
    }

    // Two folders hold files of the same name pattern: the picture's, the miniature's.
    let in_folder = |name: &str, folder: &str| -> Option<String> {
        files
            .iter()
            .find(|p| p.ends_with(&format!("/{folder}/{name}")))
            .cloned()
    };
    let (mut pictures, mut linked) = (0usize, 0usize);
    let carved: Vec<Row> = deleted_rows(db, "messages", Some("_id"), super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| {
            text(r, "body").is_some_and(|b| !b.is_empty())
                && !live
                    .iter()
                    .any(|l| int(l, "token").is_some() && int(l, "token") == int(r, "token"))
        })
        .collect();
    let mut seen_tokens: HashSet<i64> = HashSet::new();
    let mut messages: Vec<Message> = Vec::new();
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        if is_carved && !int(r, "token").is_some_and(|t| seen_tokens.insert(t)) {
            continue;
        }
        let Some(&at) = int(r, "conversation_id").and_then(|c| at_of.get(&c)) else {
            continue;
        };
        let row = match (int(r, "_id"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        let from_me = int(r, "send_type") == Some(1);
        let info = int(r, "participant_id")
            .and_then(|p| participant_info.get(&p))
            .copied();
        let body = text_of(r.get("body"), MAX_TEXT).filter(|t| !t.is_empty());
        let msg_info = json_text(r, "msg_info");
        let mut m = Message {
            chat: chats[at].key.clone(),
            row,
            id: text(r, "token"),
            from_me,
            sender: (!from_me)
                .then(|| info.map(|i| format!("member-{i}")))
                .flatten(),
            sender_name: (!from_me).then(|| info.and_then(info_name)).flatten(),
            sent: super::utc_millis(int(r, "msg_date").filter(|d| *d > 0)),
            kind: MessageKind::Text,
            text: body.clone(),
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
        let mime = int(r, "extra_mime").unwrap_or(0);
        let has_place = int(r, "location_lat").is_some_and(|l| l != 0);
        if mime == 1002
            || body
                .as_deref()
                .is_some_and(|b| b.contains("_call") && !b.contains(' '))
        {
            // A call: its words are a code, its length the seconds in `extra_duration`.
            m.kind = MessageKind::Call;
            let words = call_words(body.as_deref().unwrap_or_default());
            let seconds = int(r, "extra_duration").filter(|s| *s > 0);
            m.text = Some(match seconds {
                Some(s) => format!("{words} ({}:{:02})", s / 60, s % 60),
                None => words,
            });
        } else if has_place {
            m.kind = MessageKind::Location;
            m.text = None;
            m.attachment = Some(Attachment {
                latitude: int(r, "location_lat").map(|l| l as f64 / 1e7),
                longitude: int(r, "location_lng").map(|l| l as f64 / 1e7),
                ..Default::default()
            });
        } else if mime == 1 || body.as_deref().is_some_and(|b| b.starts_with("content://")) {
            pictures += 1;
            m.kind = MessageKind::Image;
            m.text = None;
            // The picture's own address: a `file://` path of the phone when the file was saved on the
            // shared storage (a `content://` one names a row of the system's media store, no file).
            let own_path = text(r, "extra_uri")
                .as_deref()
                .and_then(|u| u.strip_prefix("file://"))
                .filter(|p| p.starts_with('/') && !p.contains(".."))
                .map(|p| crate::util::percent_decode(p, false));
            let full = text(r, "extra_uri")
                .as_deref()
                .and_then(android_name)
                .and_then(|n| in_folder(&n, ".image"))
                .or(own_path);
            let small = body
                .as_deref()
                .and_then(android_name)
                .and_then(|n| in_folder(&n, ".thumbnails"));
            let name = msg_info.as_ref().and_then(|i| {
                i.get("fileInfo")?
                    .get("FileName")?
                    .as_str()
                    .map(String::from)
            });
            let (path, thumbnail) = match (full, small) {
                (None, Some(p)) => (Some(p), None),
                both => both,
            };
            if path.is_some() {
                linked += 1;
            }
            m.attachment = Some(Attachment {
                path,
                thumbnail,
                title: name,
                ..Default::default()
            });
        }
        if let Some(info) = &msg_info {
            m.quote = quote_of(info, &|_| None);
        }
        if int(r, "likes_count").is_some_and(|l| l > 0) {
            let who = if int(r, "my_reaction").is_some_and(|m| m != 0) {
                owner.and_then(info_name)
            } else {
                others_name(&participants, int(r, "conversation_id"), owner, &info_name)
            };
            m.reactions = Some(format!("❤️ {}", who.unwrap_or_default()).trim().to_string());
        }
        if is_carved || int(r, "deleted").is_some_and(|d| d != 0) {
            m.kind = MessageKind::Deleted;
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
    let mut facts = Vec::new();
    if pictures > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{pictures} pictures, {linked} found in the application's folders"),
        });
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        facts.push(Fact {
            key: "recoveredDeleted".into(),
            value: deleted.to_string(),
        });
    }
    let own_row = owner.and_then(|o| infos.get(&o));
    if let Some(n) = own_row.and_then(|r| text(r, "number")) {
        facts.push(Fact {
            key: "phone".into(),
            value: n,
        });
    }
    let contacts: Vec<Contact> = infos
        .iter()
        .filter(|(id, r)| Some(**id) != owner && text(r, "member_id").as_deref() != Some("Viber"))
        .map(|(id, r)| Contact {
            id: format!("member-{id}"),
            name: info_name(*id),
            phone: text(r, "number"),
            address_book: false,
            ..Default::default()
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            id: own_row.and_then(|r| text(r, "member_id")),
            name: owner.and_then(info_name),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// The name of the other person of a conversation.
fn others_name(
    participants: &[Row],
    conversation: Option<i64>,
    owner: Option<i64>,
    name: &dyn Fn(i64) -> Option<String>,
) -> Option<String> {
    participants
        .iter()
        .filter(|p| int(p, "conversation_id") == conversation)
        .filter_map(|p| int(p, "participant_info_id"))
        .find(|i| Some(*i) != owner)
        .and_then(name)
}

#[cfg(test)]
mod tests;
