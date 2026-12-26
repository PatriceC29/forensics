//! Google Voice on Android (`com.google.android.apps.googlevoice`): `…/files/accounts/<n>/
//! LegacyMsgDbInstance.db`, a plain SQLite store whose messages are protobufs.
//!
//! - `message_t` (`message_id`, `message_ts` milliseconds since 1970 UTC, `conversation_id` --
//!   `t.<number>` a text thread, `c.<id>` a call record --, `message_blob`), `contact_t`;
//! - the blob: `2` the time, `3` **the account's own number**, `4.1` the other person's, `5` the
//!   application's kind (10 a text received, 11 a text sent, 7 a call...), **`13` the direction -- 5
//!   received, 6 sent --** (checked on the 12 texts of the image's script; a call record: 2 outgoing, 1
//!   incoming), `10` the words (a string, or fragments `{13: kind, 14: text}` in order), `15` an
//!   attachment (`15.3.1` its type, `15.3.2` its key `<message id>-1`).
//!
//! **A picture's file** is named by the application itself: `files/accounts/<n>/SqliteKeyValueCache:
//! MmsCache.db` (`cache_table`: `request_data` holds the attachment's key, `response_data` the path of
//! `cache/Photo MMS images/<message id>-14.jpg`). A call record has no duration in the blob.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::protobuf::{bytes_of, fixed32_of, int_of, wire, Wire};
use crate::sqlite::rows::text;
use crate::sqlite::Database;

pub mod ios;

pub const APP: &str = "google_voice";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Where the pictures are, under the application's own folder.
pub const PHOTOS_FOLDER: &str = "cache/Photo MMS images";

/// Whether `path` is Google Voice's message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.contains("/com.google.android.apps.googlevoice/files/accounts/")
        && lower.ends_with("/legacymsgdbinstance.db")
}

/// The application's folder (above `files/`).
pub fn app_folder(path: &str) -> Option<&str> {
    // ASCII only: the index must be one in `path` itself.
    let lower = path.to_ascii_lowercase();
    lower.rfind("/files/accounts/").map(|i| &path[..i])
}

/// The folder of the account (`…/files/accounts/<n>`), where the store's companions are.
pub fn account_folder(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(dir, _)| dir)
}

fn string_of(b: &[u8]) -> Option<String> {
    String::from_utf8(b.to_vec()).ok()
}

/// The words of a message: the string of field 10, or its fragments (`14`) in order.
fn words(blob: &[u8]) -> Option<String> {
    let outer = wire(blob)?;
    let body = bytes_of(&outer, 10)?;
    // Fragments: each entry of the body is a record whose field 14 holds a piece of the text.
    if let Some(parts) = wire(body) {
        let pieces: Vec<String> = parts
            .iter()
            .filter_map(|(_, v)| match v {
                Wire::Bytes(b) => wire(b).and_then(|f| string_of(bytes_of(&f, 14)?)),
                _ => None,
            })
            .collect();
        if !pieces.is_empty() {
            return Some(pieces.concat());
        }
    }
    string_of(body)
}

/// The type and key of the first attachment (`15.3`).
fn attachment_of(blob: &[u8]) -> Option<(String, String)> {
    let outer = wire(blob)?;
    let part = wire(bytes_of(&outer, 15)?)?;
    // The part with a content type: a record whose field 3 is `{1: type, 2: key}`.
    let inner = wire(bytes_of(&part, 3)?)?;
    Some((
        string_of(bytes_of(&inner, 1)?)?,
        string_of(bytes_of(&inner, 2)?)?,
    ))
}

/// The conversations and messages of `db`; `photos` maps an attachment's key to its file (from
/// `MmsCache.db`, [`photo_paths`]).
pub fn read(db: &Database, photos: &HashMap<String, String>) -> Store {
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let mut own: Option<String> = None;
    let (mut media, mut media_found) = (0usize, 0usize);
    let rows = super::store_rows(db, "message_t", None);
    for (n, r) in rows.iter().enumerate() {
        let (Some(conv), Some(crate::sqlite::Value::Blob(blob))) =
            (text(r, "conversation_id"), r.get("message_blob"))
        else {
            continue;
        };
        let Some(fields) = wire(blob) else { continue };
        let other = bytes_of(&fields, 4)
            .and_then(wire)
            .and_then(|p| string_of(bytes_of(&p, 1)?));
        if own.is_none() {
            own = bytes_of(&fields, 3).and_then(string_of);
        }
        let chat_key = other.clone().unwrap_or_else(|| conv.clone());
        if !at.contains_key(&chat_key) {
            at.insert(chat_key.clone(), chats.len());
            chats.push(Chat::new(chat_key.clone(), ChatKind::Direct, None));
        }
        let direction = int_of(&fields, 13);
        let said = words(blob).filter(|t| !t.is_empty());
        // A record of the call conversations (`c.<id>`) is a call or a voicemail -- words or not (a
        // voicemail's transcript) -- unless its kind or its direction is a text's (kind 10/11,
        // direction 5/6).
        let text_kind =
            matches!(int_of(&fields, 5), Some(10 | 11)) || matches!(direction, Some(5 | 6));
        // With words, a record is a call only when its kind or direction says so (a voicemail and
        // its transcript): a damaged record keeps its words as a text.
        let call_kind =
            matches!(int_of(&fields, 5), Some(0 | 1 | 2 | 7)) || matches!(direction, Some(1 | 2));
        let call = conv.starts_with("c.") && !text_kind && (said.is_none() || call_kind);
        // A text: 5 received, 6 sent. A call record: 2 outgoing, 1 incoming.
        let from_me = if call {
            direction == Some(2)
        } else {
            direction == Some(6)
        };
        let ts = int_of(&fields, 2).and_then(|t| i64::try_from(t).ok());
        let mut m = Message {
            chat: chat_key.clone(),
            row: n as i64 + 1,
            id: text(r, "message_id"),
            from_me,
            sender: (!from_me).then(|| other.clone()).flatten(),
            sender_name: None,
            sent: super::utc_millis(ts),
            kind: MessageKind::Text,
            text: said.map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: int_of(&fields, 5).and_then(|k| i64::try_from(k).ok()),
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if call {
            // A call record: 5 its kind (2 a voicemail), 13 who called (2 outgoing, 1 incoming), 9 its
            // duration in seconds (a float).
            m.kind = MessageKind::Call;
            let mut line = String::from(if m.event == Some(2) {
                "voicemail"
            } else {
                "call"
            });
            match direction {
                Some(2) => line.push_str(": outgoing"),
                Some(1) => line.push_str(": incoming"),
                _ => {}
            }
            if let Some(d) = fixed32_of(&fields, 9).map(f32::from_bits) {
                if d.is_finite() && d > 0.0 {
                    line.push_str(&format!(", {} s", d.round() as u64));
                }
            }
            // A transcript follows the call's line.
            m.text = Some(match m.text.take() {
                Some(words) => format!("{line}\n{words}"),
                None => line,
            });
        }
        if let Some((mime, key)) = attachment_of(blob) {
            media += 1;
            m.kind = if mime.starts_with("image/") {
                MessageKind::Image
            } else if mime.starts_with("video/") {
                MessageKind::Video
            } else if mime.starts_with("audio/") {
                MessageKind::Audio
            } else {
                MessageKind::Document
            };
            // "MMS Sent" / "MMS Received" is the application's placeholder, not words.
            m.text = m.text.filter(|t| !t.starts_with("MMS "));
            let path = photos.get(&key).cloned();
            if path.is_some() {
                media_found += 1;
            }
            m.attachment = Some(Attachment {
                path,
                title: Some(mime),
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
    let mut contacts: Vec<Contact> = super::store_rows(db, "contact_t", None)
        .iter()
        .filter_map(|c| {
            let number = text(c, "e164_phone_number")?;
            Some(Contact {
                name: text(c, "contact_name").filter(|n| *n != number),
                phone: Some(number.clone()),
                id: number,
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file the application names"),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: own.clone(),
            name: None,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// The attachments' files `MmsCache.db` names: attachment key -> the path on the phone, rewritten under
/// `app_folder` (the application's folder in the volume).
pub fn photo_paths(cache: &Database, app_folder: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for r in super::store_rows(cache, "cache_table", None) {
        let (Some(crate::sqlite::Value::Blob(req)), Some(crate::sqlite::Value::Blob(resp))) =
            (r.get("request_data"), r.get("response_data"))
        else {
            continue;
        };
        // The request: `{1: "<key>"}`; the response holds the path as a string.
        let Some(key) = wire(req).and_then(|f| string_of(bytes_of(&f, 1)?)) else {
            continue;
        };
        let text = String::from_utf8_lossy(resp);
        let Some(at) = text.find("/cache/") else {
            continue;
        };
        let tail = &text[at + "/cache/".len()..];
        let end = tail
            .find(|c: char| c.is_control())
            .map_or(tail.len(), |e| e);
        let rel = &tail[..end];
        if !rel.contains("..") && !rel.is_empty() {
            out.insert(key, format!("{app_folder}/cache/{rel}"));
        }
    }
    out
}

#[cfg(test)]
mod tests;
