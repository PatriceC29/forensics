//! Wire on Android before its encrypted store (`com.wire`, 3.44 of 2020): `…/databases/<account uuid>`
//! (no extension), **a plain SQLite store** -- the later versions seal it with a key the Keystore holds.
//!
//! - `Messages`: `_id` (a UUID), `conv_id`, `msg_type` (`Text`, `Asset`, `Location`, `SuccessfulCall`,
//!   `MissedCall`, `StartedUsingDevice`...), `user_id` (who sent it: the account's own id is the file's
//!   name), `time` (milliseconds since 1970 UTC), `content` (for a text, a JSON array of `{type, content}`),
//!   `protos` (the message's protocol buffer: a location's coordinates and place, an asset's keys),
//!   `duration` (a call's length in milliseconds), `asset_id`;
//! - `Conversations` (`conv_type` 0 a group, 1 the account's own, 2 one to one; in a one-to-one the
//!   conversation's id is the other person's), `Users` (`name`, `handle`, `email`, `phone`), `Assets2`
//!   (`mime`, `size` the plain file's length, `name`).
//!
//! **An asset's file** is `cache/assets_<account>/<asset id>`, encrypted: the message's protocol buffer
//! (`11`, the asset) holds `4`, the remote data -- `1` the AES-256 key, `2` the SHA-256 of the file, `3`
//! the asset id --; the file is `IV (16) | AES-256-CBC ciphertext`, PKCS#7. The key goes to the case's
//! (`crypto::attachment_keys`, 35 bytes: `WIR` and the key), the container reader of the file opens it.

use std::collections::HashMap;

use base64::Engine;
use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::protobuf::{bytes_of, fixed32_of, wire};
use crate::sqlite::rows::{blob, int, text};
use crate::sqlite::Database;

pub use super::wire::APP;
/// The key of an asset the case holds: `WIR` and the AES-256 key.
pub const KEY_LEN: usize = 35;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Wire's store on Android: a file named by a UUID in `com.wire/databases/`.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower
        .rsplit_once("/com.wire/databases/")
        .is_some_and(|(_, name)| is_uuid(name))
}

fn is_uuid(name: &str) -> bool {
    name.len() == 36
        && name.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The folder of the account's cached assets, from the store's path.
pub fn assets_folder(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    Some(format!("{}/cache/assets_{name}", app_folder(path)?))
}

/// What an asset's protocol buffer holds: `(AES key, SHA-256 of the file)`.
fn asset_keys(protos: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let message = wire(protos)?;
    // `11` the asset, `4` its remote data.
    let asset = wire(bytes_of(&message, 11)?)?;
    let remote = wire(bytes_of(&asset, 4)?)?;
    let key = bytes_of(&remote, 1).filter(|k| k.len() == 32)?.to_vec();
    Some((key, bytes_of(&remote, 2).map(<[u8]>::to_vec)))
}

/// A location's `(longitude, latitude, place)` from the message's protocol buffer (`13`).
fn location_of(protos: &[u8]) -> Option<(f64, f64, Option<String>)> {
    let message = wire(protos)?;
    let place = wire(bytes_of(&message, 13)?)?;
    // A 32-bit float: kept to the six decimals it can hold (about a tenth of a metre).
    let float = |n| {
        fixed32_of(&place, n)
            .map(f32::from_bits)
            .map(|f| (f64::from(f) * 1e6).round() / 1e6)
    };
    let (lon, lat) = (float(1)?, float(2)?);
    ((-180.0..=180.0).contains(&lon) && (-90.0..=90.0).contains(&lat)).then(|| {
        let name = bytes_of(&place, 3)
            .and_then(|n| String::from_utf8(n.to_vec()).ok())
            .filter(|n| !n.is_empty());
        (lon, lat, name)
    })
}

/// The conversations and messages of `db` (named `account` by the file); `files` are the files of
/// [`assets_folder`] that exist, by their paths.
pub fn read(db: &Database, account: &str, files: &[String]) -> Store {
    let by_name: HashMap<&str, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?, p)))
        .collect();
    let user_rows = super::store_rows(db, "Users", None);
    let name_of = |id: &str| {
        user_rows
            .iter()
            .find(|u| text(u, "_id").as_deref() == Some(id))
            .and_then(|u| {
                text(u, "name")
                    .filter(|n| !n.is_empty())
                    .or_else(|| text(u, "display_name").filter(|n| !n.is_empty()))
                    .or_else(|| text(u, "handle"))
            })
    };
    let mut assets: HashMap<String, (Option<String>, Option<i64>)> = HashMap::new();
    for r in super::store_rows(db, "Assets2", None) {
        if let Some(id) = text(&r, "_id") {
            assets.insert(id, (text(&r, "mime"), int(&r, "size")));
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, "Conversations", None) {
        let Some(id) = text(&r, "_id") else { continue };
        let group = int(&r, "conv_type") == Some(0);
        let name = text(&r, "name")
            .filter(|n| !n.is_empty())
            .or_else(|| text(&r, "generated_name").filter(|n| !n.is_empty()))
            .or_else(|| (!group).then(|| name_of(&id)).flatten());
        at.insert(id.clone(), chats.len());
        let mut chat = Chat::new(
            id,
            if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name,
        );
        chat.last_message = super::utc_millis(int(&r, "last_event_time").filter(|t| *t > 0));
        chats.push(chat);
    }
    let (mut assets_seen, mut assets_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for (n, r) in super::store_rows(db, "Messages", None).iter().enumerate() {
        let (Some(conv), Some(id)) = (text(r, "conv_id"), text(r, "_id")) else {
            continue;
        };
        if !at.contains_key(&conv) {
            at.insert(conv.clone(), chats.len());
            chats.push(Chat::new(conv.clone(), ChatKind::Direct, name_of(&conv)));
        }
        let user = text(r, "user_id").unwrap_or_default();
        let from_me = user == account;
        let kind = text(r, "msg_type").unwrap_or_default();
        let mut m = Message {
            chat: conv.clone(),
            row: n as i64 + 1,
            id: Some(id),
            from_me,
            sender: (!from_me && !user.is_empty()).then(|| user.clone()),
            sender_name: (!from_me).then(|| name_of(&user)).flatten(),
            sent: super::utc_millis(int(r, "time").filter(|t| *t > 0)),
            kind: MessageKind::Text,
            text: None,
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: int(r, "edit_time")
                .filter(|t| *t > 0)
                .and_then(|t| super::utc_millis(Some(t)))
                .map(|t| format!("edited {t} UTC")),
            receipts: None,
            forwarded: None,
        };
        let protos = blob(r, "protos");
        match kind.as_str() {
            "Text" | "TextEmojiOnly" | "Rich" => {
                let pieces: Vec<String> = text(r, "content")
                    .and_then(|c| serde_json::from_str::<Json>(&c).ok())
                    .and_then(|j| {
                        Some(
                            j.as_array()?
                                .iter()
                                .filter_map(|p| p.get("content")?.as_str().map(str::to_string))
                                .collect(),
                        )
                    })
                    .unwrap_or_default();
                m.text = (!pieces.is_empty())
                    .then(|| pieces.join("\n").chars().take(MAX_TEXT).collect());
            }
            "Asset" | "AnyAsset" | "VideoAsset" | "AudioAsset" => {
                assets_seen += 1;
                let asset = text(r, "asset_id");
                let (mime, size) = asset
                    .as_ref()
                    .and_then(|a| assets.get(a).cloned())
                    .unwrap_or_default();
                let mime = mime.unwrap_or_default();
                m.kind = if mime.starts_with("image/") {
                    MessageKind::Image
                } else if mime.starts_with("video/") {
                    MessageKind::Video
                } else if mime.starts_with("audio/") {
                    MessageKind::Audio
                } else {
                    MessageKind::Document
                };
                let keys = protos.and_then(asset_keys);
                let path = asset
                    .as_deref()
                    .and_then(|a| by_name.get(a))
                    .map(|p| (*p).clone());
                // The key goes with the file it opens, and only when the file is there.
                let key = path.as_ref().and_then(|_| {
                    let (k, _) = keys.as_ref()?;
                    let mut sealed = b"WIR".to_vec();
                    sealed.extend_from_slice(k);
                    Some(base64::engine::general_purpose::STANDARD.encode(sealed))
                });
                if path.is_some() {
                    assets_found += 1;
                }
                m.attachment = Some(Attachment {
                    path,
                    key,
                    size: size.and_then(|s| u64::try_from(s).ok()),
                    ..Default::default()
                });
            }
            "Location" => {
                m.kind = MessageKind::Location;
                if let Some((lon, lat, place)) = protos.and_then(location_of) {
                    m.attachment = Some(Attachment {
                        latitude: Some(lat),
                        longitude: Some(lon),
                        title: place,
                        ..Default::default()
                    });
                }
            }
            "SuccessfulCall" | "MissedCall" => {
                m.kind = MessageKind::Call;
                m.text = Some(if kind == "MissedCall" {
                    "call: missed".to_string()
                } else {
                    let secs = int(r, "duration")
                        .filter(|d| *d > 0)
                        .map(|d| (d + 500) / 1000);
                    format!(
                        "call: {}{}",
                        if from_me { "outgoing" } else { "incoming" },
                        secs.map(|s| format!(", {s} s")).unwrap_or_default()
                    )
                });
            }
            other => {
                m.kind = MessageKind::System;
                m.text = Some(other.to_string());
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
    let me = user_rows
        .iter()
        .find(|u| text(u, "_id").as_deref() == Some(account));
    let mut facts = Vec::new();
    for (key, col) in [
        ("username", "handle"),
        ("email", "email"),
        ("phone", "phone"),
    ] {
        if let Some(v) = me.and_then(|u| text(u, col)).filter(|v| !v.is_empty()) {
            facts.push(Fact {
                key: key.into(),
                value: v,
            });
        }
    }
    if assets_seen > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{assets_found} of {assets_seen} with an encrypted file in the cache"),
        });
    }
    let mut contacts: Vec<Contact> = user_rows
        .iter()
        .filter_map(|u| {
            let id = text(u, "_id").filter(|i| i != account)?;
            Some(Contact {
                name: name_of(&id),
                push_name: text(u, "handle").filter(|h| !h.is_empty()),
                phone: text(u, "phone").filter(|p| !p.is_empty()),
                id,
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: Some(account.to_string()),
            name: name_of(account),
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
