//! Wire on iOS (`com.wire`): the app group's `AccountData/<account>/store/store.wiredatabase`, a plain Core
//! Data store (the account's id names its folder -- **and is the owner's own user id**).
//!
//! - `ZMESSAGE` (`Z_ENT` 12 a text, 11 a file or picture, 15 a system message, 13 an old picture, 14 a ping):
//!   `ZSENDER` and `ZVISIBLEINCONVERSATION` are `ZUSER` and `ZCONVERSATION` rows, `ZSERVERTIMESTAMP`
//!   seconds since 2001 UTC, `ZQUOTE` the message quoted (a `ZMESSAGE`), `ZNONCE_DATA` the message's id (16
//!   bytes), `ZISEXPIRED`; a system message's `ZSYSTEMMESSAGETYPE` (18 a call, with `ZDURATION` in seconds);
//! - `ZGENERICMESSAGEDATA.ZDATA`: the protobuf `GenericMessage` of a text (field 2, its words `2.1`);
//! - `ZREACTION` (`ZMESSAGE`, `ZUNICODEVALUE`) with `Z_20USERS` (who); `ZUSER`, `ZCONVERSATION`
//!   (`ZCONVERSATIONTYPE` 1 is the **self** conversation, where the application syncs its own state: not
//!   read; `ZUSERDEFINEDNAME`; `ZREMOTEIDENTIFIER_DATA`, 16 bytes).
//!
//! **A picture is `Library/Caches/wire-account-<account>/<key>`, `<key>` the SHA-256 in hexadecimal of
//! `<message id>_<sender's id>_<conversation's id>_medium`** (ids as lower-case UUIDs) -- Wire's own
//! `FileAssetCache` key, read in its open-source code and found by trying it on the files.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::protobuf::{bytes_of, fixed32_of, wire};
use crate::sqlite::rows::{blob, int, real, text};
use crate::sqlite::Database;

pub const APP: &str = "wire";
/// Seconds between 1970-01-01 and Core Data's reference date.
const COCOA: f64 = 978_307_200.0;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Wire's store on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/store/store.wiredatabase") && lower.contains("/accountdata/")
}

/// The app group's folder (above `AccountData/`).
pub fn app_folder(path: &str) -> Option<&str> {
    path.rfind("/AccountData/").map(|i| &path[..i])
}

/// The account's id, the name of its folder (`AccountData/<id>/store/…`).
pub fn account_of(path: &str) -> Option<&str> {
    let after = path.split("/AccountData/").nth(1)?;
    after.split('/').next().filter(|a| !a.is_empty())
}

/// The folder of the account's cache, under the app group.
pub fn cache_folder(path: &str) -> Option<String> {
    Some(format!(
        "{}/Library/Caches/wire-account-{}",
        app_folder(path)?,
        account_of(path)?.to_uppercase()
    ))
}

fn uuid_of(b: &[u8]) -> Option<String> {
    let b: [u8; 16] = b.try_into().ok()?;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// The words of a `GenericMessage` that is a text (`2.1`).
fn words(data: &[u8]) -> Option<String> {
    let outer = wire(data)?;
    let text = bytes_of(&outer, 2)?;
    let inner = wire(text)?;
    String::from_utf8(bytes_of(&inner, 1)?.to_vec())
        .ok()
        .filter(|w| !w.is_empty())
}

/// A place (`GenericMessage` field 13: `1` the longitude, `2` the latitude, 32-bit floats, `3` its name).
fn place(data: &[u8]) -> Option<(f64, f64, Option<String>)> {
    let outer = wire(data)?;
    let inner = wire(bytes_of(&outer, 13)?)?;
    let (lon, lat) = (
        f64::from(f32::from_bits(fixed32_of(&inner, 1)?)),
        f64::from(f32::from_bits(fixed32_of(&inner, 2)?)),
    );
    (lat.abs() <= 90.0 && lon.abs() <= 180.0).then(|| {
        let name = bytes_of(&inner, 3)
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .filter(|n| !n.is_empty());
        (lat, lon, name)
    })
}

/// The conversations and messages of `db`; `account` is the folder's name, `files` the files of the
/// account's cache folder, by their paths.
pub fn read(db: &Database, account: Option<&str>, files: &[String]) -> Store {
    let by_name: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_string(), p)))
        .collect();
    let mut ids: HashMap<i64, String> = HashMap::new();
    let mut names: HashMap<i64, String> = HashMap::new();
    let mut people: Vec<Contact> = Vec::new();
    let mut owner: Option<i64> = None;
    for u in super::store_rows(db, "ZUSER", Some("Z_PK")) {
        let Some(pk) = int(&u, "Z_PK") else { continue };
        let id = blob(&u, "ZREMOTEIDENTIFIER_DATA").and_then(uuid_of);
        if let Some(id) = &id {
            ids.insert(pk, id.clone());
            if account.is_some_and(|a| a.eq_ignore_ascii_case(id)) {
                owner = Some(pk);
            }
        }
        let name = text(&u, "ZNAME");
        if let Some(n) = &name {
            names.insert(pk, n.clone());
        }
        people.push(Contact {
            id: id.unwrap_or_else(|| pk.to_string()),
            name,
            push_name: text(&u, "ZHANDLE"),
            phone: text(&u, "ZPHONENUMBER"),
            ..Default::default()
        });
    }
    let mut conv_ids: HashMap<i64, String> = HashMap::new();
    let mut convs: HashMap<i64, Option<String>> = HashMap::new();
    let mut self_conv: Option<i64> = None;
    for c in super::store_rows(db, "ZCONVERSATION", Some("Z_PK")) {
        let Some(pk) = int(&c, "Z_PK") else { continue };
        if int(&c, "ZCONVERSATIONTYPE") == Some(1) {
            self_conv = Some(pk);
            continue;
        }
        conv_ids.insert(
            pk,
            blob(&c, "ZREMOTEIDENTIFIER_DATA")
                .and_then(uuid_of)
                .unwrap_or_else(|| format!("conversation:{pk}")),
        );
        convs.insert(pk, text(&c, "ZUSERDEFINEDNAME"));
    }

    let rows = super::store_rows(db, "ZMESSAGE", Some("Z_PK"));
    // The words of each text message.
    let mut said: HashMap<i64, String> = HashMap::new();
    for g in super::store_rows(db, "ZGENERICMESSAGEDATA", Some("Z_PK")) {
        if let (Some(m), Some(crate::sqlite::Value::Blob(b))) =
            (int(&g, "ZMESSAGE"), g.get("ZDATA"))
        {
            if let Some(w) = words(b) {
                said.entry(m).or_insert(w);
            }
        }
    }
    let mut places: HashMap<i64, (f64, f64, Option<String>)> = HashMap::new();
    for g in super::store_rows(db, "ZGENERICMESSAGEDATA", Some("Z_PK")) {
        if let (Some(m), Some(crate::sqlite::Value::Blob(b))) =
            (int(&g, "ZMESSAGE"), g.get("ZDATA"))
        {
            if let Some(p) = place(b) {
                places.entry(m).or_insert(p);
            }
        }
    }
    let mut reacted: HashMap<i64, Vec<String>> = HashMap::new();
    let reaction_users = super::store_rows(db, "Z_20USERS", None);
    for r in super::store_rows(db, "ZREACTION", Some("Z_PK")) {
        let (Some(pk), Some(msg), Some(emoji)) = (
            int(&r, "Z_PK"),
            int(&r, "ZMESSAGE").or_else(|| int(&r, "Z10_MESSAGE")),
            text(&r, "ZUNICODEVALUE"),
        ) else {
            continue;
        };
        let who: Vec<String> = reaction_users
            .iter()
            .filter(|u| int(u, "Z_20REACTIONS") == Some(pk))
            .filter_map(|u| int(u, "Z_24USERS"))
            .map(|u| {
                if Some(u) == owner {
                    "me".to_string()
                } else {
                    names.get(&u).cloned().unwrap_or_default()
                }
            })
            .collect();
        reacted
            .entry(msg)
            .or_default()
            .push(format!("{emoji} {}", who.join(", ")).trim().to_string());
    }

    // Who talks in each conversation, to name a direct one.
    let mut talkers: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in &rows {
        if let (Some(c), Some(s)) = (int(r, "ZVISIBLEINCONVERSATION"), int(r, "ZSENDER")) {
            let v = talkers.entry(c).or_default();
            if Some(s) != owner && !v.contains(&s) {
                v.push(s);
            }
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<i64, usize> = HashMap::new();
    let mut pks: Vec<i64> = conv_ids.keys().copied().collect();
    pks.sort_unstable();
    for pk in pks {
        let peers = talkers.get(&pk).cloned().unwrap_or_default();
        let name = convs.get(&pk).cloned().flatten().or_else(|| {
            (peers.len() == 1)
                .then(|| names.get(&peers[0]).cloned())
                .flatten()
        });
        let kind = if peers.len() > 1 {
            ChatKind::Group
        } else {
            ChatKind::Direct
        };
        at.insert(pk, chats.len());
        chats.push(Chat::new(conv_ids[&pk].clone(), kind, name));
    }

    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(conv)) = (int(r, "Z_PK"), int(r, "ZVISIBLEINCONVERSATION")) else {
            continue;
        };
        if Some(conv) == self_conv {
            continue;
        }
        let Some(&chat_at) = at.get(&conv) else {
            continue;
        };
        let sender = int(r, "ZSENDER");
        let from_me = sender.is_some() && sender == owner;
        let entity = int(r, "Z_ENT").unwrap_or(0);
        let nonce = blob(r, "ZNONCE_DATA").and_then(uuid_of);
        let mut m = Message {
            chat: chats[chat_at].key.clone(),
            row,
            id: nonce.clone(),
            from_me,
            sender_name: sender
                .filter(|_| !from_me)
                .and_then(|s| names.get(&s).cloned()),
            sender: sender
                .filter(|_| !from_me)
                .and_then(|s| ids.get(&s).cloned()),
            sent: real(r, "ZSERVERTIMESTAMP")
                .filter(|t| *t > 0.0)
                .and_then(|t| super::utc_millis(Some(((t + COCOA) * 1000.0) as i64))),
            kind: MessageKind::Text,
            text: said
                .get(&row)
                .map(|w| w.chars().take(MAX_TEXT).collect::<String>())
                .or_else(|| text(r, "ZTEXT")),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: reacted.get(&row).map(|v| v.join("; ")),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if let Some(q) = int(r, "ZQUOTE") {
            let by = rows
                .iter()
                .find(|x| int(x, "Z_PK") == Some(q))
                .and_then(|x| int(x, "ZSENDER"));
            let who = if by == owner {
                "me".to_string()
            } else {
                by.and_then(|b| names.get(&b).cloned()).unwrap_or_default()
            };
            m.quote = Some(format!(
                "{who}: {}",
                said.get(&q).cloned().unwrap_or_default()
            ));
        }
        if let Some((lat, lon, name)) = places.get(&row) {
            m.kind = MessageKind::Location;
            m.text = None;
            m.attachment = Some(Attachment {
                latitude: Some(*lat),
                longitude: Some(*lon),
                title: name.clone(),
                ..Default::default()
            });
        }
        match entity {
            11 | 13 => {
                media += 1;
                m.kind = MessageKind::Image;
                let key = [
                    nonce.clone(),
                    sender.and_then(|s| ids.get(&s).cloned()),
                    Some(conv_ids[&conv].clone()),
                    Some("medium".to_string()),
                ]
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .map(|p| format!("{:x}", Sha256::digest(p.join("_").as_bytes())));
                let path = key.and_then(|k| by_name.get(&k)).map(|p| (*p).clone());
                if path.is_some() {
                    media_found += 1;
                }
                m.attachment = Some(Attachment {
                    path,
                    ..Default::default()
                });
            }
            14 => m.text = Some("ping".into()),
            15 => {
                let code = int(r, "ZSYSTEMMESSAGETYPE");
                m.event = code;
                if code == Some(18) {
                    m.kind = MessageKind::Call;
                    let secs = real(r, "ZDURATION")
                        .filter(|d| *d > 0.0)
                        .map(|d| d.round() as i64);
                    m.text = Some(match secs {
                        Some(s) => format!("call: {s} s"),
                        None => "call: not answered".into(),
                    });
                } else {
                    m.kind = MessageKind::System;
                    m.text = Some(format!("system message {}", code.unwrap_or(0)));
                }
            }
            _ => {}
        }
        if int(r, "ZISEXPIRED") == Some(1) {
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
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file in the cache"),
        });
    }
    let owner_id = owner.and_then(|o| ids.get(&o).cloned());
    people.retain(|p| Some(&p.id) != owner_id.as_ref());
    people.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.and_then(|o| names.get(&o).cloned()),
            id: owner_id,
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
