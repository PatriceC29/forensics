//! Threema on iOS (`ch.threema.iapp`): `…/AppGroup/<uuid>/ThreemaData.sqlite`, a Core Data store
//! (the write-ahead log beside it holds the newest rows).
//!
//! `ZMESSAGE` holds every kind of message in one table, `Z_ENT` telling them apart (15 audio, 16
//! ballot, 17 file, 18 image, 19 location, 20 system -- calls and notices --, 21 text, 22 video);
//! each kind fills its own columns. `ZDATE` is seconds since 2001-01-01 UTC; `ZDELIVERYDATE` and
//! `ZREADDATE` say when an outgoing message was delivered and read; `ZQUOTEDMESSAGEID` names the
//! message a reply quotes by its `ZID` (8 bytes).
//!
//! **The media are in the store, not beside it.** A message points at a row of `ZFILEDATA`,
//! `ZIMAGEDATA`, `ZVIDEODATA` or `ZAUDIODATA`, whose `ZDATA` is a Core Data *external binary*:
//! its first byte says where the data is -- `01`, the bytes follow (inline); `02`, a name follows,
//! the file `.ThreemaData_SUPPORT/_EXTERNAL_DATA/<name>` beside the store. A picture is also
//! kept as a thumbnail (`ZTHUMBNAIL`, an `ZIMAGEDATA` row).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, deleted_rows, int, real, text, text_of, Row};
use crate::sqlite::Database;

pub const APP: &str = "threema";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Seconds between 1970-01-01 and Core Data's reference date.
const COCOA: f64 = 978_307_200.0;
/// An inline file shown as the message's picture at most this big (a bigger one is not copied).
const MAX_INLINE: usize = 16 << 20;
/// Where Core Data keeps the external binaries, under the store's folder.
const EXTERNAL: &str = ".ThreemaData_SUPPORT/_EXTERNAL_DATA";

/// Whether `path` is Threema's store.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/threemadata.sqlite")
}

fn when(secs: Option<f64>) -> Option<String> {
    let s = secs.filter(|s| s.is_finite() && *s > 0.0)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

/// What a Core Data external binary holds.
enum Data {
    Inline(Arc<[u8]>),
    /// The name of a file in the external folder.
    External(String),
}

fn external_binary(b: &[u8]) -> Option<Data> {
    match b.split_first()? {
        (1, rest) if !rest.is_empty() && rest.len() <= MAX_INLINE => {
            Some(Data::Inline(rest.into()))
        }
        (2, name) => {
            // The name ends with a NUL (a C string).
            let name = std::str::from_utf8(name)
                .ok()?
                .trim_end_matches('\0')
                .trim();
            // A file name: nothing that could leave the folder.
            (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
                .then(|| Data::External(name.to_string()))
        }
        _ => None,
    }
}

/// The rows of a data table by key, kept as `(key -> ZDATA bytes)`.
fn data_of(db: &Database, table: &str) -> HashMap<i64, Vec<u8>> {
    super::store_rows(db, table, Some("Z_PK"))
        .into_iter()
        .filter_map(|r| {
            // An external reference (`02` and a name) is *text* in the store, the inline
            // data (`01` and the bytes) a blob: both are read.
            let bytes = match r.get("ZDATA")? {
                crate::sqlite::Value::Blob(b) => b.to_vec(),
                crate::sqlite::Value::Text(t) => t.as_bytes().to_vec(),
                _ => return None,
            };
            Some((int(&r, "Z_PK")?, bytes))
        })
        .collect()
}

/// The conversations and messages of `db`.
pub fn read(db: &Database) -> Store {
    let contacts_rows = super::store_rows(db, "ZCONTACT", Some("Z_PK"));
    let name_of_contact = |r: &Row| {
        let full = [text(r, "ZFIRSTNAME"), text(r, "ZLASTNAME")]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        Some(full)
            .filter(|f| !f.is_empty())
            .or_else(|| text(r, "ZPUBLICNICKNAME"))
            .or_else(|| text(r, "ZIDENTITY"))
    };
    let contacts_by_pk: HashMap<i64, &Row> = contacts_rows
        .iter()
        .filter_map(|r| Some((int(r, "Z_PK")?, r)))
        .collect();

    // The conversations: a person, or a group.
    let mut chats: Vec<Chat> = Vec::new();
    let mut by_pk: HashMap<i64, usize> = HashMap::new();
    let mut partner: HashMap<i64, i64> = HashMap::new();
    for r in super::store_rows(db, "ZCONVERSATION", Some("Z_PK")) {
        let Some(pk) = int(&r, "Z_PK") else { continue };
        let contact = int(&r, "ZCONTACT").and_then(|c| contacts_by_pk.get(&c).copied());
        let group = text(&r, "ZGROUPNAME").filter(|n| !n.is_empty());
        let (kind, key, name) = match (contact, &group) {
            (Some(c), _) => (
                ChatKind::Direct,
                text(c, "ZIDENTITY").unwrap_or_else(|| format!("conversation:{pk}")),
                name_of_contact(c),
            ),
            (None, Some(g)) => (
                ChatKind::Group,
                blob(&r, "ZGROUPID")
                    .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
                    .unwrap_or_else(|| format!("conversation:{pk}")),
                Some(g.clone()),
            ),
            (None, None) => (ChatKind::Group, format!("conversation:{pk}"), None),
        };
        if let Some(c) = int(&r, "ZCONTACT") {
            partner.insert(pk, c);
        }
        let mut chat = Chat::new(key, kind, name);
        chat.last_message = when(real(&r, "ZLASTUPDATE"));
        chat.unread = int(&r, "ZUNREADMESSAGECOUNT").map_or(0, |n| n.max(0) as u32);
        by_pk.insert(pk, chats.len());
        chats.push(chat);
    }

    // The media rows and the files the store keeps them in.
    let files = data_of(db, "ZFILEDATA");
    let images = data_of(db, "ZIMAGEDATA");
    let videos = data_of(db, "ZVIDEODATA");
    let sounds = data_of(db, "ZAUDIODATA");
    let id_hex = |r: &Row, col: &str| -> Option<String> {
        blob(r, col).map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
    };

    // Live messages, then the rows SQLite deleted and left in the file.
    let live = super::store_rows(db, "ZMESSAGE", Some("Z_PK"));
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
    let carved: Vec<Row> = deleted_rows(db, "ZMESSAGE", Some("Z_PK"), super::MAX_STORE_ROWS)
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
    // What each message says, by its identifier, for the replies that quote it.
    let said: HashMap<String, (Option<i64>, bool, Option<String>)> = live
        .iter()
        .filter_map(|r| {
            Some((
                id_hex(r, "ZID")?,
                (
                    int(r, "ZCONVERSATION"),
                    int(r, "ZISOWN") == Some(1),
                    text_of(r.get("ZTEXT"), 200).or_else(|| text_of(r.get("ZCAPTION"), 200)),
                ),
            ))
        })
        .collect();

    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let Some(conv) = int(r, "ZCONVERSATION") else {
            continue;
        };
        let row = match (int(r, "Z_PK"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        let Some(&chat_at) = by_pk.get(&conv) else {
            continue;
        };
        let entity = int(r, "Z_ENT").unwrap_or(0);
        let from_me = int(r, "ZISOWN") == Some(1);
        let sender_pk = int(r, "ZSENDER").or_else(|| partner.get(&conv).copied());
        let sender_row = sender_pk.and_then(|p| contacts_by_pk.get(&p).copied());
        let mut m = Message {
            chat: chats[chat_at].key.clone(),
            row,
            id: id_hex(r, "ZID"),
            from_me,
            sender: (!from_me)
                .then(|| sender_row.and_then(|c| text(c, "ZIDENTITY")))
                .flatten(),
            sender_name: (!from_me)
                .then(|| sender_row.and_then(&name_of_contact))
                .flatten(),
            sent: when(real(r, "ZDATE")),
            kind: MessageKind::Text,
            text: text_of(r.get("ZTEXT"), MAX_TEXT),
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
        // Who it reached and when (what the other person's app told).
        if from_me {
            let who = chats[chat_at].name.clone().unwrap_or_default();
            let lines: Vec<String> = [
                ("Delivered", real(r, "ZDELIVERYDATE")),
                ("Read", real(r, "ZREADDATE")),
            ]
            .into_iter()
            .filter_map(|(w, d)| Some(format!("{who}: {w} {} UTC", when(d)?)))
            .collect();
            m.receipts = (!lines.is_empty()).then(|| lines.join("\n"));
        }
        if let Some(q) = id_hex(r, "ZQUOTEDMESSAGEID") {
            m.quote = said.get(&q).map(|(c, mine, words)| {
                let who = if *mine {
                    "me".to_string()
                } else {
                    c.and_then(|c| partner.get(&c))
                        .and_then(|p| contacts_by_pk.get(p))
                        .and_then(|c| name_of_contact(c))
                        .unwrap_or_default()
                };
                format!("{who}: {}", words.clone().unwrap_or_default())
            });
        }
        // The media: the file itself, else its thumbnail.
        let mut attach = |data_key: &str,
                          thumb_key: &str,
                          pool: &HashMap<i64, Vec<u8>>,
                          mime: &str,
                          m: &mut Message| {
            media += 1;
            let full = int(r, data_key)
                .and_then(|k| pool.get(&k))
                .and_then(|b| external_binary(b));
            let thumb = int(r, thumb_key)
                .and_then(|k| images.get(&k))
                .and_then(|b| external_binary(b));
            let mut a = Attachment {
                title: text(r, "ZFILENAME"),
                size: int(r, "ZFILESIZE").and_then(|s| u64::try_from(s).ok()),
                ..Default::default()
            };
            match (full, thumb) {
                (Some(Data::External(name)), thumb) => {
                    a.path = Some(format!("{EXTERNAL}/{name}"));
                    if let Some(Data::Inline(t)) = thumb {
                        a.thumbnail_data = Some(t);
                    }
                }
                (Some(Data::Inline(bytes)), _) => a.thumbnail_data = Some(bytes),
                (None, Some(Data::Inline(t))) => a.thumbnail_data = Some(t),
                _ => {}
            }
            if a.path.is_some() || a.thumbnail_data.is_some() {
                media_found += 1;
            }
            m.kind = if mime.starts_with("image/") {
                MessageKind::Image
            } else if mime.starts_with("video/") {
                MessageKind::Video
            } else if mime.starts_with("audio/") {
                MessageKind::Audio
            } else {
                MessageKind::Document
            };
            m.attachment = Some(a);
        };
        match entity {
            // A file (a picture sent as a file): its caption is the words.
            17 => {
                let mime = text(r, "ZMIMETYPE").unwrap_or_default();
                m.text = text_of(r.get("ZCAPTION"), MAX_TEXT);
                attach("ZDATA", "ZTHUMBNAIL", &files, &mime, &mut m);
            }
            // The other media kinds, read the same way (no example in the store read so far).
            18 => {
                m.text = text_of(r.get("ZCAPTION"), MAX_TEXT);
                attach("ZIMAGE", "ZTHUMBNAIL1", &images, "image/jpeg", &mut m);
            }
            22 => {
                m.text = text_of(r.get("ZCAPTION"), MAX_TEXT);
                attach("ZVIDEO", "ZTHUMBNAIL2", &videos, "video/mp4", &mut m);
            }
            15 => {
                m.text = None;
                attach("ZAUDIO", "ZTHUMBNAIL", &sounds, "audio/mp4", &mut m);
                if let Some(a) = m.attachment.as_mut() {
                    a.duration_s = real(r, "ZDURATION").map(|d| d.max(0.0) as u64);
                }
            }
            19 => {
                m.kind = MessageKind::Location;
                m.text = None;
                m.attachment = Some(Attachment {
                    latitude: real(r, "ZLATITUDE"),
                    longitude: real(r, "ZLONGITUDE"),
                    title: text(r, "ZPOINAME").or_else(|| text(r, "ZPOIADDRESS")),
                    ..Default::default()
                });
            }
            16 => {
                m.kind = MessageKind::Other(16);
                m.text = None;
            }
            20 => {
                // A call (`ZTYPE1` 11: its JSON has the length and who started it), or a notice.
                let code = int(r, "ZTYPE1");
                let call: Option<Json> =
                    blob(r, "ZARG").and_then(|b| serde_json::from_slice(b).ok());
                m.event = code;
                match (code, call) {
                    (Some(11), Some(j)) => {
                        m.kind = MessageKind::Call;
                        m.from_me = j.get("CallInitiator").and_then(Json::as_bool) == Some(true);
                        m.text = Some(match j.get("CallTime").and_then(Json::as_str) {
                            Some(t) => format!("call: {t}"),
                            None => "call".into(),
                        });
                    }
                    _ => {
                        m.kind = MessageKind::System;
                        m.text = text(r, "ZTEXT");
                    }
                }
            }
            _ => {}
        }
        if is_carved || real(r, "ZDELETEDAT").is_some_and(|d| d > 0.0) {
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
            value: format!("{media_found} of {media} with a file or a picture in the store"),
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
    let contacts = contacts_rows
        .iter()
        .filter_map(|c| {
            Some(Contact {
                id: text(c, "ZIDENTITY")?,
                name: name_of_contact(c),
                push_name: text(c, "ZPUBLICNICKNAME"),
                phone: text(c, "ZVERIFIEDMOBILENO"),
                address_book: false,
                ..Default::default()
            })
        })
        .collect();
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

#[cfg(test)]
mod tests;
