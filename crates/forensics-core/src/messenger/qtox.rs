//! qTox, a client of the Tox network (Windows `%APPDATA%\tox\`, Linux `~/.config/tox/`, macOS
//! `~/Library/Application Support/Tox/`): `<profile>.db`, the history, **plain SQLite** when the profile
//! has no password (SQLCipher otherwise -- not read here), beside `<profile>.tox` (the Tox state: keys,
//! friends) and `<profile>.ini`.
//!
//! History schema 4 (qTox 1.17): `peers` (`id`, `public_key` -- a person's Tox key, the account's own among
//! them), `aliases` (`owner` a peer, `display_name` the name it had when it wrote), `history` (`timestamp`
//! in milliseconds since 1970 UTC, `chat_id` the peer of the conversation, `sender_alias`, `message`,
//! `file_id`), `file_transfers` (`file_name`, `file_path` -- where the sender took it from, or where the
//! receiver saved it --, `file_hash` the SHA-256 of its content, `file_size`, `direction` 0 sent, 1
//! received, `file_state` 5 finished). A conversation is between the account and one friend: a message
//! whose author is not the conversation's peer is the account's.
//!
//! **A file is linked by the path the history gives**, on this volume (`C:` is the volume the profile is
//! on); a file on another drive (`F:`, a removable one) is named, not linked.
//!
//! `<profile>.tox` without a password (an encrypted one starts `toxEsave`): `0u32`, the cookie
//! `0x15ed1b1f`, then sections (`u32` length, `u16` type, `u16` cookie `0x01ce`, little-endian): 1 the
//! nospam and the keys (the public key is the account's; the secret key is never read), 3 the friends --
//! each 2 216 bytes, toxcore's padded `Saved_Friend`: status, public key, the friend request, name and
//! status message with their lengths (big-endian), the friend's status, nospam, **when it was last seen
//! online** (seconds, big-endian) --, 4 the account's name, 5 its status message, 255 the end. The Tox ID
//! others add is the public key, the nospam and their two-byte XOR checksum.

use std::collections::{HashMap, HashSet};

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, deleted_rows, int, Row};
use crate::sqlite::{Database, Value};

pub const APP: &str = "qtox";
/// A Tox state read at most.
pub const MAX_STATE: u64 = 16 << 20;
/// A friend in the Tox state (toxcore's padded `Saved_Friend`).
const FRIEND_LEN: usize = 2216;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is a qTox history (`<profile>.db` in the profile folder).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with(".db")
        && [
            "/appdata/roaming/tox/",
            "/.config/tox/",
            "/application support/tox/",
        ]
        .iter()
        .any(|d| {
            lower
                .rsplit_once('/')
                .is_some_and(|(dir, _)| format!("{dir}/").ends_with(d))
        })
}

/// A cell as text, whether the store wrote it as text or as bytes.
fn cell(r: &Row, col: &str) -> Option<String> {
    match r.get(col)? {
        Value::Text(t) => Some(t.clone()),
        Value::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

/// A Windows path of the profile's drive as a path of the volume (`C:/Users/x` -> `/Users/x`).
fn on_volume(path: &str) -> Option<String> {
    let p = path.replace('\\', "/");
    let rest = p.strip_prefix("C:/").or_else(|| p.strip_prefix("c:/"))?;
    Some(format!("/{rest}"))
}

fn kind_of(name: &str) -> MessageKind {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
    match ext {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "heic" => MessageKind::Image,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "m4v" | "wmv" => MessageKind::Video,
        "mp3" | "ogg" | "opus" | "wav" | "m4a" | "flac" => MessageKind::Audio,
        _ => MessageKind::Document,
    }
}

/// What a profile's Tox state says.
#[derive(Debug, Default, PartialEq)]
pub struct Profile {
    pub public_key: String,
    pub tox_id: String,
    pub name: Option<String>,
    pub status_message: Option<String>,
    pub friends: Vec<Friend>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Friend {
    pub public_key: String,
    pub name: Option<String>,
    pub status_message: Option<String>,
    /// Naive UTC.
    pub last_seen: Option<String>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// A string of the state: `len` bytes (big-endian length at `len_at`) of the field at `at`, at most `max`.
fn field(d: &[u8], at: usize, max: usize, len_at: usize) -> Option<String> {
    let n = usize::from(u16::from_be_bytes(
        d.get(len_at..len_at + 2)?.try_into().ok()?,
    ))
    .min(max);
    let s = String::from_utf8_lossy(d.get(at..at + n)?)
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

/// The Tox state `b` (`<profile>.tox`), when it is one and not encrypted.
pub fn profile(b: &[u8]) -> Option<Profile> {
    if b.get(..4)? != [0; 4] || b.get(4..8)? != 0x15ed_1b1f_u32.to_le_bytes() {
        return None;
    }
    let mut p = Profile::default();
    let mut at = 8usize;
    // A handful of sections: a bound against a file made of empty ones.
    for _ in 0..256 {
        let Some(head) = b.get(at..at + 8) else { break };
        let len = u32::from_le_bytes(head[..4].try_into().ok()?) as usize;
        let kind = u16::from_le_bytes([head[4], head[5]]);
        if u16::from_le_bytes([head[6], head[7]]) != 0x01ce {
            break;
        }
        let start = at + 8;
        let Some(d) = start.checked_add(len).and_then(|end| b.get(start..end)) else {
            break;
        };
        at = start + len;
        let text = || {
            let s = String::from_utf8_lossy(d).trim().to_string();
            (!s.is_empty()).then_some(s)
        };
        match kind {
            1 => {
                let (Some(nospam), Some(key)) = (d.get(..4), d.get(4..36)) else {
                    continue;
                };
                let mut check = [0u8; 2];
                for (i, x) in key.iter().chain(nospam).enumerate() {
                    check[i % 2] ^= x;
                }
                p.public_key = hex(key);
                p.tox_id = format!("{}{}{}", hex(key), hex(nospam), hex(&check));
            }
            3 => {
                for f in d.chunks_exact(FRIEND_LEN) {
                    let seen = u64::from_be_bytes(f[2208..2216].try_into().ok()?);
                    p.friends.push(Friend {
                        public_key: hex(&f[1..33]),
                        name: field(f, 1060, 128, 1188),
                        status_message: field(f, 1190, 1007, 2198),
                        last_seen: i64::try_from(seen)
                            .ok()
                            .filter(|s| *s > 0)
                            .and_then(|s| s.checked_mul(1000))
                            .and_then(|ms| super::utc_millis(Some(ms))),
                    });
                }
            }
            4 => p.name = text(),
            5 => p.status_message = text(),
            255 => break,
            _ => {}
        }
    }
    (!p.public_key.is_empty()).then_some(p)
}

/// The history `db` of the profile `profile` (its file's name without `.db`) and its Tox state `tox`;
/// `exists` says whether a path of the volume is a file.
pub fn read(
    db: &Database,
    profile: &str,
    tox: Option<&Profile>,
    exists: &dyn Fn(&str) -> bool,
) -> Store {
    let keys: HashMap<i64, String> = super::store_rows(db, "peers", Some("id"))
        .iter()
        .filter_map(|r| Some((int(r, "id")?, cell(r, "public_key")?)))
        .collect();
    // alias -> (owner, name); a peer's latest name.
    let mut aliases: HashMap<i64, (i64, String)> = HashMap::new();
    let mut latest: HashMap<i64, (i64, String)> = HashMap::new();
    for r in super::store_rows(db, "aliases", Some("id")) {
        let (Some(id), Some(owner), Some(name)) =
            (int(&r, "id"), int(&r, "owner"), cell(&r, "display_name"))
        else {
            continue;
        };
        aliases.insert(id, (owner, name.clone()));
        if latest.get(&owner).is_none_or(|(at, _)| *at < id) {
            latest.insert(owner, (id, name));
        }
    }
    let files: HashMap<i64, Row> = super::store_rows(db, "file_transfers", Some("id"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "id")?, r)))
        .collect();

    let live = super::store_rows(db, "history", Some("id"));
    let live_ids: HashSet<i64> = live.iter().filter_map(|r| int(r, "id")).collect();
    // A message deleted from the history ("clear history"), still in the file.
    let carved: Vec<Row> = deleted_rows(db, "history", Some("id"), super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| int(r, "id").is_some_and(|id| !live_ids.contains(&id)))
        .collect();

    let mut me: Option<i64> = None;
    let mut chats: HashMap<i64, Chat> = HashMap::new();
    let mut messages = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for (r, gone) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
    {
        let (Some(row), Some(chat)) = (int(r, "id"), int(r, "chat_id")) else {
            continue;
        };
        let Some(chat_key) = keys.get(&chat).cloned() else {
            continue;
        };
        let author = int(r, "sender_alias").and_then(|a| aliases.get(&a));
        let from_me = author.is_some_and(|(owner, _)| *owner != chat);
        if from_me {
            me = me.or(author.map(|(o, _)| *o));
        }
        chats.entry(chat).or_insert_with(|| {
            Chat::new(
                chat_key.clone(),
                ChatKind::Direct,
                latest.get(&chat).map(|(_, n)| n.clone()),
            )
        });
        let mut m = Message {
            chat: chat_key.clone(),
            row,
            id: None,
            from_me,
            sender: (!from_me).then(|| chat_key.clone()),
            sender_name: (!from_me).then(|| author.map(|(_, n)| n.clone())).flatten(),
            sent: super::utc_millis(int(r, "timestamp").filter(|t| *t > 0)),
            kind: MessageKind::Text,
            text: cell(r, "message")
                .filter(|t| !t.is_empty())
                .map(|t| t.chars().take(MAX_TEXT).collect()),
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
        if let Some(f) = int(r, "file_id").and_then(|id| files.get(&id)) {
            media += 1;
            let name = cell(f, "file_name");
            let original = cell(f, "file_path");
            let path = original
                .as_deref()
                .and_then(on_volume)
                .filter(|p| exists(p));
            if path.is_some() {
                media_found += 1;
            }
            m.kind = kind_of(name.as_deref().unwrap_or_default());
            // Where it was taken from or saved to, and its SHA-256: what the history says of it.
            let hash = blob(f, "file_hash")
                .filter(|h| h.len() == 32)
                .map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>());
            let state = match int(f, "file_state") {
                Some(5) => None,
                Some(4) => Some("transfer cancelled"),
                Some(3) => Some("transfer broken"),
                Some(_) => Some("transfer not finished"),
                None => None,
            };
            m.text = Some(
                [
                    original.clone(),
                    hash.map(|h| format!("SHA-256 {h}")),
                    state.map(str::to_string),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("\n"),
            )
            .filter(|t| !t.is_empty());
            m.attachment = Some(Attachment {
                path,
                title: name,
                size: int(f, "file_size").and_then(|s| u64::try_from(s).ok()),
                ..Default::default()
            });
        }
        if gone {
            m.kind = MessageKind::Deleted;
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(c) = chats.values_mut().find(|c| c.key == m.chat) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }

    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file on this volume"),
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
    let own = me
        .and_then(|m| keys.get(&m).cloned())
        .or_else(|| tox.map(|t| t.public_key.clone()));
    if let Some(t) = tox {
        if t.public_key.len() == 64 {
            facts.push(Fact {
                key: "toxId".into(),
                value: t.tox_id.clone(),
            });
        }
        if let Some(s) = &t.status_message {
            facts.push(Fact {
                key: "statusMessage".into(),
                value: s.clone(),
            });
        }
    }
    // The people of the history and the friends of the state: the name they gave themselves (the
    // state's, else the one they last wrote under), their status message, when they were last seen.
    let mut people: HashMap<String, Contact> = HashMap::new();
    for (id, key) in &keys {
        if Some(key) == own.as_ref() {
            continue;
        }
        people.insert(
            key.clone(),
            Contact {
                id: key.clone(),
                push_name: latest.get(id).map(|(_, n)| n.clone()),
                ..Default::default()
            },
        );
    }
    for f in tox.map(|t| t.friends.as_slice()).unwrap_or_default() {
        let c = people
            .entry(f.public_key.clone())
            .or_insert_with(|| Contact {
                id: f.public_key.clone(),
                ..Default::default()
            });
        c.push_name = f.name.clone().or(c.push_name.take());
        c.about = f.status_message.clone();
        c.last_seen = f.last_seen.clone();
    }
    let mut contacts: Vec<Contact> = people.into_values().collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut chats: Vec<Chat> = chats.into_values().collect();
    chats.sort_by(|a, b| a.key.cmp(&b.key));
    Store {
        account: Account {
            app: APP,
            id: own,
            // The state's name, else the profile's: qTox records a file the account sent under its own
            // key with the friend's name, so the account's aliases do not name it.
            name: tox
                .and_then(|t| t.name.clone())
                .or_else(|| Some(profile.to_string())),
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
