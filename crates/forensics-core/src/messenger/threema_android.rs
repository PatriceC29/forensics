//! Threema on Android (`ch.threema.app`): `…/databases/threema4.db`, SQLCipher 4 over the app's
//! master key (format read in Threema's open-source code, checked on a real image).
//!
//! **The key.** `files/key.dat` (version 1 of the key file, used up to Threema 6.1) is `protection
//! (1 byte) | key (32) | salt (8) | verification (4)`: the key is XORed with a constant of the
//! application's, and the verification is the start of its SHA-1. Protection 0 is no passphrase --
//! the key is then in the file; 2 is a passphrase (scrypt), which this does not try. The database's
//! passphrase is the text `x"<the key in lower case hexadecimal>"` -- with a double quote, so SQLCipher
//! takes it for a passphrase, not for a raw key -- run through PBKDF2 for **one round** (the
//! application sets `kdf_iter = 1`), the other parameters being SQLCipher 4's.
//!
//! **The tables.** `contacts` (`identity`, names, `verificationLevel`), `message` (a conversation
//! with one person: `identity` is *the other person's*, whoever sent it; `outbox` 1 for the owner's),
//! `m_group` / `m_group_message` / `group_member`, `distribution_list*` (a broadcast list). A
//! message: `type` (0 text, 4 location, 6 notice, 7 poll, 8 file, 9 call, 10-13 notices), `body`
//! (the text; a JSON array for the others), `caption`, `postedAtUtc` (the sender's clock, in
//! milliseconds), `state` (`READ`, `DELIVERED`, … and `USERACK` / `USERDEC`: the thumbs up and down
//! of the person who received it), `quotedMessageId` (the `apiMessageId` of the quoted message),
//! `deliveredAtUtc` / `readAtUtc` (of an outgoing one), `deletedAtUtc`. A file's body is
//! `[blobId, key, mime, size, name, rendering, downloaded, caption, thumbnail mime, {meta}]`; a
//! call's `[1, {"status", "callId", "duration"}]` (status 1 missed, 2 finished, 3 rejected, 4 aborted).
//!
//! **The files are encrypted with the same key** and sit on the shared storage
//! (`Android/data/ch.threema.app/files/data/`): a message's file is `.<uid without its dashes>`
//! (its thumbnail the same with `_T`) -- a name the store gives, nothing guessed --, each `IV (16) |
//! AES-256-CBC (PKCS#7)`. A person's picture is `.avatar/.<c|p|a>-<base 32 of SHA-256("c-" +
//! identity)>.nomedia` (or `.profile-pictures/`): `c` the one the owner set, `p` the one the person
//! shares, `a` the phone's address book's.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value as Json;
use sha1::{Digest, Sha1};
use sha2::Sha256;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, PictureOwner,
    PictureSource, ProfilePicture, Store,
};
use crate::datasource::DataSource;
use crate::sqlite::cipher::Cipher;
use crate::sqlite::rows::{deleted_rows, int, text, text_of, Row};
use crate::sqlite::Database;

pub use super::threema::APP;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// A body read as JSON is at most this long.
const MAX_JSON: usize = 1 << 20;
/// The folder of the files, under the shared storage.
pub const DATA_UNDER_MEDIA: &str = "Android/data/ch.threema.app/files/data";
/// Added to a group message's row, so that no two messages of the account share one.
const GROUP_ROWS: i64 = 1 << 40;
/// Added to a broadcast list message's row.
const LIST_ROWS: i64 = 2 << 40;
/// The constant the key file's key is XORed with (Threema's source, "retained for compatibility").
const OBFUSCATION: [u8; 32] = [
    0x95, 0x0d, 0x26, 0x7a, 0x88, 0xea, 0x77, 0x10, 0x9c, 0x50, 0xe7, 0x3f, 0x47, 0xe0, 0x69, 0x72,
    0xda, 0xc4, 0x39, 0x7c, 0x99, 0xea, 0x7e, 0x67, 0xaf, 0xfd, 0xdd, 0x32, 0xda, 0x35, 0xf7, 0x0c,
];

/// Whether `path` is Threema's store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/ch.threema.app/databases/threema4.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// Why the store did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locked {
    /// No `files/key.dat` beside the database.
    NoKeyFile,
    /// The key is protected by a passphrase, or kept in a newer layout.
    Protected,
    /// The key read does not open the database.
    WrongKey,
}

impl Locked {
    /// The word the case stores (the interface has the sentence).
    pub fn code(self) -> &'static str {
        match self {
            Locked::NoKeyFile => "threemaNoKeyFile",
            Locked::Protected => "threemaProtected",
            Locked::WrongKey => "wrongKey",
        }
    }
}

/// What a store that did not open gives: its account, saying why.
pub fn locked(why: Locked) -> Store {
    Store {
        account: Account {
            app: APP,
            facts: vec![Fact {
                key: "locked".into(),
                value: why.code().into(),
            }],
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The master key in `key.dat`, when the file holds it in the clear and says it is the right one.
pub fn master_key(file: &[u8]) -> Result<[u8; 32], Locked> {
    let [protection, rest @ ..] = file else {
        return Err(Locked::NoKeyFile);
    };
    if *protection != 0 || rest.len() < 32 + 8 + 4 {
        return Err(Locked::Protected);
    }
    let mut key = [0u8; 32];
    for (k, (c, o)) in key.iter_mut().zip(rest[..32].iter().zip(OBFUSCATION)) {
        *k = c ^ o;
    }
    let check = Sha1::digest(key);
    if check[..4] != rest[40..44] {
        return Err(Locked::WrongKey);
    }
    Ok(key)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// RFC 4648 base 32, upper case, no padding.
fn base32(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        acc = acc << 8 | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(DIGITS[(acc >> bits & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(DIGITS[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

/// The database in `db` (and its `-wal`) as plain SQLite, opened with the master `key`.
pub fn open(
    db: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    key: &[u8; 32],
) -> Result<Database, Locked> {
    let passphrase = format!("x\"{}\"", hex(key));
    let cipher = Cipher::open_passphrase(db.as_ref(), passphrase.as_bytes(), 1, 4096)
        .map_err(|_| Locked::WrongKey)?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(db), wal).map_err(|_| Locked::WrongKey)
}

/// A `<string name="…">value</string>` of a preferences file.
pub fn preference(xml: &str, name: &str) -> Option<String> {
    let open = format!("<string name=\"{name}\">");
    let from = xml.find(&open)? + open.len();
    let value = &xml[from..from + xml[from..].find("</string>")?];
    let value = value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    Some(value).filter(|v| !v.trim().is_empty())
}

fn json(body: Option<&str>) -> Option<Json> {
    let body = body.filter(|b| b.len() <= MAX_JSON)?;
    serde_json::from_str(body).ok()
}

/// A picture's name in the folder of the pictures (`c`, `p` or `a`).
fn picture_name(prefix: char, identity: &str) -> String {
    let hash = Sha256::digest(format!("c-{identity}"));
    format!(".{prefix}-{}", base32(&hash))
}

/// What a message's file is called, from its `uid`.
fn file_name(uid: &str) -> String {
    format!(".{}", uid.replace('-', "").to_lowercase())
}

/// How the other person's app reacted to a message, as an emoji.
fn thumb(state: Option<&str>) -> Option<&'static str> {
    match state? {
        "USERACK" => Some("👍"),
        "USERDEC" => Some("👎"),
        _ => None,
    }
}

fn call_words(status: i64, duration: Option<i64>) -> String {
    let what = match status {
        1 => "missed",
        2 => "finished",
        3 => "rejected",
        4 => "aborted",
        _ => "other",
    };
    match duration.filter(|d| *d > 0) {
        Some(d) => format!("call: {what}, {d} s"),
        None => format!("call: {what}"),
    }
}

/// Everything one table of messages is read with.
struct Table<'a> {
    name: &'a str,
    /// The column that says which conversation (`groupId`) and the conversations' keys by it;
    /// none for the one-to-one table, where the other person's identity says.
    chat: Option<(&'a str, &'a HashMap<i64, String>)>,
    row_offset: i64,
}

/// The conversations and messages of `db`. `key` is the master key (the files are opened with it),
/// `prefs` the application's preferences file, `files` the files of `DATA_UNDER_MEDIA` and of the
/// pictures' folders (`.avatar`, `.profile-pictures`) that exist, by their paths.
pub fn read(db: &Database, key: &[u8; 32], prefs: Option<&str>, files: &[String]) -> Store {
    use base64::Engine;
    let key64 = base64::engine::general_purpose::STANDARD.encode(key);
    let by_name: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_lowercase(), p)))
        .collect();
    let own = prefs.and_then(|p| preference(p, "identity"));

    let contact_rows = super::store_rows(db, "contacts", Some("identity"));
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    for r in &contact_rows {
        let Some(id) = text(r, "identity") else {
            continue;
        };
        let full = [text(r, "firstName"), text(r, "lastName")]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let nick = text(r, "publicNickName").filter(|n| !n.trim().is_empty());
        let name = Some(full).filter(|f| !f.is_empty());
        names.insert(
            id.clone(),
            name.clone()
                .or_else(|| nick.clone())
                .unwrap_or_else(|| id.clone()),
        );
        contacts.push(Contact {
            id,
            name,
            push_name: nick,
            ..Default::default()
        });
    }
    let name_of = |id: &str| names.get(id).cloned();

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut group_key: HashMap<i64, String> = HashMap::new();
    let members = super::store_rows(db, "group_member", Some("id"));
    for r in super::store_rows(db, "m_group", Some("id")) {
        let Some(id) = int(&r, "id") else { continue };
        let key = format!("group-{id}");
        let mut chat = Chat::new(key.clone(), ChatKind::Group, text(&r, "name"));
        chat.creator = text(&r, "creatorIdentity");
        chat.created = text(&r, "createdAt")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .and_then(|ms| super::utc_millis(Some(ms)));
        chat.removed = int(&r, "deleted") == Some(1);
        chat.archived = int(&r, "isArchived") == Some(1);
        chat.members = members
            .iter()
            .filter(|m| int(m, "groupId") == Some(id))
            .filter_map(|m| text(m, "identity"))
            .map(|identity| Member {
                name: name_of(&identity),
                admin: chat.creator.as_deref() == Some(identity.as_str()),
                active: true,
                id: identity,
            })
            .collect();
        group_key.insert(id, key.clone());
        at.insert(key, chats.len());
        chats.push(chat);
    }
    let list_members = super::store_rows(db, "distribution_list_member", Some("id"));
    let mut list_key: HashMap<i64, String> = HashMap::new();
    for r in super::store_rows(db, "distribution_list", Some("id")) {
        let Some(id) = int(&r, "id") else { continue };
        let key = format!("list-{id}");
        let mut chat = Chat::new(key.clone(), ChatKind::Broadcast, text(&r, "name"));
        chat.created = text(&r, "createdAt")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .and_then(|ms| super::utc_millis(Some(ms)));
        chat.archived = int(&r, "isArchived") == Some(1);
        chat.hidden = int(&r, "isHidden") == Some(1);
        chat.members = list_members
            .iter()
            .filter(|m| int(m, "distributionListId") == Some(id))
            .filter_map(|m| {
                let identity = text(m, "identity")?;
                Some(Member {
                    name: name_of(&identity),
                    admin: false,
                    active: int(m, "isActive") != Some(0),
                    id: identity,
                })
            })
            .collect();
        list_key.insert(id, key.clone());
        at.insert(key, chats.len());
        chats.push(chat);
    }

    let (mut media, mut media_found) = (0usize, 0usize);
    let mut messages: Vec<Message> = Vec::new();
    for table in [
        Table {
            name: "message",
            chat: None,
            row_offset: 0,
        },
        Table {
            name: "m_group_message",
            chat: Some(("groupId", &group_key)),
            row_offset: GROUP_ROWS,
        },
        Table {
            name: "distribution_list_message",
            chat: Some(("distributionListId", &list_key)),
            row_offset: LIST_ROWS,
        },
    ] {
        let live = super::store_rows(db, table.name, Some("id"));
        // The rows SQLite deleted and left in the file, that no live row repeats.
        let seen: std::collections::HashSet<(Option<String>, Option<i64>)> = live
            .iter()
            .map(|r| (text(r, "apiMessageId"), int(r, "postedAtUtc")))
            .collect();
        let carved: Vec<Row> = deleted_rows(db, table.name, Some("id"), super::MAX_STORE_ROWS)
            .into_iter()
            .map(|(r, _)| r)
            .filter(|r| !seen.contains(&(text(r, "apiMessageId"), int(r, "postedAtUtc"))))
            .collect();
        // What each message said, for the replies that quote it (its `apiMessageId`).
        let said: HashMap<String, (bool, Option<String>)> = live
            .iter()
            .filter_map(|r| {
                Some((
                    text(r, "apiMessageId")?,
                    (
                        int(r, "outbox") == Some(1),
                        text_of(r.get("body"), 200)
                            .filter(|_| int(r, "type") == Some(0))
                            .or_else(|| text(r, "caption")),
                    ),
                ))
            })
            .collect();
        for (n, (r, is_carved)) in live
            .iter()
            .map(|r| (r, false))
            .chain(carved.iter().map(|r| (r, true)))
            .enumerate()
        {
            let chat_key = match table.chat {
                None => text(r, "identity"),
                Some((col, keys)) => int(r, col).and_then(|g| keys.get(&g).cloned()),
            };
            let Some(chat_key) = chat_key else { continue };
            let row = match (int(r, "id"), is_carved) {
                (Some(id), false) if id > 0 => table.row_offset + id,
                (_, true) => table.row_offset - (n as i64) - 1,
                _ => continue,
            };
            let chat_at = match at.get(&chat_key) {
                Some(&i) => i,
                None => {
                    let name = name_of(&chat_key);
                    at.insert(chat_key.clone(), chats.len());
                    chats.push(Chat::new(chat_key.clone(), ChatKind::Direct, name));
                    chats.len() - 1
                }
            };
            let from_me = int(r, "outbox") == Some(1);
            let sender = (!from_me && table.chat.is_some())
                .then(|| text(r, "identity"))
                .flatten()
                .or_else(|| (!from_me).then(|| chat_key.clone()));
            let kind_code = int(r, "type").unwrap_or(0);
            let body = text_of(r.get("body"), MAX_TEXT);
            let mut m = Message {
                chat: chat_key.clone(),
                row,
                id: text(r, "apiMessageId"),
                from_me,
                sender_name: sender.as_deref().and_then(&name_of),
                sender,
                sent: super::utc_millis(int(r, "postedAtUtc").filter(|t| *t > 0)),
                kind: MessageKind::Text,
                text: None,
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
            let who = chats[chat_at].name.clone().unwrap_or_default();
            if from_me && table.chat.is_none() {
                let lines: Vec<String> = [
                    ("Delivered", int(r, "deliveredAtUtc")),
                    ("Read", int(r, "readAtUtc")),
                ]
                .into_iter()
                .filter_map(|(w, ms)| {
                    Some(format!(
                        "{who}: {w} {} UTC",
                        super::utc_millis(ms.filter(|t| *t > 0))?
                    ))
                })
                .collect();
                m.receipts = (!lines.is_empty()).then(|| lines.join("\n"));
            }
            m.reactions = thumb(text(r, "state").as_deref()).map(|e| {
                // On a received message the thumb is the owner's, on a sent one the other person's.
                let by = if from_me { who.clone() } else { "me".into() };
                format!("{e} {by}")
            });
            if let Some((mine, words)) = text(r, "quotedMessageId").and_then(|q| said.get(&q)) {
                let by = if *mine { "me".to_string() } else { who.clone() };
                m.quote = Some(format!("{by}: {}", words.clone().unwrap_or_default()));
            }
            match kind_code {
                0 => m.text = body,
                // A place: `[latitude, longitude, accuracy, address, name]`.
                4 => {
                    m.kind = MessageKind::Location;
                    let j = json(body.as_deref());
                    let at = |i: usize| j.as_ref().and_then(|j| j.get(i));
                    m.attachment = Some(Attachment {
                        latitude: at(0).and_then(Json::as_f64),
                        longitude: at(1).and_then(Json::as_f64),
                        title: at(4)
                            .and_then(Json::as_str)
                            .or_else(|| at(3).and_then(Json::as_str))
                            .map(str::to_string)
                            .or_else(|| text(r, "caption")),
                        ..Default::default()
                    });
                }
                8 => {
                    media += 1;
                    let j = json(body.as_deref());
                    let at = |i: usize| j.as_ref().and_then(|j| j.get(i));
                    let mime = at(2).and_then(Json::as_str).unwrap_or_default();
                    m.kind = if mime == "image/gif" {
                        MessageKind::Gif
                    } else if mime.starts_with("image/") {
                        MessageKind::Image
                    } else if mime.starts_with("video/") {
                        MessageKind::Video
                    } else if mime.starts_with("audio/") {
                        MessageKind::Audio
                    } else {
                        MessageKind::Document
                    };
                    m.text = text(r, "caption")
                        .or_else(|| at(7).and_then(Json::as_str).map(str::to_string))
                        .filter(|c| !c.trim().is_empty());
                    let size = at(3).and_then(Json::as_u64).filter(|s| *s > 0);
                    let path = text(r, "uid")
                        .and_then(|u| by_name.get(&file_name(&u)).copied().cloned())
                        .filter(|_| size.is_some());
                    if path.is_some() {
                        media_found += 1;
                    }
                    m.attachment = Some(Attachment {
                        key: path.as_ref().map(|_| key64.clone()),
                        path,
                        title: at(4).and_then(Json::as_str).map(str::to_string),
                        size,
                        duration_s: j
                            .as_ref()
                            .and_then(|j| j.get(9)?.get("d")?.as_f64())
                            .map(|d| d.max(0.0) as u64),
                        ..Default::default()
                    });
                }
                9 => {
                    m.kind = MessageKind::Call;
                    let j = json(body.as_deref());
                    let params = j.as_ref().and_then(|j| j.get(1));
                    let status = params
                        .and_then(|p| p.get("status"))
                        .and_then(Json::as_i64)
                        .unwrap_or(0);
                    m.event = Some(status);
                    m.text = Some(call_words(
                        status,
                        params
                            .and_then(|p| p.get("duration"))
                            .and_then(Json::as_i64),
                    ));
                }
                // A notice (`[type, {parameters}]`, or the words themselves): shown as the
                // application wrote it.
                6 | 10..=13 => {
                    m.kind = MessageKind::System;
                    m.event = Some(kind_code);
                    m.text = body;
                }
                code => {
                    m.kind = MessageKind::Other(code);
                    m.text = text(r, "caption");
                }
            }
            if is_carved || int(r, "deletedAtUtc").is_some_and(|d| d > 0) {
                m.kind = MessageKind::Deleted;
            }
            messages.push(m);
        }
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(c) = chats.iter_mut().find(|c| c.key == m.chat) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }

    // The pictures: the one the owner set, else the one the person shares, else the address book's.
    let mut pictures = Vec::new();
    let mut picture_of = |identity: &str, owner: PictureOwner, key: String| {
        let found = ['c', 'p', 'a']
            .into_iter()
            .map(|prefix| picture_name(prefix, identity).to_lowercase())
            .find_map(|stem| {
                files
                    .iter()
                    .find(|p| {
                        p.rsplit('/')
                            .next()
                            .is_some_and(|n| n.to_lowercase().starts_with(&stem))
                    })
                    .cloned()
            });
        if let Some(path) = found {
            pictures.push(ProfilePicture {
                owner,
                key,
                source: PictureSource::Encrypted {
                    path,
                    key: key64.clone(),
                    size: None,
                },
            });
        }
    };
    for c in &contacts {
        picture_of(&c.id, PictureOwner::Contact, c.id.clone());
    }
    if let Some(id) = &own {
        picture_of(id, PictureOwner::Account, String::new());
    }

    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with their file in the volume"),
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
            id: own,
            name: prefs.and_then(|p| preference(p, "nickname")),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

#[cfg(test)]
mod tests;
