//! Silent Phone (Silent Circle) on iPhone: `…/AppGroup/<id>/com.silentcircle.SilentPhone/Chat/
//! ChatMessages_cipher.db`, opened with a key the application derives from one keychain item -- no password.
//! Read from the application's published source (`silent-phone-ios`: `tiviengine/password.cpp`,
//! `DBManager/DBManager+Encryption.mm`) and checked against a real extraction.
//!
//! - **PWDKey**: the keychain item whose service is `_SIP_SC` and account `_SIP_USER_PWD_KEY` (access group
//!   `…SilentPhone.shared`), 64 hexadecimal digits = 32 bytes;
//! - **the store key** `K = SHA-256("axo_key_salt" ‖ PWDKey ‖ zeros)` over **128 bytes**: it is both
//!   the passphrase of the SQLCipher database (version 4, 256 000 rounds, 4 096-byte pages) and,
//!   as is, the AES-256 key of the second layer;
//! - **the second layer**: every `conversations.data` and `events.data` is AES-256-CFB (128-bit feedback)
//!   of a JSON, the IV being **the conversation's name, padded to 16 bytes by the characters
//!   `0123456789abcdef`'s tail** (`snprintf` into the buffer `"0123456789abcdef0123456789abcdef"`).

use std::collections::HashMap;
use std::sync::Arc;

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use super::{Account, Attachment, Chat, ChatKind, Contact, Message, MessageKind, Store};
use crate::datasource::DataSource;
use crate::sqlite::cipher::{Cipher, CipherError};
use crate::sqlite::rows::{int, text};
use crate::sqlite::{Database, Value};

pub const APP: &str = "silent_phone";
/// The keychain item's access group suffix, service and account.
pub const KEYCHAIN_GROUP: &str = "com.silentcircle.SilentPhone.shared";
pub const KEYCHAIN_ACCOUNT: &str = "_SIP_USER_PWD_KEY";
/// PWDKey, as the keychain holds it: hexadecimal digits.
pub const PWD_KEY_HEX_LEN: usize = 64;
const ROUNDS: u32 = 256_000;
const PAGE: usize = 4096;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Silent Phone's store.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.silentcircle.silentphone/chat/chatmessages_cipher.db")
}

/// The application's folder in its group (above `Chat/`).
pub fn group_folder(path: &str) -> Option<&str> {
    // Whatever the case of `Chat` (ASCII: the index is one in `path` itself).
    path.to_ascii_lowercase()
        .rfind("/chat/")
        .map(|i| &path[..i])
}

/// The user's name, from the name of a file of the group's `tivi/` folder (`axo_<name>_secure_sql.db`).
pub fn account_of(file_name: &str) -> Option<&str> {
    let name = file_name
        .strip_prefix("axo_")?
        .strip_suffix("_secure_sql.db")?;
    (!name.is_empty()).then_some(name)
}

/// The store key, from the keychain's PWDKey (hexadecimal text).
pub fn store_key(pwd_key_hex: &[u8]) -> Option<[u8; 32]> {
    let hex = std::str::from_utf8(pwd_key_hex).ok()?;
    if hex.len() != PWD_KEY_HEX_LEN || !hex.is_ascii() {
        return None;
    }
    let mut buf = [0u8; 128];
    buf[..12].copy_from_slice(b"axo_key_salt");
    for (i, byte) in buf[12..12 + PWD_KEY_HEX_LEN / 2].iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(Sha256::digest(buf).into())
}

/// The database in `db` (and its `-wal`) as plain SQLite, opened with the store key `key`.
pub fn open(
    db: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    key: &[u8; 32],
) -> Result<Database, CipherError> {
    let cipher = Cipher::open_passphrase(db.as_ref(), key, ROUNDS, PAGE)?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(db), wal)
        .map(Database::raw_text)
        .map_err(|_| CipherError::WrongKey)
}

/// What the second layer's IV is for the conversation `name`: its first 16 bytes, then, once the name
/// ends (a NUL), what `"0123456789abcdef0123456789abcdef"` had there.
fn iv_of(name: &str) -> [u8; 16] {
    let mut buf = *b"0123456789abcdef0123456789abcdef\0";
    let bytes = name.as_bytes();
    let n = bytes.len().min(32);
    buf[..n].copy_from_slice(&bytes[..n]);
    if n < 32 {
        buf[n] = 0;
    }
    buf[..16].try_into().unwrap_or([0; 16])
}

/// A second-layer value opened (AES-256-CFB, 128-bit feedback) with the store key.
pub fn unseal(name: &str, data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = aes::Aes256::new(&Array::from(*key));
    let mut previous = iv_of(name);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut stream = Array::from(previous);
        cipher.encrypt_block(&mut stream);
        out.extend(chunk.iter().zip(stream.iter()).map(|(c, k)| c ^ k));
        if chunk.len() == 16 {
            previous.copy_from_slice(chunk);
        }
    }
    out
}

fn json(name: &str, data: Option<&Value>, key: &[u8; 32]) -> Option<Json> {
    let Some(Value::Blob(b)) = data else {
        return None;
    };
    serde_json::from_slice(&unseal(name, b, key)).ok()
}

/// What a store says when its key is not to be found.
pub fn locked() -> Store {
    Store {
        account: Account {
            app: APP,
            id: None,
            name: None,
            facts: vec![super::Fact {
                key: "locked".into(),
                value:
                    "the keychain item that opens the store (_SIP_USER_PWD_KEY) is not in the case"
                        .into(),
            }],
        },
        chats: Vec::new(),
        contacts: Vec::new(),
        messages: Vec::new(),
        pictures: Vec::new(),
    }
}

/// What an attachment's `.sc` file says (an XML property list the application writes beside the store):
/// the file's real name and size and a small picture of it. The file itself is in the application's
/// cloud (its `Scloud_Segments` pieces), not on the phone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Preview {
    pub name: Option<String>,
    pub size: Option<u64>,
    pub mime: Option<String>,
    pub image: Option<Vec<u8>>,
}

/// A `.sc` file read; `None` for a file that is not such a property list.
pub fn preview(bytes: &[u8]) -> Option<Preview> {
    use base64::Engine;
    // A property list of a few dozen kilobytes: refuse what is not.
    if bytes.len() > 32 << 20 {
        return None;
    }
    let doc = crate::util::plist_value(bytes).ok()?;
    let top = doc.as_dictionary()?;
    let meta = top.get("metadata")?.as_dictionary()?;
    let image = top
        .get("thumbdata")
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec)
        .or_else(|| {
            let text = meta.get("preview")?.as_string()?;
            base64::engine::general_purpose::STANDARD
                .decode(text.trim())
                .ok()
        })
        .filter(|b| !b.is_empty());
    Some(Preview {
        name: meta
            .get("FileName")
            .and_then(plist::Value::as_string)
            .map(str::to_string),
        size: meta
            .get("FileSize")
            .and_then(plist::Value::as_unsigned_integer),
        mime: meta
            .get("MimeType")
            .and_then(plist::Value::as_string)
            .map(str::to_string),
        image,
    })
}

/// The key of an SCloud object as the case keeps it (`crypto::attachment_keys`): the marker `SC`, then
/// the 16-byte AES key and the 16-byte CBC IV (the 32 bytes of a `symkey`).
pub const SCLOUD_KEY_LEN: usize = 34;
const SCLOUD_MARKER: [u8; 2] = *b"SC";
/// An SCloud object begins with this header, once decrypted: the magic `SCld`, the metadata's length,
/// the data's, then 20 bytes of padding.
const SCLOUD_HEADER: usize = 32;
const SCLOUD_MAGIC: u32 = 0x5343_6C64;
/// The `att_key` prefix of an attachment whose objects are named by their locators:
/// `scloud:<locator>=<symkey hex>,…` (the whole object first, then its segments).
pub const SCLOUD_PREFIX: &str = "scloud:";

/// The key a `cloudKey` JSON (`keySuite` 0 -- AES-128 -- and `symkey` in 64 hexadecimal digits) gives.
pub fn scloud_key(cloud_key: &str) -> Option<Vec<u8>> {
    let j: Json = serde_json::from_str(cloud_key).ok()?;
    if j.get("keySuite").and_then(Json::as_i64) != Some(0) {
        return None;
    }
    let hex = j.get("symkey")?.as_str()?;
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut key = SCLOUD_MARKER.to_vec();
    for i in 0..32 {
        key.push(u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?);
    }
    Some(key)
}

/// The `att_key` of an event's objects: `scloud:o:<locator>=<key hex>,<n>:<locator>=<key hex>,…` -- `o` the
/// whole object (its metadata and the list of its segments), `n` a segment (the file's bytes, in order).
pub fn scloud_att_key(event: &Json) -> Option<String> {
    let objects = scloud_objects(event);
    if objects.is_empty() {
        return None;
    }
    let parts: Vec<String> = objects
        .iter()
        .map(|(role, loc, key)| {
            let hex: String = key[2..].iter().map(|b| format!("{b:02x}")).collect();
            format!("{role}:{loc}={hex}")
        })
        .collect();
    Some(format!("{SCLOUD_PREFIX}{}", parts.join(",")))
}

/// What [`scloud_att_key`] wrote: `(role, locator, key)`, the role `o` or a segment's number.
pub fn parse_scloud_att_key(text: &str) -> Vec<(String, String, Vec<u8>)> {
    let Some(list) = text.strip_prefix(SCLOUD_PREFIX) else {
        return Vec::new();
    };
    list.split(',')
        .filter_map(|part| {
            let (role, rest) = part.split_once(':')?;
            let (loc, hex) = rest.split_once('=')?;
            if hex.len() != 64 || !hex.is_ascii() || loc.is_empty() || loc.contains(['/', '\\']) {
                return None;
            }
            let mut key = SCLOUD_MARKER.to_vec();
            for i in 0..32 {
                key.push(u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?);
            }
            Some((role.to_string(), loc.to_string(), key))
        })
        .collect()
}

/// The objects an event names, each with its key: `(role, locator, key)`, the whole object
/// (`cloudLocator`, `cloudKey`; role `o`) first, then the segments (`segmentList`: `[index, locator, key
/// JSON]`; role the index).
pub fn scloud_objects(event: &Json) -> Vec<(String, String, Vec<u8>)> {
    let mut out = Vec::new();
    if let (Some(loc), Some(key)) = (
        str_of(event, "cloudLocator"),
        str_of(event, "cloudKey").and_then(scloud_key),
    ) {
        out.push(("o".to_string(), loc.to_string(), key));
    }
    for seg in event
        .get("segmentList")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(n), Some(loc), Some(key)) = (
            seg.get(0).and_then(Json::as_u64),
            seg.get(1).and_then(Json::as_str),
            seg.get(2).and_then(Json::as_str).and_then(scloud_key),
        ) else {
            continue;
        };
        out.push((n.to_string(), loc.to_string(), key));
    }
    // A locator is a file name: no path, nothing that climbs.
    out.retain(|(_, l, _)| {
        !l.is_empty() && !l.contains(['/', '\\', ',', '=']) && !l.contains("..")
    });
    out
}

/// The lengths an SCloud object's first block says it holds: `(metadata, data)`; `None` for another key.
pub fn scloud_lengths(head: &[u8], key: &[u8]) -> Option<(u64, u64)> {
    use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
    if key.len() != SCLOUD_KEY_LEN || key[..2] != SCLOUD_MARKER || head.len() < 16 {
        return None;
    }
    let mut first = head[..16].to_vec();
    cbc::Decryptor::<aes::Aes128>::new_from_slices(&key[2..18], &key[18..34])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut first)
        .ok()?;
    let word = |i: usize| u32::from_be_bytes(first[i..i + 4].try_into().unwrap_or([0; 4]));
    (word(0) == SCLOUD_MAGIC).then(|| (u64::from(word(4)), u64::from(word(8))))
}

/// An SCloud object opened (AES-128-CBC from its first byte): its metadata and its data; `None` for a
/// wrong key or an object shorter than its header says.
pub fn scloud_open(object: &[u8], key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (mut plain, start, end) = scloud_decrypted(object.to_vec(), key)?;
    let metadata = plain.get(SCLOUD_HEADER..start)?.to_vec();
    plain.truncate(end);
    plain.drain(..start);
    Some((metadata, plain))
}

/// An SCloud object decrypted in place, and where its data starts and ends.
fn scloud_decrypted(mut object: Vec<u8>, key: &[u8]) -> Option<(Vec<u8>, usize, usize)> {
    let (meta, data) = scloud_lengths(&object, key)?;
    let start = (SCLOUD_HEADER as u64).checked_add(meta)?;
    let end = start.checked_add(data)?;
    if end > object.len() as u64 {
        return None;
    }
    decrypt_cbc(&mut object, key)?;
    Some((
        object,
        usize::try_from(start).ok()?,
        usize::try_from(end).ok()?,
    ))
}

/// AES-128-CBC of `bytes` in place, with an SCloud key (`SC`, key, IV).
fn decrypt_cbc(bytes: &mut [u8], key: &[u8]) -> Option<()> {
    use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
    if key.len() != SCLOUD_KEY_LEN || !bytes.len().is_multiple_of(16) {
        return None;
    }
    cbc::Decryptor::<aes::Aes128>::new_from_slices(&key[2..18], &key[18..34])
        .ok()?
        .decrypt_padded::<NoPadding>(bytes)
        .ok()?;
    Some(())
}

/// An SCloud object's data, decrypted in the buffer it was read into (no copy): `None` for a wrong key
/// or an object shorter than its header says.
pub fn scloud_data(object: Vec<u8>, key: &[u8]) -> Option<Vec<u8>> {
    let (mut plain, start, end) = scloud_decrypted(object, key)?;
    plain.truncate(end);
    plain.drain(..start);
    Some(plain)
}

/// A time in microseconds since 1970 (a decimal string, as the application writes it) as a UTC time.
fn micros(j: &Json, key: &str) -> Option<i64> {
    let n = match j.get(key)? {
        Json::String(s) => s.parse::<i64>().ok()?,
        Json::Number(n) => n.as_i64()?,
        _ => return None,
    };
    (n > 0).then_some(n / 1000)
}

fn str_of<'a>(j: &'a Json, key: &str) -> Option<&'a str> {
    j.get(key)?.as_str()
}

/// A flag the application writes as a number, a string or a boolean.
fn flag(j: &Json, key: &str) -> Option<bool> {
    match j.get(key)? {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => Some(n.as_i64()? != 0),
        Json::String(s) => Some(s != "0" && !s.is_empty() && s != "false"),
        _ => None,
    }
}

/// The conversations and messages of `db`, opened with `key`; `previews` are what the group's `Chat/<attachment>.sc`
/// files say, by attachment name, `account` the user's name (the group's `tivi/axo_<name>_secure_sql.db`).
pub fn read(
    db: &Database,
    key: &[u8; 32],
    account: Option<&str>,
    previews: &HashMap<String, Preview>,
) -> Store {
    let mut chats: Vec<Chat> = Vec::new();
    let mut contacts: Vec<Contact> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, "conversations", None) {
        let Some(name) = text(&r, "name") else {
            continue;
        };
        let j = json(&name, r.get("data"), key);
        let shown = j
            .as_ref()
            .and_then(|j| str_of(j, "displayName").or_else(|| str_of(j, "displayAlias")))
            .map(str::to_string);
        let mut chat = Chat::new(name.clone(), ChatKind::Direct, shown.clone());
        chat.last_message = j
            .as_ref()
            .and_then(|j| micros(j, "lastInteractionTime"))
            .and_then(|ms| super::utc_millis(Some(ms)));
        at.insert(name.clone(), chats.len());
        chats.push(chat);
        contacts.push(Contact {
            id: name.clone(),
            name: shown,
            push_name: j
                .as_ref()
                .and_then(|j| str_of(j, "contactName"))
                .map(str::to_string),
            ..Default::default()
        });
    }
    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for (n, r) in super::store_rows(db, "events", None).iter().enumerate() {
        let Some(conv) = text(r, "convName") else {
            continue;
        };
        let Some(j) = json(&conv, r.get("data"), key) else {
            continue;
        };
        if !at.contains_key(&conv) {
            at.insert(conv.clone(), chats.len());
            chats.push(Chat::new(conv.clone(), ChatKind::Direct, None));
        }
        let call = flag(&j, "isCall") == Some(true);
        let from_me = if call {
            flag(&j, "isIncomingCall") == Some(false)
        } else {
            flag(&j, "isReceived") == Some(false)
        };
        let sent = micros(&j, "creationTime")
            .or_else(|| int(r, "inserted").and_then(|s| s.checked_mul(1000)));
        let words = str_of(&j, "messageText")
            .filter(|t| !t.is_empty())
            .map(|t| t.chars().take(MAX_TEXT).collect::<String>());
        let mut m = Message {
            chat: conv.clone(),
            row: int(r, "msgNumber").unwrap_or(n as i64 + 1),
            id: str_of(&j, "msgId")
                .map(str::to_string)
                .or_else(|| text(r, "eventid")),
            from_me,
            sender: (!from_me).then(|| conv.clone()),
            sender_name: None,
            sent: super::utc_millis(sent),
            kind: MessageKind::Text,
            text: words,
            status: str_of(&j, "messageStatus").and_then(|s| s.parse().ok()),
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if call {
            // "Outgoing call (01:55)" is the application's own line; the seconds are `callDuration`.
            m.kind = MessageKind::Call;
            let who = if from_me { "outgoing" } else { "incoming" };
            m.text = Some(match j.get("callDuration").and_then(Json::as_u64) {
                Some(s) => format!("call: {who}, {s} s"),
                None => format!("call: {who}"),
            });
        } else if let Some(file) = str_of(&j, "attachment") {
            media += 1;
            let mime = str_of(&j, "contentType").unwrap_or_default().to_string();
            m.kind = if mime.starts_with("image/") {
                MessageKind::Image
            } else if mime.starts_with("video/") {
                MessageKind::Video
            } else if mime.starts_with("audio/") {
                MessageKind::Audio
            } else {
                MessageKind::Document
            };
            let seen = previews.get(&file.to_lowercase());
            if seen.is_some() {
                media_found += 1;
            }
            m.attachment = Some(Attachment {
                // The objects' keys: the application's cache keeps them, encrypted, under their
                // locators (on Android: `cache/objects/<conversation>/<message>/<locator>`).
                key: scloud_att_key(&j),
                title: seen
                    .and_then(|p| p.name.clone())
                    .or_else(|| Some(mime.clone()).filter(|t| !t.is_empty())),
                size: seen.and_then(|p| p.size),
                thumbnail_data: seen
                    .and_then(|p| p.image.as_deref())
                    .map(std::sync::Arc::<[u8]>::from),
                ..Default::default()
            });
        }
        if flag(&j, "isDeleted") == Some(true) {
            m.kind = MessageKind::Deleted;
        }
        let stamp = |label: &str, k: &str| {
            micros(&j, k)
                .and_then(|ms| super::utc_millis(Some(ms)))
                .map(|t| format!("{label} {t} UTC"))
        };
        let receipts: Vec<String> = [
            stamp("Delivered", "deliveryTime"),
            stamp("Read", "readTime"),
        ]
        .into_iter()
        .flatten()
        .collect();
        m.receipts = (!receipts.is_empty()).then(|| receipts.join("\n"));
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
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(super::Fact {
            key: "attachments".into(),
            value: format!(
                "{media_found} of {media} with a preview in the application's folder (the files are in its cloud)"
            ),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: account.map(str::to_string),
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
