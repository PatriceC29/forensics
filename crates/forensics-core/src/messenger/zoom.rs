//! Zoom for macOS (5.x, `~/Library/Application Support/zoom.us/data/`): the
//! chat of the meetings the user attended (`zoommeeting.enc.db`, table
//! `zoom_conf_chat_gen2_enc`) and the meetings the client remembers
//! (`zoomus.enc.db`, `zoom_kv`).
//!
//! Two layers, both found by running the case's own client (5.11.1) in a
//! virtual machine with no network (`docs/messageries.md`, "Zoom"):
//!
//! - **the databases** are SQLCipher 4 with 1 024-byte pages and 4 000 rounds
//!   of PBKDF2-HMAC-SHA-512, the passphrase being, as it is, the generic
//!   password "Zoom Safe Meeting Storage" (account "Zoom") of the user's
//!   login keychain -- 190 random bytes in base64, made by the client;
//! - **the fields** (`*_enc` columns, `*.enc` keys) are base64 of AES-256-CBC
//!   (PKCS#7) under a key made from the Mac's **hardware UUID**: `x` =
//!   SHA-256 of its first 32 characters (the client hashes its buffer in place
//!   and loses the last four), key = SHA-256 of `base64(x)`, IV = the first 16
//!   bytes of SHA-256(key). The plain text ends with Zoom's own padding, a `1`
//!   then `0`s up to a multiple of 8. The UUID is the name of the user's
//!   `~/Library/Keychains/<UUID>/` folder (one per Mac the account lived on:
//!   each is tried, the one that opens the fields is kept).

use std::collections::HashMap;

use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use base64::Engine;
use sha2::{Digest, Sha256};

use super::{Account, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store};
use crate::sqlite::{table_columns, Database, Value};

pub const APP: &str = "zoom";

/// The keychain item whose secret is the databases' passphrase.
pub const KEYCHAIN_SERVICE: &str = "Zoom Safe Meeting Storage";
/// SQLCipher's settings of Zoom's databases.
pub const KDF_ROUNDS: u32 = 4000;
pub const PAGE_SIZE: usize = 1024;

/// Messages read at most.
const MAX_MESSAGES: usize = 1_000_000;
/// Bytes of a field decrypted at most.
const MAX_FIELD: usize = 1 << 20;

/// Whether `path` is the meetings' database of Zoom for macOS.
pub fn is_database(path: &str) -> bool {
    path.to_lowercase()
        .replace('\\', "/")
        .ends_with("/zoom.us/data/zoommeeting.enc.db")
}

/// The user's home (`/Users/name`) of a file of Zoom's folder.
pub fn home_of(path: &str) -> Option<&str> {
    let lower = path.to_lowercase();
    path.get(..lower.find("/library/application support/zoom.us/")?)
}

/// Whether `name` is a hardware UUID (`11111111-2222-5333-8444-555555555555`).
pub fn is_uuid(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Why the store could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locked {
    /// No login keychain, or no "Zoom Safe Meeting Storage" in it.
    NoKeychain,
    /// The keychain is there; none of the case's passwords opens it.
    PasswordRequired,
    /// The passphrase does not open the database.
    WrongKey,
}

impl Locked {
    /// The word the case stores (the interface has the sentence).
    pub fn code(&self) -> &'static str {
        match self {
            Locked::NoKeychain => "zoomNoKeychain",
            Locked::PasswordRequired => "passwordRequired",
            Locked::WrongKey => "wrongKey",
        }
    }
}

impl std::fmt::Display for Locked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Locked::NoKeychain => "encrypted: the user's keychain has no Zoom Safe Meeting Storage",
            Locked::PasswordRequired => {
                "encrypted: the user's password is required (add it to the case's secrets)"
            }
            Locked::WrongKey => "encrypted: the passphrase does not open the database",
        })
    }
}

/// The account of a store that did not open, saying why.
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

/// One of Zoom's databases opened with the keychain's passphrase.
pub fn open(
    db: std::sync::Arc<dyn crate::datasource::DataSource>,
    wal: Option<&dyn crate::datasource::DataSource>,
    passphrase: &[u8],
) -> Result<Database, Locked> {
    use crate::sqlite::cipher::Cipher;
    let cipher = Cipher::open_passphrase(db.as_ref(), passphrase, KDF_ROUNDS, PAGE_SIZE)
        .map_err(|_| Locked::WrongKey)?;
    let wal = wal.and_then(|w| cipher.wal_source(w)).map(|w| {
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(w))
            as std::sync::Arc<dyn crate::datasource::DataSource>
    });
    Database::open(cipher.source(db), wal).map_err(|_| Locked::WrongKey)
}

/// The key and IV of the fields, from the Mac's hardware UUID.
pub fn field_key(uuid: &str) -> ([u8; 32], [u8; 16]) {
    let head = &uuid.as_bytes()[..uuid.len().min(32)];
    let x = Sha256::digest(head);
    let b64 = base64::engine::general_purpose::STANDARD.encode(x);
    let key: [u8; 32] = Sha256::digest(b64.as_bytes()).into();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&Sha256::digest(key)[..16]);
    (key, iv)
}

/// A field in the clear: base64, AES-256-CBC, PKCS#7, then Zoom's `1 0…0`
/// padding taken off. `None` when it does not decrypt (another key).
fn decrypt(field: &str, key: &([u8; 32], [u8; 16])) -> Option<String> {
    let mut bytes = base64::engine::general_purpose::STANDARD
        .decode(field.trim())
        .ok()?;
    if bytes.is_empty() || bytes.len() > MAX_FIELD || bytes.len() % 16 != 0 {
        return None;
    }
    let n = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key.0, &key.1)
        .ok()?
        .decrypt_padded::<Pkcs7>(&mut bytes)
        .ok()?
        .len();
    bytes.truncate(n);
    let zeros = bytes.iter().rev().take_while(|b| **b == b'0').count();
    let end = bytes.len() - zeros;
    // The marker is there, and the padding never runs past a block of 8.
    if end == 0 || bytes[end - 1] != b'1' || zeros >= 8 {
        return None;
    }
    bytes.truncate(end - 1);
    String::from_utf8(bytes).ok()
}

/// The rows of `table`: their rowid and their values by column.
fn rows(db: &Database, table: &str) -> Vec<(i64, HashMap<String, Value>)> {
    let Ok(Some(object)) = db.table(table) else {
        return Vec::new();
    };
    let cols = table_columns(&object.sql);
    let mut out = Vec::new();
    db.read(&object, &mut |rowid, values| {
        let row = cols.iter().cloned().zip(values).collect();
        out.push((rowid.unwrap_or(out.len() as i64 + 1), row));
        crate::job::room(out.len(), MAX_MESSAGES, table)
    });
    out
}

fn text<'a>(row: &'a HashMap<String, Value>, col: &str) -> Option<&'a str> {
    row.get(col)?.as_text().filter(|t| !t.is_empty())
}

fn int(row: &HashMap<String, Value>, col: &str) -> Option<i64> {
    row.get(col)?.as_int()
}

/// The UUID among `uuids` whose key opens the first field of the chat (or of
/// `zoom_kv`), with that key.
fn choose_key(fields: &[&str], uuids: &[String]) -> Option<([u8; 32], [u8; 16])> {
    uuids
        .iter()
        .map(|u| field_key(u))
        .find(|k| fields.iter().take(8).any(|f| decrypt(f, k).is_some()))
}

/// A Unix time in seconds as a UTC time.
fn when(seconds: i64) -> Option<String> {
    crate::dates::text(seconds).filter(|_| seconds > 0)
}

/// The meetings' chat (`meetings`) and what the client remembers (`client`:
/// `zoomus.enc.db`), their fields opened with the key of one of `uuids`.
pub fn read(meetings: &Database, client: Option<&Database>, uuids: &[String]) -> Store {
    let chat = rows(meetings, "zoom_conf_chat_gen2_enc");
    let kv = client.map(|c| rows(c, "zoom_kv")).unwrap_or_default();
    let encrypted: Vec<&str> = chat
        .iter()
        .filter_map(|(_, r)| text(r, "senderName").or_else(|| text(r, "content")))
        .chain(
            kv.iter()
                .filter(|(_, r)| text(r, "key").is_some_and(|k| k.ends_with(".enc")))
                .filter_map(|(_, r)| text(r, "value")),
        )
        .collect();
    let key = choose_key(&encrypted, uuids);
    let open = |r: &HashMap<String, Value>, col: &str| -> Option<String> {
        let f = text(r, col)?;
        key.as_ref().and_then(|k| decrypt(f, k))
    };

    let mut facts = Vec::new();
    if key.is_none() && !encrypted.is_empty() {
        facts.push(Fact {
            key: "textsLocked".into(),
            value: "zoomNoUuid".into(),
        });
    }
    let mut chats: Vec<Chat> = Vec::new();
    // The meetings the client remembers: `number|topic;number|topic;…`.
    for (_, r) in &kv {
        match text(r, "key") {
            Some("com.zoom.client.saved.username.forjoin.enc") => {
                if let Some(name) = open(r, "value") {
                    facts.push(Fact {
                        key: "username".into(),
                        value: name,
                    });
                }
            }
            Some("com.zoom.client.version") => {
                if let Some(v) = text(r, "value") {
                    facts.push(Fact {
                        key: "version".into(),
                        value: v.to_string(),
                    });
                }
            }
            Some("com.zoom.client.saved.meetingid.enc") => {
                for meeting in open(r, "value").unwrap_or_default().split(';') {
                    let (number, topic) = meeting.split_once('|').unwrap_or((meeting, ""));
                    let number = number.trim();
                    if number.is_empty() {
                        continue;
                    }
                    let name = if topic.trim().is_empty() {
                        number.to_string()
                    } else {
                        format!("{} ({number})", topic.trim())
                    };
                    chats.push(Chat::new(
                        format!("meeting:{number}"),
                        ChatKind::Group,
                        Some(name),
                    ));
                }
            }
            _ => {}
        }
    }

    // The chat of the meetings, a conversation per meeting (`confID`).
    let mut messages = Vec::new();
    let mut met: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for (rowid, r) in &chat {
        let conf = open(r, "confID")
            .or_else(|| text(r, "confID").map(String::from))
            .unwrap_or_default();
        let chat_key = format!("conf:{conf}");
        if !chats.iter().any(|c| c.key == chat_key) {
            chats.push(Chat::new(
                chat_key.clone(),
                ChatKind::Group,
                Some(format!("Meeting {conf}")),
            ));
        }
        let sender = open(r, "senderName");
        let receiver = open(r, "receiverName");
        // The people met in the chat: by name, the only identity it keeps
        // (`sender`/`receiver` are numbers of the meeting's own). They are the
        // conversation's members, which is what ties a contact to it.
        for name in [&sender, &receiver].into_iter().flatten() {
            met.entry(name.clone())
                .or_default()
                .insert(chat_key.clone());
        }
        // `receiver` 0 is everyone: the name beside it is then not a private
        // addressee (it is the same on every row of the case it was seen on).
        let private_to = receiver
            .as_ref()
            .filter(|_| int(r, "receiver").is_some_and(|n| n != 0));
        let content = open(r, "content");
        let sent = int(r, "time").and_then(when);
        if let Some(c) = chats.iter_mut().find(|c| c.key == chat_key) {
            if c.last_message < sent {
                c.last_message = sent.clone();
            }
        }
        let locked = key.is_none();
        messages.push(Message {
            chat: chat_key,
            row: *rowid,
            id: open(r, "guid"),
            from_me: false,
            // The name is the identity a contact and a member are kept by.
            sender: sender
                .clone()
                .or_else(|| text(r, "senderJid").map(String::from))
                .or_else(|| int(r, "sender").map(|n| n.to_string())),
            sender_name: match (&sender, private_to) {
                (Some(s), Some(to)) => Some(format!("{s} → {to}")),
                (s, _) => s.clone(),
            },
            sent,
            kind: if locked {
                MessageKind::Other(int(r, "msgType").unwrap_or(0))
            } else {
                MessageKind::Text
            },
            text: if locked {
                Some("[encrypted: the Mac's hardware UUID was not found]".into())
            } else {
                content
            },
            status: int(r, "read"),
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }
    for (name, in_chats) in &met {
        for chat in chats.iter_mut().filter(|c| in_chats.contains(&c.key)) {
            chat.members.push(Member {
                id: name.clone(),
                name: Some(name.clone()),
                admin: false,
                active: true,
            });
        }
    }
    Store {
        account: Account {
            app: APP,
            id: None,
            name: None,
            facts,
        },
        chats,
        contacts: met
            .into_iter()
            .map(|(name, in_chats)| Contact {
                id: name.clone(),
                name: Some(name),
                chats: in_chats.len() as u32,
                ..Default::default()
            })
            .collect(),
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
