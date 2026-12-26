//! Wickr (Me / Pro / Enterprise) on iPhone: the storage keys, opened with the two items of the app's
//! keychain -- no password. Chain read from Belkasoft's reverse engineering of the application
//! (Cherniavskii, 2021) and checked against a real extraction.
//!
//! - **The device salt**: `SHA-256(devid[32..] || bundle id)`, where `devid` is the secret of the
//!   keychain item `!devid!` (service `wickr professional`; its first 32 bytes are skipped, the rest is
//!   a UUID text) and the bundle id the application's (`com.wickr.pro.prod`);
//! - **stage 1**: `ZSECEX_ACCOUNT.ZPH` opened with the key `00 || salt`;
//! - **stage 2**: what stage 1 gave, opened with the secret of the keychain item `activeAccount` (33
//!   bytes, the first is the cipher: 0 AES-256-GCM);
//! - **the result** is a protobuf `storage_keys {1: version, 2: local_storage, 3: remote_storage}`: the
//!   33-byte keys of the local database (`ZWICKR_MESSAGE.ZBODY` ...) and of the server's data;
//! - **a sealed value**: `cipher (1 byte) || IV (12) || tag (16) || ciphertext`, the key `cipher || 32
//!   bytes`.
//!
//! The password path (`ZPT`: scrypt `N = 2^17, r = 8, p = 1` of the password, then the same cipher) is
//! not done: the keychain does without.

use aes_gcm::{Aes256Gcm, KeyInit};
use sha2::{Digest, Sha256};

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Message, MessageKind, Store};
use crate::protobuf::{bytes_of, double_of, int_of, wire, Wire};
use crate::sqlite::rows::{int, real, text};
use crate::sqlite::{Database, Value};

pub const APP: &str = "wickr";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Seconds between 1970 and 2001 (Core Data's epoch).
const APPLE_EPOCH: i64 = 978_307_200;

/// The application's bundle identifier on the iPhone (Wickr Pro / Enterprise, checked on a real
/// extraction).
pub const BUNDLE_ID: &str = "com.wickr.pro.prod";
/// The bundle identifiers tried when the application's group does not name its own: Pro, then Wickr Me
/// (the one Belkasoft's report gives; not checked on an extraction).
pub const KNOWN_BUNDLES: &[&str] = &[BUNDLE_ID, "com.mywickr.wickr"];

/// The bundle identifiers to try for the group whose `Library/Preferences/` holds the files
/// `preferences`: the one its `group.<bundle>.plist` names first, then [`KNOWN_BUNDLES`].
pub fn bundles(preferences: &[String]) -> Vec<String> {
    let mut out: Vec<String> = preferences
        .iter()
        .filter_map(|n| n.strip_prefix("group.")?.strip_suffix(".plist"))
        .filter(|b| b.to_ascii_lowercase().contains("wickr"))
        .map(str::to_string)
        .collect();
    for b in KNOWN_BUNDLES {
        if !out.iter().any(|o| o == b) {
            out.push((*b).to_string());
        }
    }
    out
}

/// The keys `storage_keys` holds, each `cipher || 32 bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageKeys {
    pub local: Vec<u8>,
    pub remote: Option<Vec<u8>>,
}

/// A sealed value opened with `key` (`cipher || 32 bytes`; only AES-256-GCM, the cipher `0`).
pub fn open(blob: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    open_owned(blob.to_vec(), key)
}

/// Whether `blob` has the shape of a value sealed with `key` (cipher, IV, tag): what deciding to list a
/// file needs, without opening it.
pub fn sealed_shape(blob_len: u64, first: Option<u8>, key: &[u8]) -> bool {
    key.len() == 33 && key[0] == 0 && first == Some(0) && blob_len >= 29
}

/// [`open`] in the buffer the value was read into: decrypted in place, the header dropped (a file of
/// hundreds of megabytes is not copied).
pub fn open_owned(mut blob: Vec<u8>, key: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::AeadInOut;
    if !sealed_shape(blob.len() as u64, blob.first().copied(), key) {
        return None;
    }
    let iv: [u8; 12] = blob[1..13].try_into().ok()?;
    let tag: [u8; 16] = blob[13..29].try_into().ok()?;
    Aes256Gcm::new_from_slice(&key[1..])
        .ok()?
        .decrypt_inout_detached((&iv).into(), b"", (&mut blob[29..]).into(), (&tag).into())
        .ok()?;
    blob.drain(..29);
    Some(blob)
}

/// The key the device salt makes: `00 || SHA-256(devid[32..] || bundle id)`.
pub fn system_key(devid: &[u8], bundle: &str) -> Option<Vec<u8>> {
    let id = devid.get(32..)?;
    let mut seed = id.to_vec();
    seed.extend_from_slice(bundle.as_bytes());
    let mut key = vec![0u8];
    key.extend_from_slice(&Sha256::digest(&seed));
    Some(key)
}

/// The storage keys, from the account's `ZPH` and the keychain's `!devid!` and `activeAccount`.
pub fn storage_keys(zph: &[u8], devid: &[u8], active: &[u8], bundle: &str) -> Option<StorageKeys> {
    let first = open(zph, &system_key(devid, bundle)?)?;
    keys_from_message(&open(&first, active)?)
}

/// Whether `path` is Wickr's store on an iPhone: `…/AppGroup/<id>/wickrLocal.sqlite`.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/wickrlocal.sqlite")
}

/// The folder of the application group (above `wickrLocal.sqlite`), where `downloads/` is.
pub fn group_folder(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(dir, _)| dir)
}

/// The `field` entries of a record that are records themselves.
fn records<'a>(fields: &[(u64, Wire<'a>)], field: u64) -> Vec<Vec<(u64, Wire<'a>)>> {
    fields
        .iter()
        .filter_map(|(f, v)| match v {
            Wire::Bytes(b) if *f == field => wire(b),
            _ => None,
        })
        .collect()
}

fn string(b: &[u8]) -> Option<String> {
    String::from_utf8(b.to_vec()).ok()
}

fn str_of(fields: &[(u64, Wire<'_>)], field: u64) -> Option<String> {
    bytes_of(fields, field).and_then(string)
}

/// A sealed column opened with the local key, as text.
fn sealed_text(r: &crate::sqlite::rows::Row, col: &str, key: &[u8]) -> Option<String> {
    match r.get(col)? {
        Value::Blob(b) => open(b, key).and_then(|p| string(&p)),
        _ => None,
    }
}

/// The conversations and messages of `db`, opened with `keys`; `files` are the paths of the
/// application group's `downloads/` folder that exist (each named by its guid).
pub fn read(db: &Database, keys: &StorageKeys, files: &[String]) -> Store {
    let key = keys.local.as_slice();
    let own = super::store_rows(db, "ZSECEX_ACCOUNT", None)
        .first()
        .and_then(|r| sealed_text(r, "ZUSERNAME", key));
    // The people: their hash (what reactions name), their name.
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    for r in super::store_rows(db, "ZSECEX_USER", None) {
        let alias =
            sealed_text(&r, "ZUSERALIAS", key).or_else(|| sealed_text(&r, "ZUSERNAME", key));
        let custom = sealed_text(&r, "ZCUSTOMNAME", key).filter(|n| !n.trim().is_empty());
        if let Some(a) = &alias {
            if let Some(h) = sealed_text(&r, "ZUSERID", key) {
                names.insert(h, a.clone());
            }
            if Some(a) != own.as_ref() {
                contacts.push(Contact {
                    id: a.clone(),
                    name: custom,
                    ..Default::default()
                });
            }
        }
    }
    let mut raws: Vec<Raw> = Vec::new();
    for r in super::store_rows(db, "ZWICKR_MESSAGE", None) {
        let Some(Value::Blob(sealed)) = r.get("ZBODY") else {
            continue;
        };
        let Some(body) = open(sealed, key) else {
            continue;
        };
        raws.push(Raw {
            row: int(&r, "Z_PK").unwrap_or(0),
            chat: format!("convo-{}", int(&r, "ZCONVO").unwrap_or(0)),
            id: text(&r, "ZMSGID"),
            body,
            seconds: real(&r, "ZTIMESTAMP")
                .filter(|t| t.is_finite() && t.abs() < 1e12)
                .and_then(|t| (t as i64).checked_add(APPLE_EPOCH)),
            starred: int(&r, "ZISSTARRED") == Some(1),
            event: int(&r, "ZFULLTYPE"),
        });
    }
    assemble(own, &names, contacts, &raws, &HashMap::new(), files)
}

/// One message as a platform's store gives it, its body (a `MessageBody`) in the clear.
struct Raw {
    row: i64,
    chat: String,
    id: Option<String>,
    body: Vec<u8>,
    /// The store's own time, for a body that has none (seconds since 1970).
    seconds: Option<i64>,
    starred: bool,
    event: Option<i64>,
}

/// The conversations and messages of a store's bodies; `names` maps a user id (what reactions
/// cite) to a name, `named` a conversation to the name and kind its store gives it.
fn assemble(
    own: Option<String>,
    names: &HashMap<String, String>,
    mut contacts: Vec<Contact>,
    raws: &[Raw],
    named: &HashMap<String, (String, ChatKind)>,
    files: &[String],
) -> Store {
    use base64::Engine;
    let by_guid: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_lowercase(), p)))
        .collect();
    let mut messages: Vec<Message> = Vec::new();
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut room_names: HashMap<String, (Option<String>, i64)> = HashMap::new();
    let mut said: HashMap<String, String> = HashMap::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    // (message index, the message id it answers)
    let mut replies: Vec<(usize, String)> = Vec::new();
    for raw in raws {
        let Some(body) = wire(&raw.body) else {
            continue;
        };
        let chat_key = raw.chat.clone();
        let sender = str_of(&body, 1);
        let from_me = sender.is_some() && sender == own;
        let seconds = int_of(&body, 21)
            .and_then(|s| i64::try_from(s).ok())
            .or(raw.seconds);
        let msg_id = raw.id.clone();
        let mut m = Message {
            chat: chat_key.clone(),
            row: raw.row,
            id: msg_id.clone(),
            from_me,
            sender: sender.clone().filter(|_| !from_me),
            sender_name: None,
            sent: super::utc_millis(seconds.and_then(|s| s.checked_mul(1000))),
            kind: MessageKind::Text,
            text: None,
            status: None,
            starred: raw.starred,
            event: raw.event,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if let Some(t) = records(&body, 2).first() {
            m.text = str_of(t, 1).map(|t| t.chars().take(MAX_TEXT).collect());
        } else if let Some(file) = records(&body, 5).first() {
            // 5: {1: {1 type, 2 name, 3 size, 5 guid, 6 key}, 2: {1 height, 2 width}}
            if let Some(f) = records(file, 1).first() {
                media += 1;
                let mime = str_of(f, 1).unwrap_or_default();
                m.kind = if mime.starts_with("image/") {
                    MessageKind::Image
                } else if mime.starts_with("video/") {
                    MessageKind::Video
                } else if mime.starts_with("audio/") {
                    MessageKind::Audio
                } else {
                    MessageKind::Document
                };
                let path =
                    str_of(f, 5).and_then(|g| by_guid.get(&g.to_lowercase()).map(|p| (*p).clone()));
                if path.is_some() {
                    media_found += 1;
                }
                let key64 = bytes_of(f, 6)
                    .filter(|k| k.len() == 33)
                    .map(|k| base64::engine::general_purpose::STANDARD.encode(k));
                m.attachment = Some(Attachment {
                    key: path.as_ref().and(key64),
                    path,
                    title: str_of(f, 2),
                    size: int_of(f, 3),
                    url: None,
                    ..Default::default()
                });
            }
        } else if let Some(place) = records(&body, 9).first() {
            // 9: {1 latitude, 2 longitude, 3 accuracy}
            let (lat, lon) = (double_of(place, 1), double_of(place, 2));
            if lat.is_some_and(|v| v.abs() <= 90.0) && lon.is_some_and(|v| v.abs() <= 180.0) {
                m.kind = MessageKind::Location;
                m.attachment = Some(Attachment {
                    latitude: lat,
                    longitude: lon,
                    ..Default::default()
                });
            }
        } else if let Some(call) = records(&body, 6).first() {
            // 6: {2: {1 id, 2 duration in seconds, 4 call id}}
            m.kind = MessageKind::Call;
            let seconds = records(call, 2).first().and_then(|c| int_of(c, 2));
            let who = if from_me { "outgoing" } else { "incoming" };
            m.text = Some(match seconds {
                Some(s) => format!("call: {who}, {s} s"),
                None => format!("call: {who}"),
            });
        } else if let Some(ctl) = records(&body, 4).first() {
            m.kind = MessageKind::System;
            // The room: 1: {2: members, 5: {3: name}}
            let room = records(ctl, 1)
                .first()
                .and_then(|c| records(c, 5).first().and_then(|d| str_of(d, 3)))
                .filter(|n| !n.is_empty());
            if let Some(n) = &room {
                room_names.insert(chat_key.clone(), (Some(n.clone()), seconds.unwrap_or(0)));
                m.text = Some(format!("room: {n}"));
            }
        }
        // The reactions: 16: {1 emoji, 2 who}
        let reacted: Vec<String> = records(&body, 16)
            .iter()
            .filter_map(|e| {
                let emoji = str_of(e, 1)?;
                let who = str_of(e, 2)
                    .and_then(|h| names.get(&h).cloned())
                    .unwrap_or_default();
                Some(format!("{emoji} {who}").trim().to_string())
            })
            .collect();
        m.reactions = (!reacted.is_empty()).then(|| reacted.join("; "));
        if let (Some(id), Some(t)) = (&msg_id, &m.text) {
            said.insert(id.clone(), t.clone());
        }
        if let Some(to) = str_of(&body, 12) {
            replies.push((messages.len(), to));
        }
        if !at.contains_key(&chat_key) {
            at.insert(chat_key.clone(), chats.len());
            chats.push(Chat::new(chat_key.clone(), ChatKind::Direct, None));
        }
        messages.push(m);
    }
    for (i, to) in replies {
        messages[i].quote = said.get(&to).cloned();
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(&i) = at.get(&m.chat) {
            if m.sent > chats[i].last_message {
                chats[i].last_message = m.sent.clone();
            }
        }
    }
    for c in &mut chats {
        // The store's own name, else a room's control message, else the other person.
        if let Some((n, kind)) = named.get(&c.key) {
            c.name = Some(n.clone());
            c.kind = *kind;
        } else if let Some((Some(n), _)) = room_names.get(&c.key) {
            c.name = Some(n.clone());
            c.kind = ChatKind::Group;
        } else if let Some(other) = messages
            .iter()
            .filter(|m| m.chat == c.key)
            .find_map(|m| m.sender.clone())
        {
            c.name = Some(other);
        }
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(super::Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file in the application's folder"),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: own,
            name: None,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// The storage keys of Wickr on Android, from the app's `files/kcd.wic` and `files/kck.wic` and the
/// app's `android_id` (the 16 hexadecimal digits the system's `settings_ssaid.xml` keeps for it): the first
/// stage's key is `00 ‖ SHA-256` of the **text of `UUID.nameUUIDFromBytes(android_id)`** (MD5, version 3),
/// the second stage's `kck.wic` itself.
pub fn android_keys(kcd: &[u8], kck: &[u8], android_id: &str) -> Option<StorageKeys> {
    use md5::Md5;
    let mut h: [u8; 16] = Md5::digest(android_id.as_bytes()).into();
    h[6] = (h[6] & 0x0f) | 0x30;
    h[8] = (h[8] & 0x3f) | 0x80;
    let t: String = h.iter().map(|b| format!("{b:02x}")).collect();
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &t[..8],
        &t[8..12],
        &t[12..16],
        &t[16..20],
        &t[20..]
    );
    let mut key = vec![0u8];
    key.extend_from_slice(&Sha256::digest(uuid.as_bytes()));
    keys_from_message(&open(&open(kcd, &key)?, kck)?)
}

/// The database passphrase of Wickr on Android: the lowercase hexadecimal of the 33-byte local key
/// (SQLCipher 4, 256 000 rounds, 4 096-byte pages).
pub fn android_passphrase(keys: &StorageKeys) -> String {
    keys.local.iter().map(|b| format!("{b:02x}")).collect()
}

fn keys_from_message(message: &[u8]) -> Option<StorageKeys> {
    let fields = wire(message)?;
    let local = bytes_of(&fields, 2)?.to_vec();
    (local.len() == 33).then_some(())?;
    Some(StorageKeys {
        local,
        remote: bytes_of(&fields, 3).map(<[u8]>::to_vec),
    })
}

/// Whether `path` is Wickr's store on Android (`…/com.wickr.pro/databases/wickr_db`, SQLCipher).
pub fn is_android_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/databases/wickr_db")
        && (lower.contains("/com.wickr.") || lower.contains("/com.mywickr."))
}

/// The application's folder on Android (above `databases/`).
pub fn android_app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The packages tried for an Android store whose folder's name finds no `android_id`: Pro, then Wickr Me
/// (not checked on an extraction).
pub const KNOWN_PACKAGES: &[&str] = &["com.wickr.pro", "com.mywickr.android", "com.mywickr.wickr2"];

/// The application's `android_id` (`package`'s 16 hexadecimal digits) in the system's
/// `users/<n>/settings_ssaid.xml` (Android Binary XML on Android 12 and later).
pub fn android_id_of(settings_ssaid: &[u8], package: &str) -> Option<String> {
    let root = if crate::abx::is_abx(settings_ssaid) {
        crate::viewer::xml::parse(&crate::abx::to_xml(settings_ssaid)?).ok()?
    } else {
        crate::viewer::xml::parse(settings_ssaid).ok()?
    };
    let found = root
        .children_named("setting")
        .find(|s| {
            s.attr("package")
                .is_some_and(|p| p.eq_ignore_ascii_case(package))
        })
        .and_then(|s| s.attr("value"))
        .filter(|v| v.len() == 16 && v.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string);
    found
}

/// The Android store opened with its keys (the WAL applied).
pub fn open_android(
    db: std::sync::Arc<dyn crate::datasource::DataSource>,
    wal: Option<&dyn crate::datasource::DataSource>,
    keys: &StorageKeys,
) -> Option<Database> {
    use crate::sqlite::cipher::Cipher;
    let pass = android_passphrase(keys);
    // SQLCipher 4 (2024); Wickr Me of 2020 used SQLCipher 3's defaults (SHA-1, 64 000 rounds, 1 024 bytes).
    let cipher = Cipher::open_passphrase(db.as_ref(), pass.as_bytes(), 256_000, 4096)
        .or_else(|_| Cipher::open_passphrase_v3(db.as_ref(), pass.as_bytes(), 64_000, 1024))
        .ok()?;
    let wal = wal.and_then(|w| cipher.wal_source(w)).map(|w| {
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(w))
            as std::sync::Arc<dyn crate::datasource::DataSource>
    });
    Database::open(cipher.source(db), wal).ok()
}

/// The conversations and messages of the Android store `db` (opened, [`open_android`]); `files` are the
/// paths of the app's `files/enc/` folder that exist (each named by its guid). The message bodies are
/// in the clear there (the database is encrypted whole); the account's name and the people's ids are
/// sealed with the local key.
pub fn read_android(db: &Database, keys: &StorageKeys, files: &[String]) -> Store {
    let key = keys.local.as_slice();
    let own = super::store_rows(db, "Wickr_Account", Some("_id"))
        .first()
        .and_then(|r| sealed_text(r, "userNameSecure", key));
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    // The people by the 40 digits a conversation's member is named by.
    let mut by_server: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "Wickr_User", Some("_id")) {
        let alias = text(&r, "userAlias")
            .filter(|a| !a.is_empty())
            .or_else(|| sealed_text(&r, "userAliasSecure", key));
        let Some(alias) = alias else { continue };
        if let Some(id) = sealed_text(&r, "UserIDSecure", key) {
            names.insert(id, alias.clone());
        }
        if let Some(h) = text(&r, "serverIDHash") {
            by_server.insert(h, alias.clone());
        }
        if Some(&alias) != own.as_ref() {
            contacts.push(Contact {
                id: alias.clone(),
                name: text(&r, "customName")
                    .filter(|n| !n.trim().is_empty())
                    .or_else(|| text(&r, "primaryName").filter(|n| !n.trim().is_empty())),
                ..Default::default()
            });
        }
    }
    let mut named: HashMap<String, (String, ChatKind)> = HashMap::new();
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    for r in super::store_rows(db, "Wickr_ConvoUser", None) {
        if let (Some(g), Some(h)) = (text(&r, "vGroupID"), text(&r, "serverIDHash")) {
            if let Some(a) = by_server.get(&h) {
                members.entry(g).or_default().push(a.clone());
            }
        }
    }
    for r in super::store_rows(db, "Wickr_Convo", Some("_id")) {
        let Some(g) = text(&r, "vGroupID") else {
            continue;
        };
        if let Some(n) = text(&r, "name").filter(|n| !n.is_empty()) {
            named.insert(g, (n, ChatKind::Group));
        } else if let Some(other) = members
            .get(&g)
            .and_then(|m| m.iter().find(|a| Some(*a) != own.as_ref()))
        {
            named.insert(g, (other.clone(), ChatKind::Direct));
        }
    }
    let mut raws: Vec<Raw> = Vec::new();
    for r in super::store_rows(db, "Wickr_Message", Some("_id")) {
        let (Some(Value::Blob(body)), Some(chat)) = (r.get("messagePayload"), text(&r, "vGroupID"))
        else {
            continue;
        };
        raws.push(Raw {
            row: int(&r, "_id").unwrap_or(0),
            chat,
            id: text(&r, "messageID"),
            body: body.clone(),
            seconds: int(&r, "timestamp"),
            starred: int(&r, "isStarred") == Some(1),
            event: int(&r, "messageType"),
        });
    }
    assemble(own, &names, contacts, &raws, &named, files)
}

/// The storage keys of the store `db`, from the keychain items `items` (`!devid!`'s
/// [`DEVID_LEN`] bytes, then `activeAccount`'s [`ACTIVE_LEN`]).
pub fn keys_of(db: &Database, items: &[u8], bundle: &str) -> Option<StorageKeys> {
    if items.len() != DEVID_LEN + ACTIVE_LEN {
        return None;
    }
    let (devid, active) = items.split_at(DEVID_LEN);
    let account = super::store_rows(db, "ZSECEX_ACCOUNT", None);
    let Some(Value::Blob(zph)) = account.first()?.get("ZPH") else {
        return None;
    };
    storage_keys(zph, devid, active, bundle)
}

/// What a store says when its keys are not to be found (the keychain lacks `!devid!` or
/// `activeAccount`).
pub fn locked() -> Store {
    Store {
        account: Account {
            app: APP,
            id: None,
            name: None,
            facts: vec![super::Fact {
                key: "locked".into(),
                value: "the keys that open the store are not in the case (iPhone: the keychain's !devid! and activeAccount; Android: files/kcd.wic, files/kck.wic and the app's android_id)"
                    .into(),
            }],
        },
        chats: Vec::new(),
        contacts: Vec::new(),
        messages: Vec::new(),
        pictures: Vec::new(),
    }
}

/// `!devid!`'s secret and `activeAccount`'s, as the treatment finds them: one buffer, the first
/// [`DEVID_LEN`] bytes the first.
pub const DEVID_LEN: usize = 68;
/// The `activeAccount` secret's length.
pub const ACTIVE_LEN: usize = 33;

#[cfg(test)]
mod tests;
