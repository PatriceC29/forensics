//! Signal Desktop's own store on a Mac: the application's folder
//! `Library/Application Support/Signal/`, whose `sql/db.sqlite` is a
//! SQLCipher 4 database ([`crate::sqlite::cipher`]) opened with a raw 256-bit
//! key. `config.json` keeps that key sealed by Electron's `safeStorage`
//! (`encryptedKey`: `v10` + AES-128-CBC), under a key derived from the
//! "Signal Safe Storage" item of the user's login keychain
//! ([`crate::crypto::keychain::safe_storage_key`]), which only the user's
//! password -- the case's secrets -- opens. An older install keeps the key in
//! the clear (`key`).

use std::sync::Arc;

use std::collections::HashMap;

use super::{
    call_text, quote_line, reactions_text, Account, Attachment, Chat, ChatKind, Contact, Fact,
    Member, Message, MessageKind, PictureOwner, PictureSource, ProfilePicture, Store,
};
use crate::crypto::keychain::{safe_storage_key, SafeStorageError};
use crate::datasource::DataSource;
use crate::sqlite::cipher::{Cipher, CipherError};
use crate::sqlite::rows::{int, real, table_rows_keyed, table_rows_up_to, text, Row};
use crate::sqlite::Database;
use serde_json::Value as Json;

/// Rows read of the messages table at most.
const MAX_MESSAGES: usize = 3_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Earlier versions kept of one message, and characters of each.
const MAX_EDITS: usize = 100;
const MAX_EDIT_CHARS: usize = 4000;
/// Recipients whose delivery state is kept for one message.
const MAX_RECEIPTS: usize = 1000;
/// A group's `role` for an administrator (`MemberRoleEnum.ADMINISTRATOR`).
const ADMINISTRATOR: i64 = 2;
/// Offsets a message's further attachments get in `Message::row`, so that each
/// keeps an identity of its own (the first keeps the row).
const ATTACHMENT_ROW_SHIFT: u32 = 40;

pub const APP: &str = "signal";

/// Why a store did not open: what the examiner can still do about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locked {
    /// No `config.json` beside the database, or no key in it.
    NoKey,
    /// The key is sealed and the keychain that holds its key is not there (or
    /// holds no "Signal Safe Storage").
    NoKeychain,
    /// The keychain is there; none of the case's passwords opens it.
    PasswordRequired,
    /// Windows: the user's DPAPI master key (or `Local State`) is not in the
    /// image.
    NoMasterKey,
    /// The key found does not open the database (or the file is not one).
    WrongKey,
    /// iOS: the keychain (the phone's, as an extraction writes it out beside the files, or
    /// a backup's) has no `GRDBDatabaseCipherKeySpec` of the application.
    NoKeySpec,
}

impl std::fmt::Display for Locked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Locked::NoKey => "encrypted: no key in config.json",
            Locked::NoKeychain => "encrypted: the user's keychain has no Signal Safe Storage",
            Locked::PasswordRequired => {
                "encrypted: the user's password is required (add it to the case's secrets)"
            }
            Locked::NoMasterKey => "encrypted: the user's DPAPI master key is not in the image",
            Locked::WrongKey => "encrypted: the key does not open the database",
            Locked::NoKeySpec => "encrypted: the phone's keychain is not available",
        })
    }
}

impl Locked {
    /// The word the case stores (the interface has the sentence).
    pub fn code(&self) -> &'static str {
        match self {
            Locked::NoKey => "noKey",
            Locked::NoKeychain => "noKeychain",
            Locked::PasswordRequired => "passwordRequired",
            Locked::NoMasterKey => "noMasterKey",
            Locked::WrongKey => "wrongKey",
            Locked::NoKeySpec => "noKeySpec",
        }
    }
}

/// What a store that did not open gives: its account, saying why, and nothing
/// else -- never an absence that looks like an empty store.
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

/// Whether `path` is a Signal database: Desktop's, or the iPhone's.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/signal/sql/db.sqlite") || super::signal_ios::is_database(path)
}

/// The folder of the application (`…/Signal`, or the iPhone's app group) a database path is in.
pub fn app_folder(db_path: &str) -> Option<&str> {
    if super::signal_ios::is_database(db_path) {
        return super::signal_ios::app_folder(db_path);
    }
    db_path.get(..db_path.rfind("/sql/")?)
}

/// The user's home (`/Users/name`) a Signal folder is in, on a Mac.
pub fn home_of(app_folder: &str) -> Option<&str> {
    let lower = app_folder.to_lowercase();
    app_folder.get(..lower.find("/library/application support/")?)
}

/// The user's home (`/Users/name`) a Signal folder is in, on Windows
/// (`…/AppData/Roaming/Signal`).
pub fn windows_home_of(app_folder: &str) -> Option<&str> {
    let lower = app_folder.to_lowercase();
    app_folder.get(..lower.find("/appdata/roaming/")?)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    (s.len().is_multiple_of(2) && s.is_ascii())
        .then(|| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                .collect()
        })
        .flatten()
}

/// The database key `config.json` gives: in the clear, or opened with the
/// keychain's "Signal Safe Storage" (`keychain` is the file's bytes, `entropy`
/// the protected entropy file macOS 26.4 and later adds to it) and `passwords`.
pub fn database_key(
    config: &[u8],
    keychain: Option<&[u8]>,
    entropy: Option<&[u8]>,
    passwords: &[String],
) -> Result<[u8; 32], Locked> {
    database_key_of(config, keychain, entropy, passwords, "Signal Safe Storage")
}

fn database_key_of(
    config: &[u8],
    keychain: Option<&[u8]>,
    entropy: Option<&[u8]>,
    passwords: &[String],
    service: &str,
) -> Result<[u8; 32], Locked> {
    let json: serde_json::Value = serde_json::from_slice(config).map_err(|_| Locked::NoKey)?;
    let hex = if let Some(clear) = json.get("key").and_then(|k| k.as_str()) {
        clear.to_string()
    } else {
        let sealed = json
            .get("encryptedKey")
            .and_then(|k| k.as_str())
            .and_then(unhex)
            .ok_or(Locked::NoKey)?;
        let chain = keychain.ok_or(Locked::NoKeychain)?;
        let aes = safe_storage_key(chain, service, passwords, entropy).map_err(|e| match e {
            SafeStorageError::NoItem => Locked::NoKeychain,
            SafeStorageError::Locked => Locked::PasswordRequired,
        })?;
        let plain =
            crate::crypto::dpapi::chromium_cbc_decrypt(&aes, &sealed).ok_or(Locked::WrongKey)?;
        String::from_utf8(plain).map_err(|_| Locked::WrongKey)?
    };
    unhex(&hex)
        .and_then(|k| k.try_into().ok())
        .ok_or(Locked::WrongKey)
}

/// Windows: the database key `config.json` gives, `encryptedKey` being
/// Chromium's `v10` value (AES-256-GCM) under `os_key`, the key
/// [`windows_os_key`] unwraps. `None` when the config holds the key in the clear.
pub fn database_key_windows(config: &[u8], os_key: Option<&[u8]>) -> Result<[u8; 32], Locked> {
    let json: serde_json::Value = serde_json::from_slice(config).map_err(|_| Locked::NoKey)?;
    let hex = if let Some(clear) = json.get("key").and_then(|k| k.as_str()) {
        clear.to_string()
    } else {
        let sealed = json
            .get("encryptedKey")
            .and_then(|k| k.as_str())
            .and_then(unhex)
            .ok_or(Locked::NoKey)?;
        let plain =
            crate::crypto::dpapi::chromium_gcm_decrypt(os_key.ok_or(Locked::NoMasterKey)?, &sealed)
                .ok_or(Locked::WrongKey)?;
        String::from_utf8(plain).map_err(|_| Locked::WrongKey)?
    };
    unhex(&hex)
        .and_then(|k| k.try_into().ok())
        .ok_or(Locked::WrongKey)
}

/// A DPAPI master key file with the SID of the `Protect` folder it was in.
pub type MasterKeyCandidate = (String, Vec<u8>);

/// The key Electron seals its values with on Windows: `Local State`'s
/// `os_crypt.encrypted_key` (`DPAPI` + a DPAPI blob), opened with the user's
/// master key. `master_keys(guid)` gives the candidates for that master key as
/// `(SID, file)` -- the files of the user's `Protect` folder -- and `passwords`
/// the case's (the empty one is tried too).
pub fn windows_os_key(
    local_state: &[u8],
    master_keys: &dyn Fn(&str) -> Vec<MasterKeyCandidate>,
    passwords: &[String],
) -> Result<Vec<u8>, Locked> {
    use base64::Engine;
    let json: serde_json::Value =
        serde_json::from_slice(local_state).map_err(|_| Locked::NoMasterKey)?;
    let raw = json
        .pointer("/os_crypt/encrypted_key")
        .and_then(|k| k.as_str())
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .ok_or(Locked::NoMasterKey)?;
    let blob = raw
        .strip_prefix(b"DPAPI")
        .and_then(crate::crypto::dpapi::Blob::parse)
        .ok_or(Locked::NoMasterKey)?;
    let files: Vec<_> = master_keys(&blob.master_key)
        .into_iter()
        .filter_map(|(sid, bytes)| Some((sid, crate::crypto::dpapi::MasterKeyFile::parse(&bytes)?)))
        .collect();
    if files.is_empty() {
        return Err(Locked::NoMasterKey);
    }
    let key = files.iter().find_map(|(sid, file)| {
        passwords
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(""))
            .find_map(|password| file.unlock(sid, password))
    });
    blob.decrypt(&key.ok_or(Locked::PasswordRequired)?, None)
        .ok_or(Locked::WrongKey)
}

/// The database in `db` (and its `-wal`) as plain SQLite, opened with `key`.
pub fn open(
    db: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    key: &[u8],
) -> Result<crate::sqlite::Database, Locked> {
    let cipher = Cipher::open(db.as_ref(), key).map_err(|e| match e {
        CipherError::WrongKey | CipherError::NotSqlCipher => Locked::WrongKey,
    })?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    crate::sqlite::Database::open(cipher.source(db), wal).map_err(|_| Locked::WrongKey)
}

fn json_of(r: &Row, col: &str) -> Json {
    crate::sqlite::rows::text_of(r.get(col), MAX_TEXT * 4)
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Json::Null)
}

fn str_of<'a>(j: &'a Json, key: &str) -> Option<&'a str> {
    j.get(key)?.as_str().filter(|s| !s.is_empty())
}

/// A millisecond Unix time as a UTC time.
fn when(ms: Option<i64>) -> Option<String> {
    crate::dates::text_of_millis(ms.filter(|t| *t > 0)?)
}

/// One file a message carries, whichever way the version of Signal keeps it:
/// in the message's JSON (`attachments`, before 2025) or in a row of
/// `message_attachments` (since).
#[derive(Debug, Default)]
struct Att {
    content_type: String,
    flags: i64,
    file_name: Option<String>,
    path: Option<String>,
    size: Option<u64>,
    local_key: Option<String>,
    thumbnail: Option<String>,
    duration_s: Option<u64>,
}

fn att_of_json(a: &Json) -> Att {
    Att {
        content_type: str_of(a, "contentType").unwrap_or_default().to_string(),
        flags: a.get("flags").and_then(Json::as_i64).unwrap_or(0),
        file_name: str_of(a, "fileName").map(String::from),
        path: str_of(a, "path").map(String::from),
        size: a.get("size").and_then(Json::as_u64).filter(|s| *s > 0),
        local_key: str_of(a, "localKey").map(String::from),
        thumbnail: a
            .get("thumbnail")
            .and_then(|t| str_of(t, "path"))
            .map(String::from),
        duration_s: a.get("duration").and_then(Json::as_u64),
    }
}

fn att_of_row(r: &Row) -> Att {
    Att {
        content_type: text(r, "contentType").unwrap_or_default(),
        flags: int(r, "flags").unwrap_or(0),
        file_name: text(r, "fileName"),
        path: text(r, "path"),
        size: int(r, "size").filter(|s| *s > 0).map(|s| s as u64),
        local_key: text(r, "localKey"),
        thumbnail: text(r, "thumbnailPath"),
        duration_s: real(r, "duration")
            .filter(|d| *d > 0.0)
            .map(|d| d.round() as u64),
    }
}

/// The files of each message that `message_attachments` holds (its root
/// message, not an earlier edit), in the order of the message.
fn attachment_rows(db: &Database) -> HashMap<String, Vec<Att>> {
    let mut rows: Vec<(String, i64, Att)> =
        table_rows_up_to(db, "message_attachments", None, MAX_MESSAGES)
            .into_iter()
            .filter(|r| text(r, "attachmentType").as_deref() == Some("attachment"))
            .filter(|r| int(r, "editHistoryIndex") == Some(-1))
            .filter_map(|r| {
                Some((
                    text(&r, "messageId")?,
                    int(&r, "orderInMessage").unwrap_or(0),
                    att_of_row(&r),
                ))
            })
            .collect();
    rows.sort_by_key(|(_, order, _)| *order);
    let mut out: HashMap<String, Vec<Att>> = HashMap::new();
    for (message, _, att) in rows {
        out.entry(message).or_default().push(att);
    }
    out
}

fn kind_of(a: &Att) -> MessageKind {
    let mime = a.content_type.as_str();
    // `flags` 1: a voice message; 2: a GIF (an `image/gif` or an MP4).
    if a.flags & 1 != 0 || mime.starts_with("audio/") {
        MessageKind::Audio
    } else if mime == "image/gif" || a.flags & 2 != 0 {
        MessageKind::Gif
    } else if mime.starts_with("image/") {
        MessageKind::Image
    } else if mime.starts_with("video/") {
        MessageKind::Video
    } else {
        MessageKind::Document
    }
}

/// A path as the volume names it: Signal on Windows writes `ab\\ab12…`.
fn slashed(path: Option<String>) -> Option<String> {
    path.map(|p| p.replace('\\', "/"))
}

/// The picture a conversation's JSON names (`avatar` of a group,
/// `profileAvatar` of a person): a file of `attachments.noindex`, with its key.
fn avatar_of(j: &Json, owner: PictureOwner, key: &str, out: &mut Vec<ProfilePicture>) {
    let Some(a) = ["profileAvatar", "avatar"]
        .iter()
        .filter_map(|k| j.get(k))
        .find(|a| str_of(a, "path").is_some())
    else {
        return;
    };
    let path = str_of(a, "path").unwrap_or_default().replace('\\', "/");
    let source = match str_of(a, "localKey") {
        Some(k) => PictureSource::Encrypted {
            path,
            key: k.to_string(),
            size: a.get("size").and_then(Json::as_u64),
        },
        None => PictureSource::Path(vec![path]),
    };
    out.push(ProfilePicture {
        owner,
        key: key.to_string(),
        source,
    });
}

fn attachment_of(a: Att) -> Attachment {
    Attachment {
        path: slashed(a.path),
        thumbnail: slashed(a.thumbnail),
        title: a.file_name,
        size: a.size,
        duration_s: a.duration_s,
        key: a.local_key,
        ..Default::default()
    }
}

/// Who and what a reply answers: `Ada: le plan`, or the name of the file it quotes.
fn quote_text(quote: Option<&Json>, name_of: &dyn Fn(&str) -> String) -> Option<String> {
    let q = quote?;
    let words = str_of(q, "text").map(String::from).or_else(|| {
        q.get("attachments")
            .and_then(Json::as_array)?
            .first()
            .and_then(|a| str_of(a, "fileName").or(str_of(a, "contentType")))
            .map(|a| format!("[{a}]"))
    });
    let who = str_of(q, "authorAci").or(str_of(q, "author")).map(name_of);
    quote_line(who, words)
}

/// `(emoji, who)` of the reactions the messages' JSON holds (before the
/// `reactions` table).
fn reactions_of_json(j: &Json, name_of: &dyn Fn(&str) -> String) -> Vec<(String, String)> {
    j.get("reactions")
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some((
                        str_of(r, "emoji")?.to_string(),
                        name_of(str_of(r, "fromId")?),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The `reactions` table: `(emoji, who)` by message.
fn reaction_rows(
    db: &Database,
    name_of: &dyn Fn(&str) -> String,
) -> HashMap<String, Vec<(String, String)>> {
    let mut out: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for r in table_rows_up_to(db, "reactions", None, MAX_MESSAGES) {
        if let (Some(message), Some(emoji), Some(from)) =
            (text(&r, "messageId"), text(&r, "emoji"), text(&r, "fromId"))
        {
            out.entry(message)
                .or_default()
                .push((emoji, name_of(&from)));
        }
    }
    out
}

/// The calls of `callsHistory` by their identifier: what `call-history`
/// messages stand for, as `call: voice, incoming, accepted, 12 s`, and whether
/// the account made it.
fn call_rows(db: &Database) -> HashMap<String, (String, bool)> {
    let mut out = HashMap::new();
    for r in table_rows_up_to(db, "callsHistory", None, MAX_MESSAGES) {
        let Some(id) = text(&r, "callId") else {
            continue;
        };
        let word = |col: &str| text(&r, col).map(|w| w.to_lowercase());
        let outgoing = word("direction").as_deref() == Some("outgoing");
        let parts: Vec<String> = [word("type"), word("direction"), word("status")]
            .into_iter()
            .flatten()
            .collect();
        let seconds = match (int(&r, "timestamp"), int(&r, "endedTimestamp")) {
            (Some(start), Some(end)) if end > start => Some((end - start + 500) / 1000),
            _ => None,
        };
        out.insert(id, (call_text(parts, seconds), outgoing));
    }
    out
}

/// A message's versions before its last edit, oldest first, one line each
/// (`2026-01-02 03:04:05 UTC: text`): `editHistory` lists the versions newest
/// first, the first being the message as it is now.
fn edits_of(j: &Json) -> Option<String> {
    let history = j.get("editHistory")?.as_array()?;
    let lines: Vec<String> = history
        .iter()
        .skip(1)
        .take(MAX_EDITS)
        .rev()
        .map(|v| {
            let at = when(v.get("timestamp").and_then(Json::as_i64)).unwrap_or_default();
            let body = str_of(v, "body").unwrap_or_default();
            format!(
                "{at} UTC: {}",
                body.chars().take(MAX_EDIT_CHARS).collect::<String>()
            )
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Who a message reached and when, from `sendStateByConversationId` (a
/// recipient's conversation -> `status`, `updatedAt`): one line each, the
/// earliest first, `Ada: Read 2026-01-02 03:04:05 UTC`.
fn receipts_of(j: &Json, name_of: &dyn Fn(&str) -> String) -> Option<String> {
    let states = j.get("sendStateByConversationId")?.as_object()?;
    let mut rows: Vec<(i64, String)> = states
        .iter()
        .take(MAX_RECEIPTS)
        .map(|(who, state)| {
            let at = state.get("updatedAt").and_then(Json::as_i64);
            let status = str_of(state, "status").unwrap_or("?");
            let line = match when(at) {
                Some(t) => format!("{}: {status} {t} UTC", name_of(who)),
                None => format!("{}: {status}", name_of(who)),
            };
            (at.unwrap_or(0), line)
        })
        .collect();
    rows.sort();
    (!rows.is_empty()).then(|| {
        rows.into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// What the application says itself (a group's change, a changed safety
/// number...), as `type: detail`; the type is the application's own word.
fn system_text(kind: &str, json: &Json, name_of: &dyn Fn(&str) -> String, chat: &str) -> String {
    let who = |key: &str| str_of(json, key).map(name_of);
    let details = match kind {
        "group-v2-change" => {
            let change = json.get("groupV2Change");
            let from = change
                .and_then(|c| str_of(c, "from"))
                .map(name_of)
                .map(|n| format!(" by {n}"))
                .unwrap_or_default();
            let list: Vec<String> = change
                .and_then(|c| c.get("details"))
                .and_then(Json::as_array)
                .map(|d| {
                    d.iter()
                        .map(|d| {
                            let mut parts = vec![str_of(d, "type").unwrap_or("?").to_string()];
                            for key in ["aci", "serviceId", "inviter"] {
                                if let Some(id) = str_of(d, key) {
                                    parts.push(name_of(id));
                                }
                            }
                            for key in ["newPrivilege", "privilege", "newTitle", "title"] {
                                if let Some(v) = d.get(key) {
                                    parts.push(v.to_string().trim_matches('"').to_string());
                                }
                            }
                            parts.join(" ")
                        })
                        .collect()
                })
                .unwrap_or_default();
            format!("{}{from}", list.join("; "))
        }
        "profile-change" => {
            let change = json.get("profileChange");
            let who = who("changedId").unwrap_or_default();
            let field = |k: &str| {
                change
                    .and_then(|c| c.get(k))
                    .map(|v| v.to_string().trim_matches('"').to_string())
                    .unwrap_or_default()
            };
            format!(
                "{} {who}: {} -> {}",
                field("type"),
                field("oldName"),
                field("newName")
            )
        }
        "keychange" => format!("safety number changed with {chat}"),
        "message-request-response-event" => str_of(json, "messageRequestResponseEvent")
            .unwrap_or_default()
            .to_string(),
        _ => String::new(),
    };
    if details.trim().is_empty() {
        kind.to_string()
    } else {
        format!("{kind}: {}", details.trim())
    }
}

/// The conversations, people and messages of `db` (`sql/db.sqlite`, plain).
pub fn read(db: &Database) -> Store {
    // The account: `items` holds `number_id` (`+33…​.4`: number, device) and
    // `uuid_id` (`<ACI>.4`) among keys that stay where they are.
    let mut items: HashMap<String, Json> = HashMap::new();
    for r in table_rows_keyed(db, "items", Some("id")) {
        if let Some(id) = text(&r, "id") {
            items.insert(
                id,
                json_of(&r, "json")
                    .get("value")
                    .cloned()
                    .unwrap_or_default(),
            );
        }
    }
    let item = |k: &str| items.get(k).and_then(Json::as_str).map(String::from);
    let (phone, device) = item("number_id")
        .map(|v| match v.split_once('.') {
            Some((n, d)) => (n.to_string(), Some(d.to_string())),
            None => (v, None),
        })
        .map_or((None, None), |(n, d)| (Some(n), d));
    let own_aci = item("uuid_id").map(|v| v.split('.').next().unwrap_or_default().to_string());

    let convs = table_rows_keyed(db, "conversations", Some("id"));
    // Who a service id, a phone number or a conversation id is.
    let mut names: HashMap<String, String> = HashMap::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    for (i, r) in convs.iter().enumerate() {
        let Some(id) = text(r, "id") else { continue };
        let j = json_of(r, "json");
        let name = if text(r, "type").as_deref() == Some("group") {
            str_of(&j, "name").map(String::from)
        } else {
            text(r, "profileFullName")
                .or_else(|| text(r, "name"))
                .or_else(|| text(r, "profileName"))
        }
        .or_else(|| text(r, "e164"));
        by_key.insert(id.clone(), i);
        for key in [Some(id.clone()), text(r, "serviceId"), text(r, "e164")]
            .into_iter()
            .flatten()
        {
            if let Some(n) = &name {
                names.insert(key, n.clone());
            }
        }
    }
    let name_of = |id: &str| names.get(id).cloned().unwrap_or_else(|| id.to_string());

    let rows = table_rows_up_to(db, "messages", Some("rowid"), MAX_MESSAGES);
    let mut count: HashMap<String, usize> = HashMap::new();
    for r in &rows {
        if let Some(c) = text(r, "conversationId") {
            *count.entry(c).or_default() += 1;
        }
    }

    let mut chats = Vec::new();
    let mut pictures = Vec::new();
    let mut contacts: Vec<Contact> = Vec::new();
    // The conversation (by service id) each person is in as a group member.
    let mut in_groups: HashMap<String, u32> = HashMap::new();
    for r in &convs {
        let Some(id) = text(r, "id") else { continue };
        let j = json_of(r, "json");
        let group = text(r, "type").as_deref() == Some("group");
        let members: Vec<Member> = if group {
            j.get("membersV2")
                .and_then(Json::as_array)
                .map(|m| {
                    m.iter()
                        .filter_map(|m| {
                            let aci = str_of(m, "aci")?;
                            *in_groups.entry(aci.to_string()).or_default() += 1;
                            Some(Member {
                                id: aci.to_string(),
                                name: names.get(aci).cloned(),
                                admin: m.get("role").and_then(Json::as_i64) == Some(ADMINISTRATOR),
                                active: j.get("left").and_then(Json::as_bool) != Some(true),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if !group {
            let aci = text(r, "serviceId");
            let own = aci.is_some() && aci == own_aci;
            let contact_id = aci
                .clone()
                .or_else(|| text(r, "e164"))
                .unwrap_or_else(|| id.clone());
            if own {
                avatar_of(&j, PictureOwner::Account, "", &mut pictures);
            } else {
                avatar_of(&j, PictureOwner::Contact, &contact_id, &mut pictures);
                // The chat of a person carries the picture under its own key.
                if contact_id != id {
                    avatar_of(&j, PictureOwner::Chat, &id, &mut pictures);
                }
            }
            if !own {
                contacts.push(Contact {
                    id: contact_id,
                    name: text(r, "name").filter(|n| Some(n) != text(r, "profileName").as_ref()),
                    push_name: text(r, "profileFullName").or_else(|| text(r, "profileName")),
                    phone: text(r, "e164"),
                    chats: u32::from(count.contains_key(&id)),
                    ..Default::default()
                });
            }
        }
        if group {
            avatar_of(&j, PictureOwner::Chat, &id, &mut pictures);
        }
        // A conversation never spoken in, never opened, is a contact only.
        if !count.contains_key(&id) && int(r, "active_at").is_none() {
            continue;
        }
        chats.push(Chat {
            kind: if group {
                ChatKind::Group
            } else {
                ChatKind::Direct
            },
            name: names.get(&id).cloned().filter(|n| *n != id),
            archived: j.get("isArchived").and_then(Json::as_bool) == Some(true),
            hidden: false,
            removed: false,
            unread: j
                .get("unreadCount")
                .and_then(Json::as_u64)
                .unwrap_or(0)
                .min(u64::from(u32::MAX)) as u32,
            last_message: when(int(r, "active_at")),
            created: None,
            creator: group.then(|| str_of(&j, "addedBy").map(name_of)).flatten(),
            members,
            key: id,
        });
    }
    for c in &mut contacts {
        c.chats += in_groups.get(&c.id).copied().unwrap_or(0);
    }

    let mut in_table = attachment_rows(db);
    let mut reactions = reaction_rows(db, &name_of);
    let calls = call_rows(db);
    let mut messages = Vec::new();
    for r in &rows {
        let (Some(row), Some(chat)) = (int(r, "rowid"), text(r, "conversationId")) else {
            continue;
        };
        let j = json_of(r, "json");
        let kind_word = text(r, "type").unwrap_or_default();
        let from_me = kind_word == "outgoing";
        let sender = (kind_word == "incoming")
            .then(|| text(r, "sourceServiceId").or_else(|| text(r, "source")))
            .flatten();
        let sender_name = sender
            .as_deref()
            .map(&name_of)
            .filter(|n| Some(n) != sender.as_ref());
        let sent = when(int(r, "sent_at"));
        let body = crate::sqlite::rows::text_of(r.get("body"), MAX_TEXT);
        let id = text(r, "id");
        let uuid = id.clone();
        let make = |row, id, kind, text, attachment| Message {
            chat: chat.clone(),
            row,
            id,
            from_me,
            sender: sender.clone(),
            sender_name: sender_name.clone(),
            sent: sent.clone(),
            kind,
            text,
            status: None,
            starred: false,
            event: None,
            attachment,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        let first = messages.len();
        if kind_word == "call-history" {
            let call = str_of(&j, "callId").and_then(|c| calls.get(c));
            let mut m = make(
                row,
                id,
                MessageKind::Call,
                Some(call.map_or("call".into(), |(words, _)| words.clone())),
                None,
            );
            m.from_me = call.is_some_and(|(_, outgoing)| *outgoing);
            messages.push(m);
            continue;
        }
        if kind_word != "incoming" && kind_word != "outgoing" {
            let text = system_text(&kind_word, &j, &name_of, &name_of(&chat));
            messages.push(make(row, id, MessageKind::System, Some(text), None));
            continue;
        }
        let attachments: Vec<Att> =
            id.as_ref()
                .and_then(|m| in_table.remove(m))
                .unwrap_or_else(|| {
                    j.get("attachments")
                        .and_then(Json::as_array)
                        .map(|a| a.iter().map(att_of_json).collect())
                        .unwrap_or_default()
                });
        let preview = j
            .get("preview")
            .and_then(Json::as_array)
            .and_then(|p| p.first());
        if j.get("deletedForEveryone").and_then(Json::as_bool) == Some(true) {
            messages.push(make(row, id, MessageKind::Deleted, None, None));
        } else if attachments.is_empty() {
            let (kind, attachment) = match preview {
                Some(p) => (
                    MessageKind::Link,
                    Some(Attachment {
                        url: str_of(p, "url").map(String::from),
                        title: str_of(p, "title").map(String::from),
                        ..Default::default()
                    }),
                ),
                None => (MessageKind::Text, None),
            };
            messages.push(make(row, id, kind, body, attachment));
        } else {
            for (i, a) in attachments.into_iter().enumerate() {
                // The caption goes with the first; the others keep a row of
                // their own, shifted so that no two share an identity.
                let (row, id) = if i == 0 {
                    (row, id.clone())
                } else {
                    (
                        row + ((i as i64) << ATTACHMENT_ROW_SHIFT),
                        id.as_ref().map(|m| format!("{m}#{i}")),
                    )
                };
                messages.push(make(
                    row,
                    id,
                    kind_of(&a),
                    if i == 0 { body.clone() } else { None },
                    Some(attachment_of(a)),
                ));
            }
        }
        // What it answers and what was said of it go with the message itself.
        if let Some(m) = messages.get_mut(first) {
            m.quote = quote_text(j.get("quote"), &name_of);
            m.edits = edits_of(&j);
            m.receipts = receipts_of(&j, &name_of);
            let mut said = uuid
                .as_ref()
                .and_then(|i| reactions.remove(i))
                .unwrap_or_default();
            if said.is_empty() {
                said = reactions_of_json(&j, &name_of);
            }
            m.reactions = reactions_text(&said);
        }
    }

    let mut facts = Vec::new();
    let mut fact = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            facts.push(Fact {
                key: key.into(),
                value,
            });
        }
    };
    fact("phone", phone.clone());
    fact("serviceId", own_aci.clone());
    fact(
        "pni",
        item("pni").map(|p| p.trim_start_matches("PNI:").to_string()),
    );
    fact("deviceName", item("device_name"));
    fact("device", device);
    Store {
        account: Account {
            app: APP,
            id: own_aci.or(phone),
            name: None,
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
