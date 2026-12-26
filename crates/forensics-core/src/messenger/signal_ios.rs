//! Signal on iOS (`org.whispersystems.signal`, GRDB over SQLCipher): the app group's
//! `grdb/signal.sqlite`, whose first 32 bytes are in the clear (`cipher_plaintext_header_size`),
//! opened with the key spec the phone's keychain keeps (`GRDBDatabaseCipherKeySpec`: the 32-byte
//! key, then the 16-byte salt -- `sqlite::cipher::Cipher::open_keyspec`).
//!
//! What it holds, as a recent version lays it out:
//!
//! - `model_TSThread` (a conversation: `contactUUID`/`contactPhoneNumber`, or a `groupModel`
//!   archive), `model_TSInteraction` (a message: `recordType` 19 incoming, 21 outgoing, others the
//!   application's own notices; `body`, `timestamp` in ms, `recipientAddressStates` an
//!   `NSKeyedArchiver` dictionary of who it reached and when), `model_OWSReaction`, `EditRecord`;
//! - `Attachment` (the file: `localRelativeFilePath` under `attachment_files/`, its own
//!   `encryptionKey`, 64 bytes, the same `IV | AES-256-CBC | HMAC-SHA-256` as Signal Desktop's
//!   local attachments) and `MessageAttachmentReference` (which message owns it, and as what:
//!   `ownerType` 0 body, 1 oversize text, 2 link preview, 3 quoted reply, 4 sticker...);
//! - `model_SignalRecipient`, `model_OWSUserProfile` (the names), and the account in `keyvalue`
//!   (`TSStorageUserAccountCollection`: number, ACI, PNI).
//!
//! The date of a message is its `timestamp` (the sender's clock, milliseconds), UTC.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use base64::Engine;

use super::signal::{Locked, APP};
use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::datasource::DataSource;
use crate::keyed_archive::KeyedArchive;
use crate::sqlite::cipher::{Cipher, CipherError};
use crate::sqlite::rows::{blob, int, real, text, text_of, Row};
use crate::sqlite::Database;

/// An `NSKeyedArchiver` blob read at most this big.
const MAX_ARCHIVE: usize = 1 << 20;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Offsets a message's further attachments get in `Message::row`, so that each keeps an
/// identity of its own (the first keeps the row; same shift as Signal Desktop's).
const ATTACHMENT_ROW_SHIFT: u32 = 40;
/// Earlier versions kept of one message.
const MAX_EDITS: usize = 100;
/// Recipients whose state is kept for one message.
const MAX_RECEIPTS: usize = 1000;
/// A story's identity in `Message::row` (its own rows are numbered from the interactions').
const STORY_ROW_BASE: i64 = 1 << 50;
/// The author of the stories the application itself puts in an account.
const SYSTEM_AUTHOR: &str = "00000000-0000-0000-0000-000000000001";

/// Whether `path` is the database of Signal on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/grdb/signal.sqlite")
}

/// The app group's folder (`…/Shared/AppGroup/<uuid>`) a database path is in.
pub fn app_folder(db_path: &str) -> Option<&str> {
    db_path.get(..db_path.rfind("/grdb/")?)
}

/// Whether `root` is an iPhone's app group folder (and not Signal Desktop's).
pub fn is_app_group(root: &str) -> bool {
    root.to_lowercase()
        .replace('\\', "/")
        .contains("/appgroup/")
}

/// Bytes of the plain header SQLCipher leaves in the clear (`cipher_plaintext_header_size`).
const PLAIN_HEADER: usize = 32;

/// The database in `db` (and its `-wal`) as plain SQLite, opened with the keychain's key
/// `spec` (the 32-byte key and the 16-byte salt).
pub fn open(
    db: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    spec: &[u8],
) -> Result<Database, Locked> {
    let cipher = Cipher::open_keyspec(db.as_ref(), spec, PLAIN_HEADER).map_err(|e| match e {
        CipherError::WrongKey | CipherError::NotSqlCipher => Locked::WrongKey,
    })?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(db), wal).map_err(|_| Locked::WrongKey)
}

fn archive(blob: &[u8]) -> Option<plist::Value> {
    (blob.len() <= MAX_ARCHIVE)
        .then(|| crate::util::plist_value(blob).ok())
        .flatten()
}

/// The string an `NSKeyedArchiver` archive in a store's `VALUE` holds (`bplist00…`), `None` for a
/// value that is not one.
fn archived_string(value: Option<&crate::sqlite::Value>) -> Option<String> {
    let crate::sqlite::Value::Blob(b) = value? else {
        return None;
    };
    if !b.starts_with(b"bplist00") {
        return None;
    }
    let doc = archive(b)?;
    let ar = KeyedArchive::new(&doc)?;
    // A string, or a number (the device's id): never the archive's own bytes.
    let text = ar
        .string(ar.root())
        .or_else(|| ar.root()?.as_signed_integer().map(|n| n.to_string()));
    Some(text.unwrap_or_default().chars().take(256).collect())
}

/// `A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF` from the 16 bytes of an `NSUUID`.
fn uuid_text(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.try_into().ok()?;
    let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// A `SignalServiceAddress` object as the identifier the store uses elsewhere: the UUID, else
/// the number.
fn address_of(ar: &KeyedArchive, v: &plist::Value) -> Option<String> {
    let uuid = ar
        .field(v, "backingUuid")
        .and_then(|u| {
            ar.data(ar.field(u, "NS.uuidbytes"))
                .or_else(|| ar.data(Some(u)))
        })
        .and_then(uuid_text);
    uuid.or_else(|| ar.string(ar.field(v, "backingPhoneNumber")))
}

/// The word for a recipient state of `TSOutgoingMessageRecipientState`.
fn state_word(state: i64) -> &'static str {
    match state {
        0 => "Failed",
        1 => "Sending",
        2 => "Skipped",
        3 => "Sent",
        4 => "Delivered",
        5 => "Read",
        6 => "Viewed",
        7 => "Pending",
        _ => "State",
    }
}

fn when(ms: Option<i64>) -> Option<String> {
    super::utc_millis(ms)
}

/// Who an outgoing message reached and when, one line each (`Name: Viewed <date> UTC`), from the
/// archived dictionary `recipientAddressStates`.
fn receipts_of(b: &[u8], name_of: &dyn Fn(&str) -> String) -> Option<String> {
    let doc = archive(b)?;
    let ar = KeyedArchive::new(&doc)?;
    let root = ar.root()?;
    let keys = ar.get(root).as_dictionary()?.get("NS.keys")?.as_array()?;
    let vals = ar
        .get(root)
        .as_dictionary()?
        .get("NS.objects")?
        .as_array()?;
    let mut lines = Vec::new();
    for (k, v) in keys.iter().zip(vals).take(MAX_RECEIPTS) {
        let who = address_of(&ar, k)?;
        let state = ar
            .field(v, "state")
            .and_then(|s| s.as_signed_integer())
            .unwrap_or(-1);
        let at = ar
            .field(v, "statusTimestamp")
            .and_then(|s| s.as_signed_integer())
            .and_then(|ms| when(Some(ms)));
        lines.push(match at {
            Some(at) => format!("{}: {} {at} UTC", name_of(&who), state_word(state)),
            None => format!("{}: {}", name_of(&who), state_word(state)),
        });
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// What a reply answers (`Ada: le plan`), from the archived `TSQuotedMessage`.
fn quote_of(b: &[u8], name_of: &dyn Fn(&str) -> String) -> Option<String> {
    let doc = archive(b)?;
    let ar = KeyedArchive::new(&doc)?;
    let root = ar.get(ar.root()?);
    let body = ar.string(ar.field(root, "body"));
    let who = ar
        .field(root, "authorAddress")
        .and_then(|a| address_of(&ar, a))
        .map(|a| name_of(&a));
    let said: String = body.unwrap_or_default().chars().take(200).collect();
    match (who, said.is_empty()) {
        (Some(who), false) => Some(format!("{who}: {said}")),
        (Some(who), true) => Some(who),
        (None, false) => Some(said),
        (None, true) => None,
    }
}

/// The URL and the title of an archived `OWSLinkPreview`.
fn link_of(b: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let doc = archive(b)?;
    let ar = KeyedArchive::new(&doc)?;
    let root = ar.get(ar.root()?);
    let url = ar.string(ar.field(root, "urlString"));
    let title = ar.string(ar.field(root, "title"));
    (url.is_some() || title.is_some()).then_some((url, title))
}

/// A group's name, from the archived `TSGroupModel`.
fn group_name(b: &[u8]) -> Option<String> {
    let doc = archive(b)?;
    let ar = KeyedArchive::new(&doc)?;
    let root = ar.get(ar.root()?);
    ar.string(ar.field(root, "groupName"))
        .filter(|n| !n.trim().is_empty())
}

/// A group's members (their UUIDs), from the archived `TSGroupModel`.
fn group_members(b: &[u8]) -> Vec<String> {
    let Some(doc) = archive(b) else {
        return Vec::new();
    };
    let Some(ar) = KeyedArchive::new(&doc) else {
        return Vec::new();
    };
    let Some(root) = ar.root().map(|r| ar.get(r)) else {
        return Vec::new();
    };
    ar.field(root, "groupMembers")
        .map(|list| {
            ar.list(list)
                .into_iter()
                .filter_map(|a| address_of(&ar, a))
                .collect()
        })
        .unwrap_or_default()
}

/// The kind a message's attachment makes it, from the file's type.
fn kind_of(mime: &str, owner: i64) -> MessageKind {
    if owner == 4 {
        return MessageKind::Sticker;
    }
    match mime {
        "image/gif" => MessageKind::Gif,
        m if m.starts_with("image/") => MessageKind::Image,
        m if m.starts_with("video/") => MessageKind::Video,
        m if m.starts_with("audio/") => MessageKind::Audio,
        _ => MessageKind::Document,
    }
}

/// One attachment of a message.
struct Att {
    id: i64,
    owner: i64,
    order: i64,
    mime: String,
    name: Option<String>,
    path: Option<String>,
    thumbnail: Option<String>,
    size: Option<u64>,
    duration: Option<u64>,
    key: Option<String>,
}

/// The attachments of every message, by the interaction's row id: the references, then the
/// files they point to.
fn attachments(db: &Database, references: &str) -> HashMap<i64, Vec<Att>> {
    let files: HashMap<i64, Row> = super::store_rows(db, "Attachment", Some("id"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "id")?, r)))
        .collect();
    let mut out: HashMap<i64, Vec<Att>> = HashMap::new();
    for r in super::store_rows(db, references, None) {
        let (Some(owner_row), Some(att)) = (int(&r, "ownerRowId"), int(&r, "attachmentRowId"))
        else {
            continue;
        };
        let Some(f) = files.get(&att) else { continue };
        out.entry(owner_row).or_default().push(Att {
            id: att,
            owner: int(&r, "ownerType").unwrap_or(0),
            order: int(&r, "orderInMessage").unwrap_or(0),
            mime: text(f, "mimeType").unwrap_or_default(),
            name: text(&r, "sourceFilename"),
            path: text(f, "localRelativeFilePath"),
            thumbnail: text(f, "localRelativeFilePathThumbnail"),
            size: int(f, "unencryptedByteCount")
                .or_else(|| int(&r, "sourceUnencryptedByteCount"))
                .and_then(|s| u64::try_from(s).ok()),
            duration: real(f, "cachedAudioDurationSeconds")
                .or_else(|| real(f, "cachedVideoDurationSeconds"))
                .map(|d| d.max(0.0) as u64),
            key: blob(f, "encryptionKey")
                .filter(|k| k.len() == 64)
                .map(|k| base64::engine::general_purpose::STANDARD.encode(k)),
        });
    }
    for list in out.values_mut() {
        list.sort_by_key(|a| (a.owner, a.order));
    }
    out
}

/// The strings of an archived `NSArray` (`attachmentIds`).
fn archived_strings(b: &[u8]) -> Vec<String> {
    /// Entries read at most.
    const MAX_IDS: usize = 1000;
    let Some(doc) = archive(b) else {
        return Vec::new();
    };
    let Some(ar) = KeyedArchive::new(&doc) else {
        return Vec::new();
    };
    let Some(root) = ar.root() else {
        return Vec::new();
    };
    ar.list(root)
        .into_iter()
        .take(MAX_IDS)
        .filter_map(|v| ar.string(Some(v)))
        .collect()
}

/// The attachments of the older schema, by the interaction's row id: `model_TSAttachment` (its
/// `uniqueId`, `contentType`, `localRelativeFilePath` under the application group's `Attachments`,
/// `byteCount`) and, in each interaction, `attachmentIds` (an archived list of those ids) or, for an
/// album, `albumMessageId` (the interaction's `uniqueId`).
fn legacy_attachments(db: &Database, interactions: &[Row]) -> HashMap<i64, Vec<Att>> {
    let files: Vec<Row> = super::store_rows(db, "model_TSAttachment", Some("id"));
    if files.is_empty() {
        return HashMap::new();
    }
    let by_id: HashMap<String, usize> = files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| Some((text(f, "uniqueId")?, i)))
        .collect();
    let mut by_album: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        if let Some(album) = text(f, "albumMessageId") {
            by_album.entry(album).or_default().push(i);
        }
    }
    let mut out: HashMap<i64, Vec<Att>> = HashMap::new();
    for r in interactions {
        let Some(row) = int(r, "id") else { continue };
        let mut picked: Vec<usize> = blob(r, "attachmentIds")
            .map(archived_strings)
            .unwrap_or_default()
            .iter()
            .filter_map(|id| by_id.get(id).copied())
            .collect();
        if picked.is_empty() {
            picked = text(r, "uniqueId")
                .and_then(|u| by_album.get(&u).cloned())
                .unwrap_or_default();
        }
        for (order, i) in picked.into_iter().enumerate() {
            let f = &files[i];
            out.entry(row).or_default().push(Att {
                id: int(f, "id").unwrap_or(i as i64),
                owner: 0,
                order: order as i64,
                mime: text(f, "contentType").unwrap_or_default(),
                name: text(f, "sourceFilename"),
                // `/<folder>/<name>` under `Attachments/`: relative, never leaving it.
                path: text(f, "localRelativeFilePath")
                    .map(|p| p.trim_start_matches('/').to_string())
                    .filter(|p| !p.is_empty() && !p.split('/').any(|c| c == "..")),
                thumbnail: None,
                size: int(f, "byteCount").and_then(|s| u64::try_from(s).ok()),
                duration: real(f, "cachedAudioDurationSeconds")
                    .or_else(|| real(f, "videoDuration"))
                    .map(|d| d.max(0.0) as u64),
                key: None,
            });
        }
    }
    out
}

fn attachment_of(a: Att) -> Attachment {
    Attachment {
        path: a.path,
        thumbnail: a.thumbnail,
        title: a.name,
        size: a.size,
        duration_s: a.duration,
        key: a.key,
        ..Default::default()
    }
}

/// The people of the store: UUID (or number) -> the name the owner's profile cache has.
fn names_of(db: &Database) -> (HashMap<String, String>, Option<String>) {
    let mut names: HashMap<String, String> = HashMap::new();
    let mut own = None;
    for r in super::store_rows(db, "model_OWSUserProfile", None) {
        let full = [text(&r, "profileName"), text(&r, "familyName")]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if full.is_empty() {
            continue;
        }
        if text(&r, "recipientPhoneNumber").as_deref() == Some("kLocalProfileUniqueId") {
            own = Some(full);
            continue;
        }
        for key in [text(&r, "recipientUUID"), text(&r, "recipientPhoneNumber")]
            .into_iter()
            .flatten()
        {
            names.insert(key, full.clone());
        }
    }
    (names, own)
}

/// The conversations, people and messages of `db` (`grdb/signal.sqlite`, plain).
pub fn read(db: &Database) -> Store {
    // The account, in the key-value store.
    // (The table's columns are `KEY`, `collection`, `VALUE`; a lower-case spelling is accepted too.)
    let kv_rows = super::store_rows(db, "keyvalue", None);
    let account = |key: &str| {
        kv_rows
            .iter()
            .find(|r| {
                text(r, "collection").as_deref() == Some("TSStorageUserAccountCollection")
                    && text(r, "KEY").or_else(|| text(r, "key")).as_deref() == Some(key)
            })
            .and_then(|r| {
                let value = r.get("VALUE").or_else(|| r.get("value"));
                // A value is plain text, or -- in the newer stores -- an archived string.
                archived_string(value).or_else(|| text_of(value, 256))
            })
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let phone = account("TSStorageRegisteredNumberKey");
    let aci = account("TSStorageRegisteredUUIDKey");
    let pni = account("TSAccountManager_RegisteredPNIKey");
    let (mut names, own_name) = names_of(db);
    // The phone numbers of the people the store knows by a UUID.
    let mut numbers: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "model_SignalRecipient", None) {
        if let (Some(uuid), Some(number)) =
            (text(&r, "recipientUUID"), text(&r, "recipientPhoneNumber"))
        {
            numbers.insert(uuid.clone(), number.clone());
            if let Some(n) = names.get(&uuid).cloned() {
                names.entry(number).or_insert(n);
            }
        }
    }
    if let (Some(aci), Some(n)) = (&aci, &own_name) {
        names.insert(aci.clone(), n.clone());
    }
    if let (Some(phone), Some(n)) = (&phone, &own_name) {
        names.insert(phone.clone(), n.clone());
    }
    let name_of = |id: &str| {
        names
            .get(id)
            .cloned()
            .or_else(|| numbers.get(id).cloned())
            .unwrap_or_else(|| id.to_string())
    };

    // The messages, oldest first (the rows' order is the application's own).
    let mut rows = super::store_rows(db, "model_TSInteraction", Some("id"));
    rows.sort_by_key(|r| int(r, "id").unwrap_or(0));

    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut contacts: Vec<Contact> = Vec::new();
    let mut seen_contacts: HashMap<String, ()> = HashMap::new();
    for r in super::store_rows(db, "model_TSThread", Some("id")) {
        let Some(key) = text(&r, "uniqueId") else {
            continue;
        };
        // Story threads (the private story, "My Story") carry no conversation.
        if text(&r, "name").as_deref().is_some_and(|n| n == "My Story")
            || int(&r, "recordType") == Some(72)
        {
            continue;
        }
        let group = blob(&r, "groupModel");
        let (kind, shown, members) = if let Some(g) = group {
            let members = group_members(g)
                .into_iter()
                .map(|id| Member {
                    name: Some(name_of(&id)).filter(|n| n != &id),
                    id,
                    admin: false,
                    active: true,
                })
                .collect();
            (ChatKind::Group, group_name(g), members)
        } else {
            let id = text(&r, "contactUUID").or_else(|| text(&r, "contactPhoneNumber"));
            if let Some(id) = &id {
                if seen_contacts.insert(id.clone(), ()).is_none() {
                    contacts.push(Contact {
                        id: id.clone(),
                        name: names.get(id).cloned(),
                        phone: numbers.get(id).cloned(),
                        ..Default::default()
                    });
                }
            }
            (ChatKind::Direct, id.map(|id| name_of(&id)), Vec::new())
        };
        let mut chat = Chat::new(key.clone(), kind, shown);
        chat.archived = int(&r, "isArchived").is_some_and(|a| a != 0);
        chat.hidden = int(&r, "shouldThreadBeVisible") == Some(0);
        chat.created = real(&r, "creationDate")
            .filter(|d| *d > 0.0)
            // Apple's reference date: 2001-01-01.
            .and_then(|d| when(Some(((d + 978_307_200.0) * 1000.0) as i64)));
        chat.members = members;
        by_key.insert(key, chats.len());
        chats.push(chat);
    }
    // A person met only through a recipient row.
    for r in super::store_rows(db, "model_SignalRecipient", None) {
        if let Some(id) = text(&r, "recipientUUID").or_else(|| text(&r, "recipientPhoneNumber")) {
            if seen_contacts.insert(id.clone(), ()).is_none() {
                contacts.push(Contact {
                    id: id.clone(),
                    name: names.get(&id).cloned(),
                    phone: text(&r, "recipientPhoneNumber"),
                    ..Default::default()
                });
            }
        }
    }

    // What was said of each message: reactions and earlier versions.
    let mut said: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for r in super::store_rows(db, "model_OWSReaction", None) {
        let (Some(message), Some(emoji)) = (text(&r, "uniqueMessageId"), text(&r, "emoji")) else {
            continue;
        };
        let who = text(&r, "reactorUUID")
            .or_else(|| text(&r, "reactorE164"))
            .map(|w| name_of(&w))
            .unwrap_or_default();
        said.entry(message).or_default().push((emoji, who));
    }
    let by_row: HashMap<i64, &Row> = rows
        .iter()
        .filter_map(|r| Some((int(r, "id")?, r)))
        .collect();
    let mut past: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for r in super::store_rows(db, "EditRecord", None) {
        if let (Some(latest), Some(old)) = (int(&r, "latestRevisionId"), int(&r, "pastRevisionId"))
        {
            past.entry(latest).or_default().push(old);
        }
    }
    let past_ids: std::collections::HashSet<i64> = past.values().flatten().copied().collect();

    let mut files = attachments(db, "MessageAttachmentReference");
    // The older schema (`model_TSAttachment`, 7.x on iOS 17): a message lists its attachments' ids.
    for (row, list) in legacy_attachments(db, &rows) {
        files.entry(row).or_insert(list);
    }
    // The files a message or a story really owns (a reference to a row that is gone owns none).
    let mut reached: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(chat)) = (int(r, "id"), text(r, "uniqueThreadId")) else {
            continue;
        };
        // An earlier version of an edited message is shown with it, not as a message.
        if past_ids.contains(&row) {
            continue;
        }
        let record = int(r, "recordType").unwrap_or(0);
        let (from_me, incoming) = (record == 21, record == 19);
        let sender = incoming
            .then(|| text(r, "authorUUID").or_else(|| text(r, "authorPhoneNumber")))
            .flatten();
        let sender_name = sender
            .as_deref()
            .map(name_of)
            .filter(|n| Some(n) != sender.as_ref());
        let sent = when(int(r, "timestamp"));
        let body = text_of(r.get("body"), MAX_TEXT);
        let id = text(r, "uniqueId");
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
            status: from_me.then(|| int(r, "storedMessageState")).flatten(),
            starred: false,
            event: None,
            attachment,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if !from_me && !incoming {
            // What the application says itself (a safety number changed, the disappearing
            // timer...): its code, and the custom text when it wrote one.
            let mut m = make(
                row,
                id,
                MessageKind::System,
                text(r, "customMessage").or(body.clone()),
                None,
            );
            m.event = int(r, "messageType").or(Some(record));
            messages.push(m);
            continue;
        }
        let first = messages.len();
        if int(r, "wasRemotelyDeleted").is_some_and(|d| d != 0) {
            messages.push(make(row, id, MessageKind::Deleted, None, None));
        } else {
            let list = files.remove(&row).unwrap_or_default();
            if list.is_empty() {
                let preview = blob(r, "linkPreview").and_then(link_of);
                let (kind, attachment) = match preview {
                    Some((url, title)) => (
                        MessageKind::Link,
                        Some(Attachment {
                            url,
                            title,
                            ..Default::default()
                        }),
                    ),
                    None => (MessageKind::Text, None),
                };
                messages.push(make(row, id, kind, body, attachment));
            } else {
                for (i, a) in list.into_iter().enumerate() {
                    reached.insert(a.id);
                    let (row, id) = if i == 0 {
                        (row, id.clone())
                    } else {
                        (
                            row + ((i as i64) << ATTACHMENT_ROW_SHIFT),
                            id.as_ref().map(|m| format!("{m}#{i}")),
                        )
                    };
                    let kind = kind_of(&a.mime, a.owner);
                    messages.push(make(
                        row,
                        id,
                        kind,
                        if i == 0 { body.clone() } else { None },
                        Some(attachment_of(a)),
                    ));
                }
            }
        }
        if let Some(m) = messages.get_mut(first) {
            m.quote = blob(r, "quotedMessage").and_then(|b| quote_of(b, &name_of));
            m.receipts = blob(r, "recipientAddressStates").and_then(|b| receipts_of(b, &name_of));
            m.reactions =
                m.id.as_ref()
                    .and_then(|i| said.get(i))
                    .and_then(|s| super::reactions_text(s));
            // Earlier versions, oldest first, one line each.
            if let Some(old) = past.get(&row) {
                let mut lines: Vec<String> = old
                    .iter()
                    .take(MAX_EDITS)
                    .filter_map(|p| by_row.get(p))
                    .map(|p| {
                        format!(
                            "{} UTC: {}",
                            when(int(p, "timestamp")).unwrap_or_default(),
                            text_of(p.get("body"), 4000).unwrap_or_default()
                        )
                    })
                    .collect();
                lines.sort();
                m.edits = (!lines.is_empty()).then(|| lines.join("\n"));
            }
        }
    }
    // The stories: media that no message owns -- a story has its own table and its own
    // references. Each author's stories are a conversation of the "status" kind.
    let mut story_files = attachments(db, "StoryMessageAttachmentReference");
    let mut stories = super::store_rows(db, "model_StoryMessage", Some("id"));
    stories.sort_by_key(|r| (int(r, "timestamp"), int(r, "id")));
    for r in &stories {
        let Some(story) = int(r, "id") else { continue };
        let author = text(r, "authorUuid");
        let from_me = int(r, "direction") == Some(1);
        let key = format!(
            "story:{}",
            if from_me {
                "me"
            } else {
                author.as_deref().unwrap_or("?")
            }
        );
        if !by_key.contains_key(&key) {
            let shown = if from_me {
                "My Story".to_string()
            } else {
                match author.as_deref() {
                    // The application's own account: the stories it puts in a new install.
                    Some(SYSTEM_AUTHOR) => "Signal".to_string(),
                    Some(a) => name_of(a),
                    None => "?".to_string(),
                }
            };
            by_key.insert(key.clone(), chats.len());
            chats.push(Chat::new(key.clone(), ChatKind::Status, Some(shown)));
        }
        let sent = when(int(r, "timestamp"));
        let sender = (!from_me).then(|| author.clone()).flatten();
        let sender_name = sender
            .as_deref()
            .map(name_of)
            .filter(|n| Some(n) != sender.as_ref());
        let list = story_files.remove(&story).unwrap_or_default();
        let id = text(r, "uniqueId").map(|u| format!("story:{u}"));
        let make = |row, id, kind, attachment| Message {
            chat: key.clone(),
            row,
            id,
            from_me,
            sender: sender.clone(),
            sender_name: sender_name.clone(),
            sent: sent.clone(),
            kind,
            text: None,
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
        if list.is_empty() {
            // A text story: its words are in the archived attachment, which is not read.
            messages.push(make(
                STORY_ROW_BASE + story,
                id,
                MessageKind::Other(0),
                None,
            ));
            continue;
        }
        for (i, a) in list.into_iter().enumerate() {
            reached.insert(a.id);
            let (row, id) = if i == 0 {
                (STORY_ROW_BASE + story, id.clone())
            } else {
                (
                    STORY_ROW_BASE + story + ((i as i64) << ATTACHMENT_ROW_SHIFT),
                    id.as_ref().map(|m| format!("{m}#{i}")),
                )
            };
            let kind = kind_of(&a.mime, a.owner);
            messages.push(make(row, id, kind, Some(attachment_of(a))));
        }
    }

    for m in &messages {
        if let Some(c) = by_key.get(&m.chat).map(|c| &mut chats[*c]) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }
    for r in &rows {
        if incoming_unread(r) {
            if let Some(c) = text(r, "uniqueThreadId").and_then(|t| by_key.get(&t).copied()) {
                chats[c].unread += 1;
            }
        }
    }

    let mut facts = Vec::new();
    for (key, value) in [
        ("phone", phone.clone()),
        ("serviceId", aci.clone()),
        ("pni", pni),
    ] {
        if let Some(value) = value {
            facts.push(Fact {
                key: key.into(),
                value,
            });
        }
    }
    // The media balance: the files the store names, and those no message or story owns.
    let total = super::store_rows(db, "Attachment", None).len()
        + super::store_rows(db, "model_TSAttachment", None).len();
    if total > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!(
                "{} of {total} linked to a message or a story",
                reached.len()
            ),
        });
    }
    if let Some(d) = account("TSAccountManager_DeviceId") {
        facts.push(Fact {
            key: "device".into(),
            value: d,
        });
    }
    Store {
        account: Account {
            app: APP,
            id: aci.or(phone),
            name: own_name,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

fn incoming_unread(r: &Row) -> bool {
    int(r, "recordType") == Some(19) && int(r, "read") == Some(0)
}

#[cfg(test)]
mod tests;
