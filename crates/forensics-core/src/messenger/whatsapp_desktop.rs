//! WhatsApp Desktop for Windows, the WebView2 build (since December 2025):
//! the package `5319275A.WhatsAppDesktop_cv1g1gvanyjgm` keeps its stores in
//! `LocalState` -- `session.db` and, in `sessions/<SHA-1 of a client key>/`,
//! `nativeSettings.db`, `genericStorage.db`, `contacts.db`... -- all encrypted
//! page by page ([`crate::sqlite::cipher::Cipher::open_ofb`]).
//!
//! The chain of keys, from the machine's TPM down to the messages, is the one
//! ZAPiXDESK (a public PowerShell tool, read and not run) describes, rebuilt
//! here from the image alone and checked against a real one:
//!
//! 1. `session.db` is opened with the first 32 bytes of what DPAPI-NG gives
//!    for `LOCAL=user` protecting a constant: the head of its ASN.1 envelope,
//!    which does not depend on the user (lengths only), so it is a constant
//!    too ([`SESSION_KEY`]);
//! 2. its `session_accounts` rows (or, a later build, its `settings` values)
//!    hold the *client keys* (48 bytes); a session folder is named by the
//!    SHA-1 of one;
//! 3. the *OfflineDeviceUniqueID* (ODUID) of the machine: Windows computes it
//!    (`clipc.dll`'s `GetOfflineDeviceUniqueID`) with the salt `cv1g1gv`
//!    (UTF-16LE, the publisher's id) as `SHA-256(salt || modulus of the TPM's
//!    endorsement key)` -- the RSA modulus is in the `SYSTEM` hive
//!    (`Services\TPM\WMI\Endorsement\EkPub`, a `BCRYPT_RSAKEY_BLOB`) -- or, on
//!    a machine with no TPM, `SHA-256(salt || RandomSeed)` of
//!    `Services\TPM\ODUID`. Both forms were reproduced against the functions
//!    of a live machine;
//! 4. the key of `nativeSettings.db` is `AES-256-CBC(PBKDF2(clientKey, ODUID),
//!    IV = PBKDF2(that key, ODUID))` of a second constant ([`STATIC_BYTES`]),
//!    PBKDF2-HMAC-SHA-256 with 10 000 rounds;
//! 5. `nativeSettings.db` holds the keys of the others.

use std::sync::Arc;

use std::collections::{BTreeMap, HashMap};

use aes::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::{
    Account, Chat, ChatKind, Contact, Fact, Message, MessageKind, PictureOwner, PictureSource,
    ProfilePicture, Store,
};
use crate::datasource::DataSource;
use crate::indexeddb::IndexedDb;
use crate::registry::Hive;
use crate::sqlite::cipher::{Cipher, CipherError};
use crate::sqlite::rows::{blob, int, table_rows, table_rows_up_to, text};
use crate::sqlite::Database;

pub mod media;
mod web;

pub const APP: &str = super::whatsapp::APP;

/// Messages read of the index at most.
const MAX_MESSAGES: usize = 3_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// The package's folder name in `AppData/Local/Packages`.
pub const PACKAGE: &str = "5319275A.WhatsAppDesktop_cv1g1gvanyjgm";

/// The first 32 bytes of the DPAPI-NG envelope (`LOCAL=user`) of
/// [`STATIC_BYTES`]: `session.db`'s key.
pub const SESSION_KEY: [u8; 32] = [
    0x30, 0x82, 0x01, 0xe3, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0xa0,
    0x82, 0x01, 0xd4, 0x30, 0x82, 0x01, 0xd0, 0x02, 0x01, 0x02, 0x31, 0x82, 0x01, 0x7a, 0xa2, 0x82,
];

/// The bytes the application protects with DPAPI-NG and encrypts with the
/// derived key to make the key of `nativeSettings.db`.
pub const STATIC_BYTES: [u8; 16] = [
    0x23, 0xa7, 0xf1, 0x9c, 0x11, 0xe5, 0xbd, 0x78, 0x42, 0x35, 0xc9, 0x6f, 0x85, 0xd2, 0x49, 0x13,
];

/// `cv1g1gv`, the publisher's id, UTF-16LE: the salt of the ODUID.
const ODUID_SALT: [u8; 14] = [
    0x63, 0, 0x76, 0, 0x31, 0, 0x67, 0, 0x31, 0, 0x67, 0, 0x76, 0,
];

const PBKDF2_ROUNDS: u32 = 10_000;

/// The ODUID of a machine whose endorsement key is `ek_pub`, the `EkPub` value
/// of the `SYSTEM` hive (a `BCRYPT_RSAKEY_BLOB`: `RSA1`, bit length, the
/// lengths of the exponent, modulus and primes, the exponent, the modulus).
pub fn oduid_from_ek(ek_pub: &[u8]) -> Option<[u8; 32]> {
    if ek_pub.get(..4)? != b"RSA1" {
        return None;
    }
    let le = |o: usize| Some(u32::from_le_bytes(ek_pub.get(o..o + 4)?.try_into().ok()?) as usize);
    let (exponent, modulus) = (le(8)?, le(12)?);
    let start = 24usize.checked_add(exponent)?;
    let modulus = ek_pub
        .get(start..start.checked_add(modulus)?)
        .filter(|m| !m.is_empty() && exponent > 0)?;
    Some(
        Sha256::new()
            .chain_update(ODUID_SALT)
            .chain_update(modulus)
            .finalize()
            .into(),
    )
}

/// The ODUID of a machine with no TPM: `Services\TPM\ODUID`'s `RandomSeed`.
pub fn oduid_from_seed(seed: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(ODUID_SALT)
        .chain_update(seed)
        .finalize()
        .into()
}

fn pbkdf2(password: &[u8], salt: &[u8], out: &mut [u8]) {
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, PBKDF2_ROUNDS, out);
}

/// The key of `nativeSettings.db` for a client key and the machine's ODUID.
pub fn native_settings_key(client_key: &[u8], oduid: &[u8; 32]) -> [u8; 32] {
    let mut aux = [0u8; 32];
    pbkdf2(client_key, oduid, &mut aux);
    let mut iv = [0u8; 16];
    pbkdf2(&aux, oduid, &mut iv);
    let mut buf = [0u8; 32];
    buf[..16].copy_from_slice(&STATIC_BYTES);
    let sealed = cbc::Encryptor::<aes::Aes256>::new(&aux.into(), &iv.into())
        .encrypt_padded::<Pkcs7>(&mut buf, 16)
        .expect("two blocks hold sixteen bytes and their padding");
    let mut key = [0u8; 32];
    key.copy_from_slice(sealed);
    key
}

/// The database in `db` (and its `-wal`) as plain SQLite, opened with `key`.
pub fn open(
    db: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    key: &[u8],
) -> Result<Database, CipherError> {
    let cipher = Cipher::open_ofb(db.as_ref(), key)?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(db), wal).map_err(|_| CipherError::WrongKey)
}

/// Why a store did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locked {
    /// `session.db` is missing, or holds no client key for this folder.
    NoSession,
    /// The machine's ODUID cannot be rebuilt: no `SYSTEM` hive, or neither the
    /// endorsement key nor the random seed in it.
    NoOduid,
    /// A key was found; it does not open the store.
    WrongKey,
}

impl Locked {
    /// The word the case stores (the interface has the sentence).
    pub fn code(&self) -> &'static str {
        match self {
            Locked::NoSession => "noSession",
            Locked::NoOduid => "noOduid",
            Locked::WrongKey => "wrongKey",
        }
    }
}

/// What a store that did not open gives: its account, saying why.
pub fn locked(why: Locked) -> Store {
    Store {
        account: Account {
            app: APP,
            facts: vec![
                Fact {
                    key: "platform".into(),
                    value: "windowsDesktop".into(),
                },
                Fact {
                    key: "locked".into(),
                    value: why.code().into(),
                },
            ],
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Whether `path` is the message index of a WhatsApp Desktop session
/// (`…/<package>/LocalState/sessions/<folder>/genericStorage.db`).
pub fn is_chat_index(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/genericstorage.db")
        && lower.contains(&format!("/{}/localstate/sessions/", PACKAGE.to_lowercase()))
}

/// The session folder (`…/LocalState/sessions/<SHA-1>`) a store of it is in.
pub fn session_folder(path: &str) -> Option<&str> {
    path.rsplit_once(['/', '\\']).map(|(dir, _)| dir)
}

/// `LocalState` and the session folder's name, from the session folder.
fn split_session(folder: &str) -> Option<(&str, &str)> {
    let (sessions, name) = folder.rsplit_once(['/', '\\'])?;
    let (local_state, _) = sessions.rsplit_once(['/', '\\'])?;
    Some((local_state, name))
}

/// The `LocalState` folder and the session's name, from the index's path.
pub fn local_state_of(path: &str) -> Option<(&str, &str)> {
    split_session(session_folder(path)?)
}

/// The package's folder (`…/Packages/<package>`): what a message's file path
/// is relative to.
pub fn package_of(path: &str) -> Option<&str> {
    local_state_of(path)?
        .0
        .rsplit_once(['/', '\\'])
        .map(|(p, _)| p)
}

/// Where the application's media cache is, under the package's folder.
pub const MEDIA_CACHE: &str = "LocalCache/EBWebView/Default/Service Worker/CacheStorage";

/// The ODUID of the machine the `SYSTEM` hive is of: from the TPM's
/// endorsement key (`Services\TPM\WMI\Endorsement\EkPub`), else the random
/// seed a machine with no TPM keeps (`Services\TPM\ODUID\RandomSeed`).
pub fn oduid_from_hive(hive: &Hive) -> Option<[u8; 32]> {
    let current = hive
        .key("Select")
        .and_then(|k| hive.value(&k, "Current"))
        .and_then(|v| v.as_u32())
        .filter(|n| (1..1000).contains(n))
        .unwrap_or(1);
    let services = format!("ControlSet{current:03}\\Services\\TPM");
    let value = |key: &str, name: &str| {
        let k = hive.key(&format!("{services}\\{key}"))?;
        Some(hive.value(&k, name)?.data)
    };
    value("WMI\\Endorsement", "EkPub")
        .and_then(|ek| oduid_from_ek(&ek))
        .or_else(|| value("ODUID", "RandomSeed").map(|seed| oduid_from_seed(&seed)))
}

/// The SHA-1 of a client key as a session folder is named (upper case).
fn folder_name(client_key: &[u8]) -> String {
    Sha1::digest(client_key)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// A Unix time in seconds as a UTC time.
fn when(seconds: Option<i64>) -> Option<String> {
    crate::dates::text(seconds.filter(|t| *t > 0)?)
}

fn chat_kind(key: &str) -> ChatKind {
    if key == "status@broadcast" {
        ChatKind::Status
    } else if key.ends_with("@g.us") {
        ChatKind::Group
    } else if key.ends_with("@broadcast") {
        ChatKind::Broadcast
    } else {
        ChatKind::Direct
    }
}

/// Reads the session `folder` (the name of its directory under
/// `LocalState/sessions`). `open` gives a file of `LocalState` by its path
/// there (`session.db`, `sessions/<folder>/nativeSettings.db`...); `oduid` is
/// the machine's ([`oduid_from_hive`]); `web` is the IndexedDB of the web
/// client ([`web`]), when the package has one.
///
/// Two sources, each of which can be missing: the encrypted **message index**
/// (`genericStorage.db`: for each message its id, conversation, time and text,
/// to search them) with the address book (`contacts.db`), and the web client's
/// IndexedDB, which has the groups (subject, members), the conversations and
/// who sent each message, its kind and the description of its file -- but not
/// its text. Together they make the conversation; when the index does not
/// open, the store is the web client's alone, and says why in its account.
pub fn read(inputs: &Inputs, folder: &str) -> Store {
    let stores = open_stores(inputs.open, folder, inputs.oduid);
    let web = inputs.web.map(web::read);
    match (stores, web) {
        (Err(why), None) => locked(why),
        (stores, web) => assemble(stores, web, inputs),
    }
}

/// What the reader is given of the package.
pub struct Inputs<'a> {
    /// A file of `LocalState` by its path there.
    pub open: &'a dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
    /// The machine's ODUID ([`oduid_from_hive`]).
    pub oduid: Option<[u8; 32]>,
    /// The web client's IndexedDB.
    pub web: Option<&'a IndexedDb>,
    /// The files of its media cache, by the id the application gives them (the
    /// SHA-256 of the media, base64) -> their path under the package's folder.
    pub media: &'a HashMap<String, String>,
    /// The files the user saved from the application (`transfers/`, named
    /// `WhatsApp Video <date> at <time>.mp4`): their path under the package's
    /// folder and their size.
    pub saved: &'a [(String, u64)],
    /// The encrypted media of the web view's HTTP cache, by the path of their
    /// address ([`media::path_of`]).
    pub downloaded: &'a HashMap<String, Downloaded>,
}

/// An encrypted media (`.enc`) the web view's HTTP cache (`LocalCache/
/// EBWebView/Default/Cache/Cache_Data`) kept the response of.
#[derive(Debug, Clone, PartialEq)]
pub enum Downloaded {
    /// A file of its own (`f_<n>`), by its path under the package's folder,
    /// and its size (a download cut short is smaller than the media sealed).
    File(String, u64),
    /// A body in one of the cache's block files: the file's path under the
    /// package's folder, where the body starts in it, and its bytes.
    Block {
        file: String,
        start: u64,
        bytes: Vec<u8>,
    },
}

/// Where the web view's HTTP cache is, under the package's folder.
pub const HTTP_CACHE: &str = "LocalCache/EBWebView/Default/Cache/Cache_Data";

/// The encrypted media of the web view's HTTP cache, by the path of their
/// address: `entries` are its responses (`data_1`), `files` the names of the
/// files of its folder, `open` gives one of them (a block file, `data_<n>`).
/// A response in use is preferred to one evicted or doomed.
pub fn downloaded(
    entries: &[crate::blockfile_cache::Entry],
    files: &std::collections::HashSet<String>,
    open: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
) -> HashMap<String, Downloaded> {
    use crate::blockfile_cache::{block_range, Body};
    let mut blocks: HashMap<u32, Option<Arc<dyn DataSource>>> = HashMap::new();
    let mut out: HashMap<String, (u32, Downloaded)> = HashMap::new();
    for e in entries {
        let Some(path) = media::path_of(&e.key).filter(|p| p.ends_with(".enc")) else {
            continue;
        };
        // An answer refusing the download (`410 Gone`, `403`: the server let
        // the media go) has a few bytes of text for body, no media.
        if e.body_size < (16 + media::MAC_LEN) as u64 {
            continue;
        }
        if out.get(path).is_some_and(|(state, _)| *state <= e.state) {
            continue;
        }
        let found = match e.body {
            Body::External(_) => e
                .file_name()
                .filter(|n| files.contains(n))
                .map(|n| Downloaded::File(format!("{HTTP_CACHE}/{n}"), e.body_size)),
            Body::Blocks(addr) => block_range(addr, e.body_size).and_then(|(file, range)| {
                let src = blocks
                    .entry(file)
                    .or_insert_with(|| open(&format!("data_{file}")))
                    .as_ref()?;
                let bytes = src.read_range(range.clone()).ok()?;
                (bytes.len() as u64 == range.end - range.start).then(|| Downloaded::Block {
                    file: format!("{HTTP_CACHE}/data_{file}"),
                    start: range.start,
                    bytes,
                })
            }),
            Body::None => None,
        };
        if let Some(found) = found {
            out.insert(path.to_string(), (e.state, found));
        }
    }
    out.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

/// The search index's text of a media message: the file's name (twice for a
/// document, the second its caption by default), the caption, then the
/// miniature as base64 (a JPEG or PNG). The words without the miniature and
/// without the file's name (`title`), and the miniature.
fn split_index_text(text: &str, title: Option<&str>) -> (Option<String>, Option<Vec<u8>>) {
    use base64::Engine;
    let (rest, last) = text.rsplit_once(' ').unwrap_or(("", text));
    let picture = (last.len() >= 100)
        .then(|| base64::engine::general_purpose::STANDARD.decode(last).ok())
        .flatten()
        .filter(|b| b.starts_with(&[0xff, 0xd8, 0xff]) || b.starts_with(b"\x89PNG"));
    let words = match &picture {
        Some(_) => rest,
        None => text,
    };
    let words = match title.filter(|t| !t.is_empty()) {
        Some(t) => words.replace(t, ""),
        None => words.to_string(),
    };
    let words = words.trim();
    ((!words.is_empty()).then(|| words.to_string()), picture)
}

/// The keys of the message's file, when the web view's cache holds it
/// encrypted: its file (`f_<n>`, the keys as `att_key` says them), or the
/// block file holding it (`att_key` says where, its digest and keys) -- a body
/// that its keys open, else none.
fn link_downloaded(m: &mut Message, media_key: &[u8], downloaded: &HashMap<String, Downloaded>) {
    use base64::Engine;
    let kind = m.kind;
    let Some(a) = m.attachment.as_mut().filter(|a| a.path.is_none()) else {
        return;
    };
    let (Some(found), Some(keys)) = (
        a.url
            .as_deref()
            .and_then(media::path_of)
            .and_then(|p| downloaded.get(p)),
        media::keys(media_key, &kind),
    ) else {
        return;
    };
    match found {
        Downloaded::File(path, len) => {
            // The whole media sealed: its size padded to the next block, the MAC.
            let sealed = a.size.map(|s| (s / 16 + 1) * 16 + media::MAC_LEN as u64);
            if sealed != Some(*len) {
                return;
            }
            a.path = Some(path.clone());
            a.key = Some(base64::engine::general_purpose::STANDARD.encode(keys));
        }
        Downloaded::Block { file, start, bytes } => {
            if media::authentic(bytes, &keys) {
                let digest: [u8; 32] = Sha256::digest(bytes).into();
                a.path = Some(file.clone());
                a.key = Some(crate::crypto::attachment_keys::block_key(
                    *start,
                    bytes.len() as u64,
                    &digest,
                    Some(&keys),
                ));
            }
        }
    }
}

/// The id of a media-cache entry (`Service Worker/CacheStorage/…/<hash>_0`):
/// the SHA-256 of its media, base64, from the entry's key.
pub fn media_id(src: &dyn DataSource) -> Option<String> {
    crate::simple_cache::whatsapp_media_id(&crate::simple_cache::parse(src)?.key)
}

/// The message index and the address book, opened.
struct Stores {
    index: Database,
    book: Option<Database>,
}

/// The client key of the session `folder` in `session.db`: a
/// `session_accounts.clientKey`, or (the build of April 2026) a value of
/// `settings` -- the one whose SHA-1 names the folder.
fn client_key(session: &Database, folder: &str) -> Option<Vec<u8>> {
    let accounts = table_rows(session, "session_accounts");
    let settings = table_rows(session, "settings");
    accounts
        .iter()
        .filter_map(|r| blob(r, "clientKey"))
        .chain(settings.iter().filter_map(|r| blob(r, "value")))
        .find(|k| folder_name(k).eq_ignore_ascii_case(folder))
        .map(<[u8]>::to_vec)
}

fn open_stores(
    open: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
    folder: &str,
    oduid: Option<[u8; 32]>,
) -> Result<Stores, Locked> {
    let session = {
        let main = open("session.db").ok_or(Locked::NoSession)?;
        let wal = open("session.db-wal");
        self::open(main, wal.as_deref(), &SESSION_KEY).map_err(|_| Locked::WrongKey)?
    };
    let client_key = client_key(&session, folder).ok_or(Locked::NoSession)?;
    let oduid = oduid.ok_or(Locked::NoOduid)?;
    let in_folder = |name: &str| format!("sessions/{folder}/{name}");
    let settings = {
        let main = open(&in_folder("nativeSettings.db")).ok_or(Locked::NoSession)?;
        let wal = open(&in_folder("nativeSettings.db-wal"));
        self::open(
            main,
            wal.as_deref(),
            &native_settings_key(&client_key, &oduid),
        )
        .map_err(|_| Locked::WrongKey)?
    };
    let keys: HashMap<i64, Vec<u8>> = table_rows(&settings, "settings")
        .iter()
        .filter_map(|r| Some((int(r, "key")?, blob(r, "value")?.to_vec())))
        .collect();
    let named = |name: &str, kind: i64| -> Result<Database, Locked> {
        let key = keys.get(&kind).ok_or(Locked::WrongKey)?;
        let main = open(&in_folder(&format!("{name}.db"))).ok_or(Locked::NoSession)?;
        let wal = open(&in_folder(&format!("{name}.db-wal")));
        self::open(main, wal.as_deref(), key).map_err(|_| Locked::WrongKey)
    };
    Ok(Stores {
        index: named("genericStorage", 1)?,
        book: named("contacts", 2).ok(),
    })
}

/// The files the user saved from the application, linked to the message they
/// are the file of: the file has exactly the size the message gives, and no
/// other message of the store without a file does, nor does another file
/// (a size is the file's own: the application saves it as it is).
fn link_saved_files(messages: &mut [Message], saved: &[(String, u64)]) {
    // Every message with a file of that size counts, the ones that have their
    // file already too: the saved file may be theirs.
    let mut wanting: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, m) in messages.iter().enumerate() {
        if let Some(size) = m.attachment.as_ref().and_then(|a| a.size) {
            wanting.entry(size).or_default().push(i);
        }
    }
    let mut files: HashMap<u64, Vec<&str>> = HashMap::new();
    for (path, size) in saved {
        files.entry(*size).or_default().push(path);
    }
    for (size, paths) in files {
        if let ([path], Some([message])) = (paths.as_slice(), wanting.get(&size).map(Vec::as_slice))
        {
            if let Some(a) = messages[*message]
                .attachment
                .as_mut()
                .filter(|a| a.path.is_none())
            {
                a.path = Some((*path).to_string());
            }
        }
    }
}

/// One message of the index.
struct Indexed {
    row: i64,
    id: Option<String>,
    chat: String,
    sent: Option<String>,
    text: Option<String>,
}

fn indexed(db: &Database) -> Vec<Indexed> {
    table_rows_up_to(db, "message", Some("rowid"), MAX_MESSAGES)
        .into_iter()
        .filter_map(|r| {
            let id = text(&r, "id");
            // The `id` is the message's row in the web client's store; the
            // index's own rowid is only a counter.
            let row = id
                .as_deref()
                .and_then(|i| i.trim().parse::<i64>().ok())
                .or_else(|| int(&r, "rowid"))?;
            Some(Indexed {
                row,
                id,
                chat: text(&r, "chatId")?,
                sent: text(&r, "timestamp")
                    .and_then(|t| t.trim().parse::<i64>().ok())
                    .and_then(|t| when(Some(t))),
                text: crate::sqlite::rows::text_of(r.get("text"), MAX_TEXT)
                    .filter(|t| !t.is_empty()),
            })
        })
        .collect()
}

fn assemble(stores: Result<Stores, Locked>, web: Option<web::Web>, inputs: &Inputs) -> Store {
    let (media, saved) = (inputs.media, inputs.saved);
    let (index, book, why) = match stores {
        Ok(s) => (indexed(&s.index), s.book, None),
        Err(why) => (Vec::new(), None, Some(why)),
    };
    let book_contacts = book.as_ref().map(contacts_of).unwrap_or_default();

    // The messages: the web client's (who, when, what kind), each with the
    // text the index has for it; the index's own where the client has none.
    let mut messages = Vec::new();
    let mut text_of: HashMap<i64, &Indexed> = index.iter().map(|i| (i.row, i)).collect();
    if let Some(web) = &web {
        for m in &web.messages {
            let mut m = m.clone();
            if let Some(i) = text_of.remove(&m.row) {
                if let (None, Some(t)) = (&m.text, &i.text) {
                    let title = m.attachment.as_ref().and_then(|a| a.title.clone());
                    let (words, picture) = split_index_text(t, title.as_deref());
                    m.text = words;
                    if let (Some(a), Some(p)) = (m.attachment.as_mut(), picture) {
                        a.thumbnail_data = Some(Arc::from(p));
                    }
                }
            }
            // The file, when the media cache holds it: found by the hash of
            // its content (the message's, or of its encrypted form).
            if let (Some(a), Some(hashes)) = (m.attachment.as_mut(), web.hashes.get(&m.row)) {
                if let Some(path) = hashes.iter().find_map(|h| media.get(h)) {
                    a.path = Some(path.clone());
                    a.key = Some(crate::crypto::attachment_keys::IN_CACHE.into());
                }
            }
            if let Some(key) = web.media_keys.get(&m.row) {
                link_downloaded(&mut m, key, inputs.downloaded);
            }
            messages.push(m);
        }
    }
    link_saved_files(&mut messages, saved);

    // The edits: a line on the message each changes (the new text when the
    // index has it, else only that it was edited -- the client keeps it encrypted).
    if let Some(web) = &web {
        let mut edits: Vec<&web::Edit> = web.edits.iter().collect();
        edits.sort_by(|a, b| a.sent.cmp(&b.sent));
        let mut orphans: Vec<Message> = Vec::new();
        // The messages the edits change, found in one pass over the messages.
        let wanted: std::collections::HashSet<(&str, &str, bool)> = edits
            .iter()
            .map(|e| (e.chat.as_str(), e.target.as_str(), e.target_from_me))
            .collect();
        let mut by_key: HashMap<(String, String, bool), usize> = HashMap::new();
        for (i, m) in messages.iter().enumerate() {
            if let Some(id) = m.id.as_deref() {
                if wanted.contains(&(m.chat.as_str(), id, m.from_me)) {
                    by_key
                        .entry((m.chat.clone(), id.to_string(), m.from_me))
                        .or_insert(i);
                }
            }
        }
        for e in edits {
            let said = text_of.remove(&e.row).and_then(|i| i.text.clone());
            let line = format!(
                "{} UTC: {}",
                e.sent.as_deref().unwrap_or("?"),
                said.as_deref()
                    .unwrap_or("edited (the new text is encrypted)")
            );
            let target = by_key
                .get(&(e.chat.clone(), e.target.clone(), e.target_from_me))
                .copied()
                .map(|i| &mut messages[i]);
            match target {
                Some(m) => {
                    m.edits = Some(match m.edits.take() {
                        Some(before) => format!("{before}\n{line}"),
                        None => line,
                    });
                }
                // The message it changes is not in the store (deleted since):
                // the edit stays, as the line it is.
                None => orphans.push(Message {
                    chat: e.chat.clone(),
                    row: e.row,
                    id: None,
                    from_me: e.from_me,
                    sender: None,
                    sender_name: None,
                    sent: e.sent.clone(),
                    kind: MessageKind::System,
                    text: Some(said.unwrap_or_else(|| {
                        "message_edit: the message it changes is not in the store, \
                         the new text is encrypted"
                            .into()
                    })),
                    status: None,
                    starred: false,
                    event: None,
                    attachment: None,
                    quote: None,
                    reactions: None,
                    edits: None,
                    receipts: None,
                    forwarded: None,
                }),
            }
        }
        messages.extend(orphans);
    }
    // What is left of the index (everything, without the web client).
    let mut left: Vec<&Indexed> = text_of.into_values().collect();
    left.sort_by_key(|i| i.row);
    for i in left {
        // A media message: its miniature apart from its words.
        let (text, picture) = match &i.text {
            Some(t) => split_index_text(t, None),
            None => (None, None),
        };
        messages.push(Message {
            chat: i.chat.clone(),
            row: i.row,
            id: i.id.clone(),
            from_me: false,
            sender: None,
            sender_name: None,
            sent: i.sent.clone(),
            kind: if text.is_some() {
                MessageKind::Text
            } else {
                MessageKind::Other(0)
            },
            text,
            status: None,
            starred: false,
            event: None,
            attachment: picture.map(|p| super::Attachment {
                thumbnail_data: Some(Arc::from(p)),
                ..Default::default()
            }),
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }

    // The replies: what each answers, now that the messages have their texts.
    if let Some(web) = &web {
        let mut by_id: HashMap<(String, String), usize> = HashMap::new();
        for (i, m) in messages.iter().enumerate() {
            if let Some(id) = &m.id {
                by_id.entry((m.chat.clone(), id.clone())).or_insert(i);
            }
        }
        let by_row: HashMap<i64, usize> = messages
            .iter()
            .enumerate()
            .map(|(i, m)| (m.row, i))
            .collect();
        for r in &web.replies {
            let (Some(&from), Some(&to)) = (
                by_row.get(&r.row),
                by_id.get(&(r.chat.clone(), r.target.clone())),
            ) else {
                continue;
            };
            let target = &messages[to];
            let line = crate::messenger::quote_line(
                crate::messenger::author_label(target, web.me.as_deref()),
                Some(crate::messenger::words_of(target)),
            );
            messages[from].quote = line;
        }
    }

    // The address book: the web client's, completed by the store's.
    let mut contacts = web.as_ref().map(web::Web::contacts).unwrap_or_default();
    for extra in book_contacts {
        let found = contacts.iter_mut().find(|c| {
            c.id == extra.id
                || (extra.lid.is_some() && c.lid == extra.lid)
                || (extra.phone.is_some() && c.phone == extra.phone)
        });
        match found {
            Some(c) => {
                c.name = c.name.clone().or(extra.name);
                c.push_name = c.push_name.clone().or(extra.push_name);
                c.about = extra.about;
                c.about_date = extra.about_date;
                c.address_book |= extra.address_book;
            }
            None => contacts.push(extra),
        }
    }
    let pictures = book
        .as_ref()
        .map(|b| profile_pictures(b, &contacts))
        .unwrap_or_default();
    let name_of = |jid: &str| -> Option<String> {
        contacts
            .iter()
            .find(|c| c.id == jid || c.lid.as_deref() == Some(jid))
            .and_then(|c| c.name.clone().or_else(|| c.push_name.clone()))
    };

    // The conversations: every one a message is in, and the web client's.
    let mut keys: BTreeMap<String, Option<String>> = BTreeMap::new();
    for m in &messages {
        let last = keys.entry(m.chat.clone()).or_default();
        if m.sent > *last {
            *last = m.sent.clone();
        }
    }
    if let Some(web) = &web {
        for id in web.groups.keys().chain(web.chats.iter().map(|c| &c.id)) {
            keys.entry(id.clone()).or_default();
        }
    }
    let chats = keys
        .into_iter()
        .map(|(key, last)| {
            let mut chat = match &web {
                Some(web) => web.chat(&key),
                None => {
                    let kind = chat_kind(&key);
                    let name = (kind == ChatKind::Direct).then(|| name_of(&key)).flatten();
                    Chat::new(key, kind, name)
                }
            };
            if chat.last_message < last {
                chat.last_message = last;
            }
            chat
        })
        .collect();

    // The account.
    let mut facts = vec![Fact {
        key: "platform".into(),
        value: "windowsDesktop".into(),
    }];
    let own = web.as_ref().map(|w| w.own.clone()).unwrap_or_default();
    let jid = own.iter().find(|j| j.ends_with("@c.us")).cloned();
    if let Some(jid) = &jid {
        facts.push(Fact {
            key: "jid".into(),
            value: jid.clone(),
        });
        if let Some((number, _)) = jid.split_once('@') {
            facts.push(Fact {
                key: "phone".into(),
                value: format!("+{number}"),
            });
        }
    }
    if let Some(lid) = own.iter().find(|j| j.ends_with("@lid")) {
        facts.push(Fact {
            key: "lid".into(),
            value: lid.clone(),
        });
    }
    if let Some(why) = why {
        facts.push(Fact {
            key: "textsLocked".into(),
            value: why.code().into(),
        });
    }
    let name = own.iter().find_map(|j| name_of(j));
    Store {
        account: Account {
            app: APP,
            id: jid,
            name,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

/// The profile pictures of `contacts.db`'s `ChatPictures` (by JID: the picture
/// itself, else its miniature, in the row): a group's, or a person's -- kept
/// under each identifier the person has (their number's, their LID).
fn profile_pictures(db: &Database, contacts: &[Contact]) -> Vec<ProfilePicture> {
    /// A blob no bigger than this is a picture.
    const MAX_BYTES: usize = 8 << 20;
    let mut out = Vec::new();
    for r in table_rows(db, "ChatPictures") {
        let Some(jid) = text(&r, "Jid") else {
            continue;
        };
        let bytes = ["PictureData", "ThumbnailData"]
            .iter()
            .filter_map(|c| blob(&r, c))
            .find(|b| !b.is_empty() && b.len() <= MAX_BYTES);
        let Some(bytes) = bytes else {
            continue;
        };
        let source = PictureSource::Bytes(bytes.into());
        if jid.ends_with("@g.us") {
            out.push(ProfilePicture {
                owner: PictureOwner::Chat,
                key: jid,
                source,
            });
            continue;
        }
        let mut keys = vec![jid.clone()];
        if let Some(c) = contacts
            .iter()
            .find(|c| c.id == jid || c.lid.as_deref() == Some(jid.as_str()))
        {
            keys.extend([Some(c.id.clone()), c.lid.clone()].into_iter().flatten());
        }
        keys.sort();
        keys.dedup();
        out.extend(keys.into_iter().map(|key| ProfilePicture {
            owner: PictureOwner::Contact,
            key,
            source: source.clone(),
        }));
    }
    out
}

/// The address book (`contacts.db`, `UserStatuses`): a person by their phone
/// number's identifier when they have one, else by the account-hiding one.
fn contacts_of(db: &Database) -> Vec<Contact> {
    table_rows(db, "UserStatuses")
        .iter()
        .filter_map(|r| {
            let jid = text(r, "Jid");
            let lid = text(r, "DbLid");
            let id = jid.clone().or_else(|| lid.clone())?;
            let phone = jid
                .as_deref()
                .and_then(|j| j.strip_suffix("@s.whatsapp.net"))
                .map(|n| format!("+{n}"));
            let nonempty = |c: &str| text(r, c).filter(|t| !t.trim().is_empty());
            Some(Contact {
                id,
                name: nonempty("ContactName").or_else(|| nonempty("FirstName")),
                push_name: nonempty("PushName").or_else(|| nonempty("DisplayNameFromServer")),
                phone,
                phone_label: None,
                lid,
                about: nonempty("Status"),
                about_date: when(int(r, "DateTimeSet")),
                address_book: int(r, "IsInDeviceContactList") == Some(1),
                chats: 0,
                last_seen: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
