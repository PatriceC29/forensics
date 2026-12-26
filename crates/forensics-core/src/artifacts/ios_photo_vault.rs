//! Private Photo Vault for iOS (`com.enchantedcloud.photovault`): the albums, pictures and intruder
//! records of `Library/PPV.ecd`, **opened with the vault's key from the phone's keychain**. Read from the
//! application's code (`EncryptedCoreDataContainer`, `KeyProvider`, `LSLCrypt`) and checked on a real
//! extraction.
//!
//! - The keychain (access group `…com.enchantedcloud.photovault`) keeps, under a service named after the
//!   installation (`ppv_keychainID` of `Library/ppv_defaults.plist`; an earlier installation's items
//!   stay), `ppv_dateHash` -- **the vault's AES-256 key** --, `ppv_timestampHash` (its HMAC key) and
//!   `ppv_uuidHash1`, **the PIN in the clear**.
//! - `PPV.ecd` is SQLCipher 4 with its defaults (PBKDF2-HMAC-SHA-512, 256 000 rounds, 4 096-byte pages)
//!   whose passphrase is the key read as ASCII text and written back in UTF-8 (`[[NSString alloc]
//!   initWithData:key encoding:NSASCIIStringEncoding]`, each byte one character, up to a zero byte).
//!   Tables `ecdPersistentAlbum` (`title`, `password` -- an album's own code, in the clear --,
//!   `albumType`, `isDecoy`), `ecdPersistentMediaItem` (`syncId`, `albumSyncId`, `fileType`, `largeFileExt`,
//!   `encryptionKey` -- **the item's own key**, base64 --, dates in seconds since 1970 UTC) and
//!   `ecdPersistentTresspassRecord` (a wrong PIN's picture and place).
//! - A picture is `Library/PPV_Pics/<syncId>.<ext>`, its thumbnail `<syncId>_th.jpg`: `IV (16) |
//!   AES-256-CBC` (PKCS#7) under the item's key -- what `filesystem::embedded` opens once the case holds
//!   the key (`case::messenger::publish_attachment_keys`), as it does Threema's files.
//!
//! Without the keychain the rows say the vault is locked; a decoy vault (a second PIN) is marked.

use std::collections::HashMap;
use std::sync::Arc;

use super::ios_proton::{keychain_paths, whole};
use super::{put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::DataSource;
use crate::messenger::ios_keychain::{generic_items, Generic};
use crate::sqlite::cipher::Cipher;
use crate::sqlite::rows::{int, real, table_rows_up_to, text};
use crate::sqlite::Database;

pub const KIND: &str = "ios.photo_vault";
/// The keychain's access group (its end).
const GROUP: &str = "com.enchantedcloud.photovault";
const KEY_ACCOUNT: &str = "ppv_dateHash";
const PIN_ACCOUNT: &str = "ppv_uuidHash1";
/// SQLCipher 4's defaults.
const ROUNDS: u32 = 256_000;
const PAGE_SIZE: usize = 4096;
const MAX_ROWS: usize = 500_000;
const MAX_KEYCHAIN: u64 = 64 << 20;
/// Distinct keys tried on the store at most (one per installation of the application).
const MAX_KEY_TRIES: usize = 8;
/// The columns of a picture's files (the published keys are read from them).
pub const FILE_COLUMNS: [&str; 2] = ["file", "thumbnail"];
pub const KEY_COLUMN: &str = "item_key";

/// Whether `lower` (a path in lower case) is the vault's store.
pub fn is_store(lower: &str) -> bool {
    lower.ends_with("/library/ppv.ecd")
}

/// The passphrase the application gives SQLCipher: the key's bytes as characters, in UTF-8.
pub fn passphrase(key: &[u8]) -> Vec<u8> {
    let end = key.iter().position(|b| *b == 0).unwrap_or(key.len());
    key[..end]
        .iter()
        .map(|b| char::from(*b))
        .collect::<String>()
        .into_bytes()
}

/// The store opened with `key`, when it is the key.
pub fn open(
    src: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    key: &[u8],
) -> Option<Database> {
    let cipher = Cipher::open_passphrase(src.as_ref(), &passphrase(key), ROUNDS, PAGE_SIZE).ok()?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(src), wal).ok()
}

/// A date in seconds since 1970.
fn date(r: &crate::sqlite::rows::Row, column: &str) -> Option<String> {
    real(r, column)
        .or_else(|| int(r, column).map(|i| i as f64))
        .filter(|t| t.is_finite() && *t > 0.0 && *t < 1e11)
        .and_then(|t| crate::messenger::utc_millis(Some((t * 1000.0) as i64)))
}

fn yes_no(v: Option<i64>) -> Option<String> {
    v.map(|v| if v != 0 { "yes" } else { "no" }.to_string())
}

/// The installation the vault's defaults name (`ppv_keychainID`).
fn installation(input: &Input, library: &str) -> Option<String> {
    let bytes = whole(
        &(input.sibling)(&format!("{library}/ppv_defaults.plist"))?,
        1 << 20,
    )?;
    crate::util::plist_value(bytes)
        .ok()?
        .as_dictionary()?
        .get("ppv_keychainID")?
        .as_string()
        .map(str::to_string)
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let library = input
        .path
        .rsplit_once('/')
        .map_or("", |(d, _)| d)
        .to_string();
    let items: Vec<Generic> = keychain_paths(input.path)
        .into_iter()
        .find_map(|p| {
            let bytes = whole(&(input.sibling)(&p)?, MAX_KEYCHAIN)?;
            let items = generic_items(&bytes, GROUP);
            (!items.is_empty()).then_some(items)
        })
        .unwrap_or_default();
    let current = installation(input, &library);
    // The current installation's key first, then any other: the one that opens the store.
    let mut keys: Vec<&Generic> = items
        .iter()
        .filter(|g| g.account == KEY_ACCOUNT && g.secret.len() == 32)
        .collect();
    keys.sort_by_key(|g| Some(&g.service) != current.as_ref());
    // Each try costs 256 000 rounds of PBKDF2: a key once, a few installations at most (a keychain is
    // evidence too -- thousands of items would hold a worker for hours).
    let mut seen = std::collections::HashSet::new();
    keys.retain(|g| seen.insert(g.secret.clone()));
    keys.truncate(MAX_KEY_TRIES);
    let file = input.path.rsplit('/').next().unwrap_or("");
    let wal = (input.sibling)(&format!("{file}-wal"));
    let opened = keys
        .iter()
        .find_map(|g| open(Arc::clone(&input.source), wal.as_deref(), &g.secret).map(|db| (g, db)));
    let mut vault = row(KIND);
    put(&mut vault, "vault_entry", Some("vault".into()));
    put(&mut vault, "installation", current.clone());
    let Some((key, db)) = opened else {
        put(
            &mut vault,
            "state",
            Some(if keys.is_empty() {
                "locked: the vault's key is not in the extraction's keychain".into()
            } else {
                "locked: no key of the keychain opens the store".into()
            }),
        );
        return Ok(vec![vault]);
    };
    put(
        &mut vault,
        "state",
        Some("opened with the keychain's key".into()),
    );
    let pin = items
        .iter()
        .find(|g| g.service == key.service && g.account == PIN_ACCOUNT)
        .map(|g| String::from_utf8_lossy(&g.secret).into_owned());
    put(&mut vault, "password", pin);
    put(&mut vault, "installation", Some(key.service.clone()));
    let mut rows = vec![vault];
    let mut albums: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    for r in table_rows_up_to(&db, "ecdPersistentAlbum", Some("__objectid"), MAX_ROWS) {
        let mut a = row(KIND);
        let title = text(&r, "title");
        let password = text(&r, "password").filter(|p| !p.is_empty());
        if let Some(id) = text(&r, "syncId") {
            albums.insert(id.clone(), (title.clone(), password.clone()));
            put(&mut a, "identifier", Some(id));
        }
        put(&mut a, "vault_entry", Some("album".into()));
        a.title = title.clone();
        a.occurred = date(&r, "createdDate");
        put(&mut a, "album", title);
        put(&mut a, "password", password);
        put(&mut a, "album_type", text(&r, "albumType"));
        put(&mut a, "decoy", yes_no(int(&r, "isDecoy")));
        put(&mut a, "created", date(&r, "createdDate"));
        put(&mut a, "modified_on", date(&r, "modifiedDate"));
        put(&mut a, "deleted", date(&r, "deletedDate"));
        rows.push(a);
    }
    for r in table_rows_up_to(&db, "ecdPersistentMediaItem", Some("__objectid"), MAX_ROWS) {
        let mut a = row(KIND);
        let id = text(&r, "syncId");
        let kind = text(&r, "fileType").unwrap_or_else(|| "item".into());
        put(&mut a, "vault_entry", Some(kind.clone()));
        let album = text(&r, "albumSyncId").and_then(|s| albums.get(&s).cloned());
        if let Some((title, password)) = album {
            put(&mut a, "album", title);
            put(&mut a, "album_password", password);
        }
        a.occurred = date(&r, "createdDate");
        put(&mut a, "created", date(&r, "createdDate"));
        put(&mut a, "modified_on", date(&r, "modifiedDate"));
        put(&mut a, "trashed_on", date(&r, "trashedDate"));
        put(&mut a, "favorited_on", date(&r, "favoriteDate"));
        if let (Some(w), Some(h)) = (int(&r, "imageWidth"), int(&r, "imageHeight")) {
            put(&mut a, "dimensions", Some(format!("{w} x {h}")));
        }
        put_number(&mut a, "size", int(&r, "totalEncryptedSize"));
        put(&mut a, "decoy", yes_no(int(&r, "isDecoy")));
        put(&mut a, KEY_COLUMN, text(&r, "encryptionKey"));
        if let Some(id) = &id {
            a.title = Some(format!("{kind} {id}"));
            let ext = text(&r, "largeFileExt").unwrap_or_else(|| "jpeg".into());
            for (column, name) in [
                ("file", format!("{id}.{ext}")),
                ("thumbnail", format!("{id}_th.jpg")),
            ] {
                let path = format!("{library}/PPV_Pics/{name}");
                if (input.sibling)(&path).is_some() {
                    put(&mut a, column, Some(path));
                }
            }
        }
        put(&mut a, "identifier", id);
        rows.push(a);
    }
    for r in table_rows_up_to(
        &db,
        "ecdPersistentTresspassRecord",
        Some("__objectid"),
        MAX_ROWS,
    ) {
        let mut a = row(KIND);
        put(&mut a, "vault_entry", Some("intruder".into()));
        a.occurred = date(&r, "date");
        put(&mut a, "created", date(&r, "date"));
        put(&mut a, "device", text(&r, "deviceName"));
        put(&mut a, "login_type", text(&r, "loginType"));
        if let (Some(la), Some(lo)) = (real(&r, "latitude"), real(&r, "longitude")) {
            if la != 0.0 || lo != 0.0 {
                put(&mut a, "coordinates", Some(format!("{la:.6}, {lo:.6}")));
            }
        }
        // The names as the store gives them (where the application keeps these pictures was not seen).
        put(&mut a, "file", text(&r, "fileName"));
        put(&mut a, "thumbnail", text(&r, "thumbFileName"));
        put(&mut a, "identifier", text(&r, "syncId"));
        rows.push(a);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
