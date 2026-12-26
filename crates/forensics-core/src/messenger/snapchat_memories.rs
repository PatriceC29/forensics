//! Snapchat's **Memories** on iOS: the snaps the user saved, whose media the application keeps
//! encrypted in its cache (`com.snap.file_manager_*_SCContent_*/<CACHE_KEY>`) under keys of their own.
//!
//! - **`Documents/gallery_encrypted_db/<n>/<user hash>/gallery.encrypteddb`** is SQLCipher 3 (1 024-byte
//!   pages, HMAC-SHA-1) opened with the 32 raw bytes of the keychain's
//!   `egocipher.key.avoidkeyderivation` (access group `<team>.com.toyopagroup.picaboo`); its log holds
//!   the rows. `snap_key_iv` (`snap_id`, `key`, `iv`, `encrypted`) has each memory's AES-256-CBC key and IV,
//!   `snap_location_table` (`snap_id`, `latitude`, `longitude`) where it was taken.
//! - A row with `encrypted` = 1 has its key and IV sealed once more, with the **master key** and IV of the
//!   keychain's `com.snapchat.keyservice.persistedkey` (an `NSKeyedArchiver` archive: `masterKey`,
//!   `initializationVector`): AES-256-CBC, the first 32 and 16 bytes of the result.
//! - **The cache index names each file** (`cache_controller.db`, `EXTERNAL_KEY`): `snap-media-<id>` is the
//!   memory's picture or video, `snap-overlay-<id>` its overlay (the caption, drawings), `snap-rendered-
//!   lowres-<id>` the low resolution picture. A file is the memory's AES-256-CBC ciphertext, no padding
//!   removed; some begin with 8 bytes that are not the picture's (`ffd8ff` follows).
//!
//! Format found in the public tool `DFIR-HBG/Snapchat_Auto` (MIT, read as a reference, nothing copied) and
//! checked here on the iPhone 11 image of Hickman: 12 files of 6 memories decrypt to JPEG and PNG.

use std::collections::HashMap;
use std::sync::Arc;

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};

use crate::datasource::DataSource;
use crate::keyed_archive::KeyedArchive;
use crate::sqlite::cipher::Cipher;
use crate::sqlite::rows::{blob, int, real, text};
use crate::sqlite::Database;

/// The keychain's account of the key of the memories' database.
pub const EGOCIPHER_ACCOUNT: &str = "egocipher.key.avoidkeyderivation";
/// The keychain's account of the master key of the sealed keys.
pub const PERSISTED_ACCOUNT: &str = "com.snapchat.keyservice.persistedkey";
/// The access group's end.
pub const GROUP: &str = "com.toyopagroup.picaboo";
/// Pages of the database.
const PAGE_SIZE: usize = 1024;
/// The bytes of a memory's key: the AES key, then the IV.
pub const KEY_LEN: usize = 48;

/// A saved snap: its identifier in the cache's keys, its key and IV, where it was taken.
#[derive(Debug, Clone, PartialEq)]
pub struct Memory {
    pub id: String,
    /// The 32-byte key then the 16-byte IV.
    pub key: Vec<u8>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// The two keys of the keychain `bytes`: the database's, and the master key's archive.
pub fn keys(keychain: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let ego = super::ios_keychain::secret(keychain, GROUP, EGOCIPHER_ACCOUNT, Some(32))?;
    let persisted = super::ios_keychain::secret(keychain, GROUP, PERSISTED_ACCOUNT, None);
    Some((ego, persisted))
}

/// The master key and IV of the archive `persisted`.
fn master_of(persisted: &[u8]) -> Option<([u8; 32], [u8; 16])> {
    if persisted.len() > 1 << 20 {
        return None;
    }
    let doc = crate::util::plist_value(persisted).ok()?;
    let ar = KeyedArchive::new(&doc)?;
    let root = ar.get(ar.root()?);
    let key = ar.data(ar.field(root, "masterKey"))?.try_into().ok()?;
    let iv = ar
        .data(ar.field(root, "initializationVector"))?
        .try_into()
        .ok()?;
    Some((key, iv))
}

/// The memories' database, opened with the key and its log.
pub fn open(
    src: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    ego: &[u8],
) -> Option<Database> {
    let cipher = Cipher::open_v3(src.as_ref(), ego, PAGE_SIZE).ok()?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(src), wal).ok()
}

/// A key or IV sealed with the master key: the first `len` bytes of its plain text.
fn unseal(sealed: &[u8], master: &([u8; 32], [u8; 16]), len: usize) -> Option<Vec<u8>> {
    if sealed.is_empty() || !sealed.len().is_multiple_of(16) || sealed.len() > 1024 {
        return None;
    }
    let mut plain = sealed.to_vec();
    cbc::Decryptor::<aes::Aes256>::new_from_slices(&master.0, &master.1)
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    (plain.len() >= len).then(|| plain[..len].to_vec())
}

/// The memories of `db`; a sealed key is opened when `persisted` (the archive) is given, else left out.
pub fn read(db: &Database, persisted: Option<&[u8]>) -> Vec<Memory> {
    let master = persisted.and_then(master_of);
    let places: HashMap<String, (Option<f64>, Option<f64>)> =
        super::store_rows(db, "snap_location_table", None)
            .into_iter()
            .filter_map(|r| {
                Some((
                    text(&r, "snap_id")?.to_lowercase(),
                    (real(&r, "latitude"), real(&r, "longitude")),
                ))
            })
            .collect();
    let mut out = Vec::new();
    for r in super::store_rows(db, "snap_key_iv", None)
        .into_iter()
        .take(1_000_000)
    {
        let Some(id) = text(&r, "snap_id").filter(|i| i.len() <= 64) else {
            continue;
        };
        let (Some(key), Some(iv)) = (blob(&r, "key"), blob(&r, "iv")) else {
            continue;
        };
        let (key, iv) = if int(&r, "encrypted") == Some(1) {
            let Some(m) = master.as_ref() else { continue };
            match (unseal(key, m, 32), unseal(iv, m, 16)) {
                (Some(k), Some(v)) => (k, v),
                _ => continue,
            }
        } else {
            (key.to_vec(), iv.to_vec())
        };
        if key.len() != 32 || iv.len() != 16 {
            continue;
        }
        let (latitude, longitude) = places.get(&id.to_lowercase()).copied().unwrap_or_default();
        out.push(Memory {
            id: id.to_lowercase(),
            key: [key, iv].concat(),
            latitude: latitude.filter(|l| l.is_finite() && *l != 0.0),
            longitude: longitude.filter(|l| l.is_finite() && *l != 0.0),
        });
    }
    out
}

#[cfg(test)]
mod tests;
