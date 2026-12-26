//! macOS keychains (`login.keychain-db`, `System.keychain`: the legacy file
//! format `kych`, big-endian). A file is a schema of tables of records; the
//! records of the generic- and internet-password tables carry their attributes
//! (service or server, account, dates...) in the clear and their secret in an
//! `ssgp` blob, 3DES-CBC encrypted with a *key record* of the same file; a key
//! record is wrapped (RFC 3217) with the file's **master key**, itself encrypted
//! in the `DbBlob` of the metadata table with PBKDF2-HMAC-SHA-1 of the user's
//! login password. Only the password (or the empty one) opens a keychain here.
//!
//! The layout is the one documented by `chainbreaker` and Apple's `security`
//! sources, and checked against keychains made by `security` on macOS with
//! known items and password (`tests`). Every offset and count comes from the
//! evidence and is bounded by the bytes actually there.

use aes::cipher::{block_padding::NoPadding, block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

const MAGIC: &[u8; 4] = b"kych";
const BLOB_MAGIC: u32 = 0xFADE_0711;
const GENERIC: u32 = 0x8000_0000;
const INTERNET: u32 = 0x8000_0001;
const METADATA: u32 = 0x8000_8000;
const SYMMETRIC_KEY: u32 = 0x11;
/// RFC 3217's fixed IV for the first pass of a 3DES key unwrap.
const CMS_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];
/// Tables a file can hold, records per table, bytes of a record: all far above reality.
const MAX_TABLES: usize = 64;
const MAX_RECORDS: usize = 1 << 20;
/// The PBKDF2 rounds `securityd` uses is 1 000; a file never asks for more.
const ROUNDS: u32 = 1_000;

/// What an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Generic,
    Internet,
}

/// One generic or internet password: what is in the clear, and its sealed secret.
#[derive(Clone, Debug)]
pub struct Item {
    pub class: Class,
    /// `PrintName`: what Keychain Access shows.
    pub label: String,
    pub account: String,
    /// The service (generic) or the server (internet).
    pub service: String,
    pub description: String,
    pub comment: String,
    pub security_domain: String,
    pub path: String,
    /// Four letters (`htps`, `ftp `...), internet items.
    pub protocol: String,
    pub port: u32,
    /// `YYYYMMDDhhmmssZ`, GMT.
    pub created: String,
    pub modified: String,
    ssgp: Vec<u8>,
}

/// A parsed keychain, locked.
pub struct Keychain<'a> {
    data: &'a [u8],
    /// Offsets (in `data`) of the records of each table, by table id.
    tables: Vec<(u32, Vec<usize>)>,
}

/// A keychain the password opened: the keys of its items.
pub struct Unlocked {
    /// (key label, 3DES key)
    keys: Vec<([u8; 20], [u8; 24])>,
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn tdes(key: &[u8], iv: &[u8], data: &[u8], pkcs7: bool) -> Option<Vec<u8>> {
    let mut buf = data.to_vec();
    let d = cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).ok()?;
    let n = if pkcs7 {
        d.decrypt_padded::<Pkcs7>(&mut buf).ok()?.len()
    } else {
        d.decrypt_padded::<NoPadding>(&mut buf).ok()?.len()
    };
    buf.truncate(n);
    Some(buf)
}

impl<'a> Keychain<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Keychain<'a>> {
        if data.get(..4)? != MAGIC {
            return None;
        }
        let schema = be32(data, 0x0C)? as usize;
        let count = (be32(data, schema.checked_add(4)?)? as usize).min(MAX_TABLES);
        let mut tables = Vec::new();
        for i in 0..count {
            let at = schema.checked_add(be32(data, schema + 8 + 4 * i)? as usize)?;
            let id = be32(data, at + 4)?;
            let n = (be32(data, at + 0x18)? as usize).min(MAX_RECORDS);
            let mut records = Vec::new();
            // Each record once: slots naming the same record (a million of
            // them for one blob) would copy it as many times.
            let mut seen = std::collections::HashSet::new();
            for r in 0..n {
                // A record number slot of 0 is a free one.
                let Some(off) = be32(data, at + 0x1C + 4 * r) else {
                    break;
                };
                if off != 0 && seen.insert(off) {
                    records.push(at.checked_add(off as usize)?);
                }
            }
            tables.push((id, records));
        }
        Some(Keychain { data, tables })
    }

    fn records(&self, table: u32) -> &[usize] {
        self.tables
            .iter()
            .find(|(id, _)| *id == table)
            .map_or(&[][..], |(_, r)| r)
    }

    /// The record's bytes and the length of its data blob.
    fn record(&self, at: usize) -> Option<(&'a [u8], usize)> {
        let size = be32(self.data, at)? as usize;
        let rec = self.data.get(at..at.checked_add(size)?)?;
        Some((rec, be32(rec, 0x10)? as usize))
    }
}

/// How an attribute's value is stored.
#[derive(Clone, Copy)]
enum Kind {
    Time,
    Blob,
    Uint,
}
use Kind::{Blob, Time, Uint};

/// The attributes of a generic password record, in file order.
const GENERIC_ATTRS: [Kind; 16] = [
    Time, Time, Blob, Blob, Uint, Uint, Uint, Blob, Blob, Uint, Uint, Uint, Blob, Blob, Blob, Blob,
];
/// The attributes of an internet password record, in file order.
const INTERNET_ATTRS: [Kind; 20] = [
    Time, Time, Blob, Blob, Uint, Uint, Uint, Blob, Blob, Uint, Uint, Uint, Blob, Blob, Blob, Blob,
    Uint, Uint, Uint, Blob,
];
/// A symmetric key record holds 27 attributes; its label is the seventh.
const KEY_ATTRS: usize = 27;
const KEY_LABEL: usize = 6;

/// The `n`th attribute of a record, `None` when it is absent or cut.
fn attribute(rec: &[u8], n: usize, kind: Kind) -> Option<&[u8]> {
    // Offsets are from the start of the record, plus one; zero is "no value".
    let at = (be32(rec, 0x18 + 4 * n)? as usize).checked_sub(1)?;
    match kind {
        Kind::Time => rec.get(at..at.checked_add(16)?),
        Kind::Uint => rec.get(at..at.checked_add(4)?),
        Kind::Blob => {
            let len = be32(rec, at)? as usize;
            rec.get(at.checked_add(4)?..at.checked_add(4)?.checked_add(len)?)
        }
    }
}

fn text(b: Option<&[u8]>) -> String {
    let b = b.unwrap_or_default();
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

impl Keychain<'_> {
    /// The generic and internet passwords, with their secrets still sealed.
    pub fn items(&self) -> Vec<Item> {
        // Records may overlap (offsets a few bytes apart, each claiming a
        // large blob): what is copied is bounded, whatever they say.
        const MAX_COPIED: usize = 256 << 20;
        let mut copied = 0usize;
        let mut out = Vec::new();
        for (class, table, kinds) in [
            (Class::Generic, GENERIC, &GENERIC_ATTRS[..]),
            (Class::Internet, INTERNET, &INTERNET_ATTRS[..]),
        ] {
            for &at in self.records(table) {
                let Some((rec, data_len)) = self.record(at) else {
                    continue;
                };
                let first = 0x18 + 4 * kinds.len();
                let Some(ssgp) = rec.get(first..first.saturating_add(data_len)) else {
                    continue;
                };
                copied = copied.saturating_add(rec.len());
                if copied > MAX_COPIED {
                    return out;
                }
                let get = |n: usize| attribute(rec, n, kinds[n]);
                let generic = class == Class::Generic;
                // Where the account, the service or server and the rest sit differs.
                let (account, service, domain, path) = if generic {
                    (13, 14, None, None)
                } else {
                    (13, 15, Some(14), Some(19))
                };
                let number = |n: Option<usize>| {
                    n.and_then(&get)
                        .and_then(|b| be32(b, 0))
                        .unwrap_or_default()
                };
                let four = |n: Option<usize>| {
                    n.and_then(&get)
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default()
                };
                out.push(Item {
                    class,
                    label: text(get(7)),
                    account: text(get(account)),
                    service: text(get(service)),
                    description: text(get(2)),
                    comment: text(get(3)),
                    security_domain: text(domain.and_then(&get)),
                    path: text(path.and_then(&get)),
                    protocol: four((!generic).then_some(16)),
                    port: number((!generic).then_some(18)),
                    created: text(get(0)),
                    modified: text(get(1)),
                    ssgp: ssgp.to_vec(),
                });
            }
        }
        out
    }

    /// Opens the keychain with the user's login password. `None` when it does not.
    pub fn unlock(&self, password: &str) -> Option<Unlocked> {
        self.unlock_with(password.as_bytes())
    }

    /// Opens a keychain that macOS 26.4 and later protects with an **entropy
    /// file** (TN3137) -- `entropy`, the 32 bytes [`entropy_from_plist`] reads
    /// from `/var/db/SystemKeys/<salt>` -- as `securityd` does: the passphrase
    /// the master key is derived from is `HMAC-SHA-256(entropy, password)`, not
    /// the password (`transition.cpp`, `generateDerivedEntropy` and
    /// `unlockDbWithHandle`, Apple's open source).
    pub fn unlock_with_entropy(&self, password: &str, entropy: &[u8]) -> Option<Unlocked> {
        self.unlock_with(&entropy_passphrase(entropy, password)?)
    }

    /// The keychain's salt, which names its entropy file.
    pub fn salt(&self) -> Option<[u8; 20]> {
        let (rec, _) = self.record(*self.records(METADATA).first()?)?;
        rec.get(0x18..)?.get(0x2C..0x40)?.try_into().ok()
    }

    /// Where, on the volume the keychain is on, its entropy file would be
    /// (`/private/var/db/SystemKeys/<salt in hex, upper case>`).
    pub fn entropy_path(&self) -> Option<String> {
        let salt = self.salt()?;
        Some(format!(
            "/private/var/db/SystemKeys/{}",
            salt.iter().map(|b| format!("{b:02X}")).collect::<String>()
        ))
    }

    fn unlock_with(&self, passphrase: &[u8]) -> Option<Unlocked> {
        let (rec, _) = self.record(*self.records(METADATA).first()?)?;
        let blob = rec.get(0x18..)?;
        if be32(blob, 0)? != BLOB_MAGIC {
            return None;
        }
        let (start, total) = (be32(blob, 8)? as usize, be32(blob, 12)? as usize);
        let (salt, iv) = (blob.get(0x2C..0x40)?, blob.get(0x40..0x48)?);
        let sealed = blob.get(start..total)?;
        let mut derived = [0u8; 24];
        pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, salt, ROUNDS, &mut derived);
        let plain = tdes(&derived, iv, sealed, false)?;
        let master = plain.get(..24)?;
        let keys: Vec<([u8; 20], [u8; 24])> = self
            .records(SYMMETRIC_KEY)
            .iter()
            .filter_map(|&at| {
                let (rec, data_len) = self.record(at)?;
                let first = 0x18 + 4 * KEY_ATTRS;
                let label: [u8; 20] = attribute(rec, KEY_LABEL, Blob)?.try_into().ok()?;
                let key = unwrap_key(master, rec.get(first..first.checked_add(data_len)?)?)?;
                Some((label, key))
            })
            .collect();
        (!keys.is_empty()).then_some(Unlocked { keys })
    }
}

/// `HMAC-SHA-256(entropy, password)`: the passphrase of a keychain with an entropy file.
fn entropy_passphrase(entropy: &[u8], password: &str) -> Option<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(entropy).ok()?;
    mac.update(password.as_bytes());
    Some(mac.finalize().into_bytes().into())
}

/// The volume's root in the path of a user's file or of a keychain
/// (`/Volumes/mac/Users/Users/ann/…` is `/Volumes/mac`; `/Users/ann/…` and
/// `/Library/Keychains/System.keychain` are empty): what an entropy file sits
/// under (`Keychain::entropy_path`).
pub fn volume_root(path: &str) -> &str {
    ["/Users/", "/Library/Keychains/"]
        .iter()
        .filter_map(|m| path.find(m))
        .min()
        .map_or("", |at| &path[..at])
}

/// The 32 bytes of a protected entropy file: a property list holding one `data`.
pub fn entropy_from_plist(bytes: &[u8]) -> Option<Vec<u8>> {
    match crate::util::plist_value(bytes).ok()? {
        plist::Value::Data(d) if !d.is_empty() && d.len() <= 1024 => Some(d),
        _ => None,
    }
}

/// Why [`safe_storage_key`] gave no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeStorageError {
    /// Not a keychain, or it holds no such item.
    NoItem,
    /// The item is there, no password given opens the keychain.
    Locked,
}

/// The AES-128 key a Chromium or Electron application on a Mac seals its data
/// with (`Chrome Safe Storage`, `Signal Safe Storage`...): PBKDF2-HMAC-SHA-1 of
/// the `service` item's secret in `keychain`, with Chromium's fixed salt and
/// 1 003 rounds. The empty password is tried first, then `passwords` -- each
/// alone, then with the keychain's `entropy` file when it has one
/// ([`Keychain::unlock_with_entropy`]: macOS 26.4 and later).
pub fn safe_storage_key(
    keychain: &[u8],
    service: &str,
    passwords: &[String],
    entropy: Option<&[u8]>,
) -> Result<Vec<u8>, SafeStorageError> {
    let secret = generic_secret(keychain, service, passwords, entropy)?;
    let mut key = vec![0u8; 16];
    pbkdf2::pbkdf2_hmac::<Sha1>(&secret, b"saltysalt", 1003, &mut key);
    Ok(key)
}

/// The secret of the generic password `service` in `keychain`, opened as
/// [`safe_storage_key`] opens it (the empty password, then `passwords`, alone
/// and with the `entropy` file) -- Zoom's "Zoom Safe Meeting Storage" is its
/// database's passphrase as it is.
pub fn generic_secret(
    keychain: &[u8],
    service: &str,
    passwords: &[String],
    entropy: Option<&[u8]>,
) -> Result<Vec<u8>, SafeStorageError> {
    let chain = Keychain::parse(keychain).ok_or(SafeStorageError::NoItem)?;
    let item = chain
        .items()
        .into_iter()
        .find(|i| i.class == Class::Generic && i.service == service)
        .ok_or(SafeStorageError::NoItem)?;
    std::iter::once(String::new())
        .chain(passwords.iter().cloned())
        .find_map(|p| {
            chain
                .unlock(&p)
                .or_else(|| chain.unlock_with_entropy(&p, entropy?))?
                .secret(&item)
        })
        .ok_or(SafeStorageError::Locked)
}

/// A key record's blob unwrapped (RFC 3217) with the master key.
fn unwrap_key(master: &[u8], blob: &[u8]) -> Option<[u8; 24]> {
    if be32(blob, 0)? != BLOB_MAGIC {
        return None;
    }
    let (start, total) = (be32(blob, 8)? as usize, be32(blob, 12)? as usize);
    let sealed = blob.get(start..total)?;
    // The first pass (reversed) leaves 8 bytes of padding, the blob's own IV, then
    // the wrapped key; its plaintext is 4 zero bytes and the 24-byte key.
    let first = tdes(master, &CMS_IV, sealed, false)?;
    let reversed: Vec<u8> = first.iter().rev().copied().collect();
    let plain = tdes(master, reversed.get(8..16)?, reversed.get(16..)?, true)?;
    // Anything else is a wrong master key that happened to unpad.
    (plain.len() == 28 && plain[..4] == [0; 4]).then(|| plain[4..].try_into().ok())?
}

impl Unlocked {
    /// The secret of an item, `None` when its key is not in the file or is not the right one.
    pub fn secret(&self, item: &Item) -> Option<Vec<u8>> {
        let label: [u8; 20] = item.ssgp.get(..20)?.try_into().ok()?;
        let key = self.keys.iter().find(|(l, _)| *l == label)?.1;
        tdes(&key, item.ssgp.get(20..28)?, item.ssgp.get(28..)?, true)
    }
}

#[cfg(test)]
mod tests;
