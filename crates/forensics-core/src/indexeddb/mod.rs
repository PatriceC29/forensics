//! Chromium's IndexedDB, read from the LevelDB folder it lives in
//! (`…/IndexedDB/<origin>.indexeddb.leveldb`, [`crate::leveldb`]): the
//! databases of an origin, their object stores, and the records of a store as
//! JavaScript values ([`v8`]).
//!
//! A record's key is `<prefix> <key>` where the prefix names the database,
//! the object store and the index (three little-endian integers of the least
//! bytes that hold them, their lengths in the first byte); index 1 holds the
//! records themselves. The names are in the metadata of the database (id 0):
//! `C9 <origin> <name>` for a database, `32 <store id> 00` for a store's name.
//! Format: Chromium's `indexed_db_leveldb_coding.cc` (described, not copied).
//!
//! A record too big to be kept in the database (its value is in a separate
//! blob file), one whose value holds a host object, and one that does not
//! decode are left out -- and counted: the caller says so.

use std::collections::{BTreeMap, HashMap};

#[cfg(test)]
pub(crate) mod fixture;
pub mod structured_clone;
pub mod v8;

pub use v8::Value;

const NAME: u8 = 0xc9;
const STORE_META: u8 = 50;
const RECORDS: u64 = 1;

/// An origin's databases, over the records of its LevelDB folder.
pub struct IndexedDb {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    databases: HashMap<String, u64>,
    stores: HashMap<(u64, String), u64>,
}

fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *b.get(*at)?;
        *at += 1;
        result |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte < 0x80 {
            return Some(result);
        }
    }
    None
}

/// The bytes of `n` in the least bytes that hold it.
fn minimal(n: u64) -> Vec<u8> {
    let bytes = n.to_le_bytes();
    let len = (8 - (n.leading_zeros() as usize) / 8).max(1);
    bytes[..len].to_vec()
}

/// The key prefix of a database, an object store and an index.
fn prefix(database: u64, store: u64, index: u64) -> Vec<u8> {
    let (d, s, i) = (minimal(database), minimal(store), minimal(index));
    let mut out =
        vec![((d.len() as u8 - 1) << 5) | ((s.len() as u8 - 1) << 2) | (i.len() as u8 - 1)];
    out.extend(d);
    out.extend(s);
    out.extend(i);
    out
}

/// The three ids of a key and where the rest starts.
fn split_prefix(key: &[u8]) -> Option<(u64, u64, u64, usize)> {
    let first = *key.first()?;
    let lens = [
        usize::from((first >> 5) & 7) + 1,
        usize::from((first >> 2) & 7) + 1,
        usize::from(first & 3) + 1,
    ];
    let mut at = 1;
    let mut ids = [0u64; 3];
    for (id, len) in ids.iter_mut().zip(lens) {
        let bytes = key.get(at..at + len)?;
        if len > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(bytes);
        *id = u64::from_le_bytes(buf);
        at += len;
    }
    Some((ids[0], ids[1], ids[2], at))
}

/// A length-prefixed UTF-16BE string.
fn string16(b: &[u8], at: &mut usize) -> Option<String> {
    let n = usize::try_from(varint(b, at)?).ok()?;
    let bytes = b.get(*at..at.checked_add(n.checked_mul(2)?)?)?;
    *at += n * 2;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

impl IndexedDb {
    /// The databases of the folder whose live records are `records`.
    pub fn new(records: BTreeMap<Vec<u8>, Vec<u8>>) -> IndexedDb {
        let mut databases = HashMap::new();
        let mut stores = HashMap::new();
        for (key, value) in &records {
            let Some((database, store, index, at)) = split_prefix(key) else {
                continue;
            };
            let Some(&kind) = key.get(at) else {
                continue;
            };
            if (database, store, index) == (0, 0, 0) && kind == NAME {
                let mut i = at + 1;
                let (Some(_origin), Some(name)) = (string16(key, &mut i), string16(key, &mut i))
                else {
                    continue;
                };
                let mut v = 0;
                if let Some(id) = varint(value, &mut v) {
                    databases.insert(name, id);
                }
            } else if database > 0 && store == 0 && index == 0 && kind == STORE_META {
                let mut i = at + 1;
                let (Some(id), Some(&0)) = (varint(key, &mut i), key.get(i)) else {
                    continue;
                };
                let units: Vec<u16> = value
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                stores.insert((database, String::from_utf16_lossy(&units)), id);
            }
        }
        IndexedDb {
            records,
            databases,
            stores,
        }
    }

    /// The names of the databases.
    pub fn database_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.databases.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// The names of a database's object stores.
    pub fn store_names(&self, database: &str) -> Vec<&str> {
        let Some(id) = self.databases.get(database) else {
            return Vec::new();
        };
        let mut names: Vec<&str> = self
            .stores
            .keys()
            .filter(|(d, _)| d == id)
            .map(|(_, n)| n.as_str())
            .collect();
        names.sort_unstable();
        names
    }

    /// The records of an object store as values, and how many could not be
    /// read (a host object, a blob, a value that does not decode).
    pub fn store(&self, database: &str, store: &str) -> (Vec<Value>, usize) {
        let (Some(&db),) = (self.databases.get(database),) else {
            return (Vec::new(), 0);
        };
        let Some(&id) = self.stores.get(&(db, store.to_string())) else {
            return (Vec::new(), 0);
        };
        let start = prefix(db, id, RECORDS);
        let (mut values, mut skipped) = (Vec::new(), 0);
        for (key, raw) in self.records.range(start.clone()..) {
            if !key.starts_with(&start) {
                break;
            }
            match record_value(raw) {
                Some(v) => values.push(v),
                None => skipped += 1,
            }
        }
        (values, skipped)
    }
}

/// A record of an object store, as [`IndexedDb::entries`] gives it.
pub struct Entry {
    /// The record's key, as text ([`key_text`]).
    pub key: String,
    /// Its value; none when it does not decode (a host object, a blob).
    pub value: Option<Value>,
    /// The files kept apart for it (`<origin>.indexeddb.blob/...`).
    pub blobs: Vec<Blob>,
}

/// A value kept in a file of its own beside the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// Its path in the `.indexeddb.blob` folder: `<database>/<xx>/<number>`.
    pub path: String,
    /// The MIME type the site gave it.
    pub mime: String,
    /// A `Blob`'s size; a `File` has its name instead.
    pub size: Option<u64>,
    pub name: Option<String>,
}

/// Index 3 of a store (`blob entry`): under the same user key as the record,
/// the list of the files kept apart for it.
const BLOB_ENTRIES: u64 = 3;

impl IndexedDb {
    /// The records of an object store, at most `max`: key, value (none when it
    /// does not decode) and the files kept apart for it.
    pub fn entries(&self, database: &str, store: &str, max: usize) -> Vec<Entry> {
        let Some(&db) = self.databases.get(database) else {
            return Vec::new();
        };
        let Some(&id) = self.stores.get(&(db, store.to_string())) else {
            return Vec::new();
        };
        let start = prefix(db, id, RECORDS);
        let blob_prefix = prefix(db, id, BLOB_ENTRIES);
        let mut out = Vec::new();
        for (key, raw) in self.records.range(start.clone()..) {
            if !key.starts_with(&start) || out.len() >= max {
                break;
            }
            let user = &key[start.len()..];
            let mut blob_key = blob_prefix.clone();
            blob_key.extend_from_slice(user);
            let blobs = self
                .records
                .get(&blob_key)
                .map(|b| blob_infos(b, db))
                .unwrap_or_default();
            out.push(Entry {
                key: key_text(user).unwrap_or_else(|| hex(user)),
                value: record_value(raw),
                blobs,
            });
        }
        out
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

/// A key as Chromium encodes it (`EncodeIDBKey`): a type byte, then a string
/// (UTF-16BE, its length first), a date or a number (a double), an array of
/// keys, or bytes. As text: a string as it is, an array in brackets, bytes in
/// hexadecimal.
pub fn key_text(b: &[u8]) -> Option<String> {
    let mut at = 0;
    let text = key_at(b, &mut at, 0)?;
    (at == b.len()).then_some(text)
}

fn key_at(b: &[u8], at: &mut usize, depth: u32) -> Option<String> {
    let kind = *b.get(*at)?;
    *at += 1;
    let double = |b: &[u8], at: &mut usize| -> Option<f64> {
        let d = f64::from_le_bytes(b.get(*at..at.checked_add(8)?)?.try_into().ok()?);
        *at += 8;
        Some(d)
    };
    Some(match kind {
        0 => "null".into(),
        1 => string16(b, at)?,
        2 => {
            let ms = double(b, at)?;
            (ms.is_finite() && ms.abs() < 9.0e15)
                .then(|| crate::util::unix_millis_text(ms as i64))
                .flatten()
                .unwrap_or_else(|| ms.to_string())
        }
        3 => {
            let d = double(b, at)?;
            if d.fract() == 0.0 && d.abs() < 9.0e15 {
                format!("{}", d as i64)
            } else {
                d.to_string()
            }
        }
        4 if depth < 16 => {
            let n = varint(b, at)?;
            let mut items = Vec::new();
            for _ in 0..n.min(4096) {
                items.push(key_at(b, at, depth + 1)?);
            }
            format!("[{}]", items.join(", "))
        }
        6 => {
            let n = usize::try_from(varint(b, at)?).ok()?;
            let bytes = b.get(*at..at.checked_add(n)?)?;
            *at += n;
            hex(bytes)
        }
        _ => return None,
    })
}

/// A record's list of blobs (`EncodeBlobInfos`): for each, whether it is a
/// `File`, its number, its type; then a file's name and time, or a blob's
/// size. What follows an entry that does not decode is dropped.
fn blob_infos(b: &[u8], database: u64) -> Vec<Blob> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < b.len() && out.len() < 1024 {
        let is_file = b[at] == 1;
        at += 1;
        let (Some(number), Some(mime)) = (varint(b, &mut at), string16(b, &mut at)) else {
            break;
        };
        let (mut size, mut name) = (None, None);
        if is_file {
            let (Some(n), Some(_time)) = (string16(b, &mut at), varint(b, &mut at)) else {
                break;
            };
            name = Some(n);
        } else {
            let Some(s) = varint(b, &mut at) else { break };
            size = Some(s);
        }
        out.push(Blob {
            path: format!("{database:x}/{:02x}/{number:x}", (number >> 8) & 0xff),
            mime,
            size,
            name,
        });
    }
    out
}

/// A record's value: the version of the record, then Blink's wrapper
/// (`FF <version>`, and when the data is followed by a trailer `FE` and twelve
/// bytes), then the V8 stream.
fn record_value(raw: &[u8]) -> Option<Value> {
    let mut at = 0;
    varint(raw, &mut at)?;
    blink_value(raw.get(at..)?)
}

/// Blink's wrapper (`FF <version>`; then `02` and the rest Snappy-compressed,
/// or a trailer `FE` and twelve bytes), then the V8 stream.
fn blink_value(raw: &[u8]) -> Option<Value> {
    blink_value_at(raw, 0)
}

fn blink_value_at(raw: &[u8], depth: u32) -> Option<Value> {
    if *raw.first()? != 0xff {
        return None;
    }
    let mut at = 1;
    varint(raw, &mut at)?;
    match raw.get(at) {
        Some(0x02) if depth == 0 => {
            let inflated = crate::util::snappy(raw.get(at + 1..)?, structured_clone::MAX_INFLATED)?;
            return blink_value_at(&inflated, depth + 1);
        }
        Some(0xfe) => at += 13,
        _ => {}
    }
    v8::parse(raw.get(at..)?)
}

/// The MIME type of a blob holding a value too big for its record.
pub const WRAPPED_VALUE: &str = "application/vnd.blink-idb-value-wrapper";

/// The value Blink kept in a blob of its own ([`WRAPPED_VALUE`]): its wrapper
/// and the V8 stream.
pub fn wrapped_value(b: &[u8]) -> Option<Value> {
    blink_value(b)
}

#[cfg(test)]
mod tests;
