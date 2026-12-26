//! KeepSafe for iOS (`com.keepsafe.KeepSafe`): the albums and pictures of its vault, read from the
//! metadata base `Documents/rdb/` (a RocksDB folder: the records are in its write-ahead log) and the
//! account of `Documents/accountlog/storageV3.data`, **decrypted with the vault key** `Documents/skey.data`
//! (16 bytes, AES-128). Read from the application's code (`PrimaryFilesStorage`, `IMRdbmsDataStore`) and
//! checked on a real extraction.
//!
//! - the base keeps, keyed `tb#<store>##k~|<id>` (store `primary` the vault, `fake` the decoy), MessagePack
//!   maps: a **folder** (field 3: `20`/`33` its name, `31` its own passcode as a bcrypt hash, `24` its
//!   order, `21`/`22` dates), a **picture** (`20` its original name, `32` its folder, `51`/`52` latitude and
//!   longitude, `21`/`22` dates) and the picture's **file** (`<id>:100`: `30` the SHA-1 of the plain file,
//!   `34`/`35` its dimensions, `10` its type, `31` its size);
//! - each picture is `Documents/primary/<id[..2] lower-case>/<id>:100`, its preview `…:100.preview`, its
//!   thumbnail `…:100.thumb` -- the original file encrypted with the vault key (`filesystem::embedded::
//!   keepsafe`, published by `case::messenger::publish_attachment_keys`);
//! - `storageV3.data` holds the account (its e-mail) and the vault's passcode as a bcrypt hash.
//!
//! The passcodes are bcrypt hashes, kept as such (`(hashed)`, never cracked). Without the key the base is
//! unreadable and the vault says so.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::ios_proton::whole;
use super::{put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::msgpack::{self, Value};

pub const KIND: &str = "ios.keepsafe";
/// The vault key's length (AES-128).
pub const KEY_LEN: usize = 16;
/// The file columns whose key is published, and the column holding the vault key (hexadecimal).
pub const FILE_COLUMNS: [&str; 3] = ["file", "preview_file", "thumbnail"];
pub const KEY_COLUMN: &str = "vault_key";
const MAX_FILE: u64 = 64 << 20;
/// A record's value decoded at most (the base's are a few kilobytes).
const MAX_RECORD: usize = 1 << 20;
/// Write-ahead logs looked for on either side of the one read (RocksDB numbers its files in sequence).
// ponytail: a fixed window of numbers, the MANIFEST read if a base ever has logs further apart.
const LOG_WINDOW: u64 = 32;

/// Whether `lower` (a path in lower case) is KeepSafe's metadata log.
pub fn is_log(lower: &str) -> bool {
    lower.contains("/documents/rdb/") && lower.ends_with(".log")
}

/// The `Documents` folder (two levels above the log: `Documents/rdb/<name>.log`).
fn documents(path: &str) -> Option<&str> {
    let (rdb, _) = path.rsplit_once('/')?;
    let (docs, _) = rdb.rsplit_once('/')?;
    Some(docs)
}

/// A date in seconds since 1970.
fn date(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_f64)
        .filter(|t| t.is_finite() && *t > 0.0 && *t < 1e11)
        .and_then(|t| crate::messenger::utc_millis(Some((t * 1000.0) as i64)))
}

/// A string field, non-empty.
fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A password a field holds: in the clear when it is (an album's own passcode is, e.g. `4567`), as
/// `(hashed)` when it is a bcrypt hash (the vault's own passcode is).
fn password(v: Option<&Value>) -> Option<String> {
    let s = v.and_then(Value::as_str).filter(|s| !s.is_empty())?;
    Some(if s.starts_with("$2") {
        "(hashed)".to_string()
    } else {
        s.to_string()
    })
}

/// The account's e-mail from the decrypted `storageV3.data` (an array of records; the e-mail is a
/// record's field 3.10).
fn account_email(data: &[u8]) -> Option<String> {
    let (value, _) = msgpack::decode(data)?;
    let records = match value.get(4) {
        Some(Value::Array(a)) => a,
        _ => return None,
    };
    records.iter().find_map(|r| {
        let email = text(r.get(3).and_then(|f| f.get(10)))?;
        email.contains('@').then_some(email)
    })
}

/// The file of a picture `id` in the volume: `primary/<id[..2] lower>/<id>:100`.
fn picture_path(documents: &str, store: &str, id: &str) -> Option<String> {
    let sub: String = id.chars().take(2).flat_map(char::to_lowercase).collect();
    (sub.len() == 2).then(|| format!("{documents}/{store}/{sub}/{id}:100"))
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let documents = documents(input.path)
        .ok_or("no Documents folder")?
        .to_string();
    let file = input
        .path
        .rsplit('/')
        .next()
        .unwrap_or("rdb.log")
        .to_string();
    // A base may have several logs (a newer one begun before the older was dropped): **the newest is the
    // one read, with the others** -- each read alone, a deletion in one would not reach a row of another
    // and a picture would not find its folder. An older log gives nothing of its own.
    let number = file
        .strip_suffix(".log")
        .and_then(|n| n.parse::<u64>().ok());
    let log_name = |n: u64| format!("{n:06}.log");
    let mut logs = vec![(file.clone(), Arc::clone(&input.source))];
    if let Some(n) = number {
        if (n + 1..=n + LOG_WINDOW).any(|m| (input.sibling)(&log_name(m)).is_some()) {
            return Ok(Vec::new());
        }
        for m in n.saturating_sub(LOG_WINDOW)..n {
            if let Some(src) = (input.sibling)(&log_name(m)) {
                logs.push((log_name(m), src));
            }
        }
    }
    let records = crate::leveldb::read(&logs);
    // Not KeepSafe's base: nothing of its own here.
    if !records.keys().any(|k| k.starts_with(b"tb#primary#")) {
        return Ok(Vec::new());
    }
    let skey = (input.sibling)(&format!("{documents}/skey.data"))
        .and_then(|s| whole(&s, 1 << 20))
        .filter(|k| k.len() == KEY_LEN);
    let key_hex = skey
        .as_ref()
        .map(|k| k.iter().map(|b| format!("{b:02x}")).collect::<String>());

    let mut rows = Vec::new();
    let mut vault = row(KIND);
    put(&mut vault, "vault_entry", Some("vault".into()));
    put(
        &mut vault,
        "state",
        Some(if skey.is_some() {
            "opened with the vault key (skey.data)".into()
        } else {
            "locked: skey.data is not in the extraction".into()
        }),
    );
    if let Some(plain) = (input.sibling)(&format!("{documents}/accountlog/storageV3.data"))
        .and_then(|s| whole(&s, MAX_FILE))
        .and_then(|data| skey.as_ref().map(|k| (data, k.clone())))
        .and_then(|(data, k)| decrypt_vault_file(&data, &k))
    {
        put(&mut vault, "email", account_email(&plain));
        put(&mut vault, "passcode", vault_passcode(&plain));
    }
    rows.push(vault);

    // The decoded records, by key, parsed once.
    let decoded: BTreeMap<&[u8], Value> = records
        .iter()
        .filter(|(_, v)| v.len() <= MAX_RECORD)
        .filter_map(|(k, v)| Some((k.as_slice(), msgpack::decode(v)?.0)))
        .collect();
    // The file records (`<id>:100`) of each picture, by `<store>#<id>`.
    let mut blobs: BTreeMap<String, &Value> = BTreeMap::new();
    for (key, value) in &decoded {
        if let Some((store, id)) = parse_key(key) {
            if let Some(id) = id.strip_suffix(":100") {
                blobs.insert(format!("{store}#{id}"), value);
            }
        }
    }
    // The folders' names, by `<store>#<id>` (a picture names its folder).
    let mut albums: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (key, value) in &decoded {
        let Some((store, id)) = parse_key(key) else {
            continue;
        };
        if id.contains(':') {
            continue;
        }
        let f3 = value.get(3);
        // A folder has no parent (field 3.32); a picture points at its folder there.
        if f3.and_then(|f| f.get(32)).and_then(Value::as_str).is_some() {
            continue;
        }
        let name = text(f3.and_then(|f| f.get(20)));
        let mut a = row(KIND);
        put(&mut a, "vault_entry", Some("album".into()));
        put(&mut a, "vault_space", Some(store.to_string()));
        a.title = name.clone();
        put(&mut a, "album", name.clone());
        put(&mut a, "password", password(f3.and_then(|f| f.get(31))));
        put(&mut a, "decoy", (store == "fake").then(|| "yes".into()));
        a.occurred = date(f3.and_then(|f| f.get(22)));
        put(&mut a, "created", date(f3.and_then(|f| f.get(22))));
        put(&mut a, "modified_on", date(f3.and_then(|f| f.get(21))));
        put(&mut a, "identifier", Some(id.to_string()));
        albums.insert(format!("{store}#{id}"), name);
        rows.push(a);
    }
    // The pictures.
    for (key, value) in &decoded {
        let Some((store, id)) = parse_key(key) else {
            continue;
        };
        if id.contains(':') {
            continue;
        }
        let f3 = value.get(3);
        let Some(album_id) = text(f3.and_then(|f| f.get(32))) else {
            continue; // a folder, not a picture
        };
        let mut a = row(KIND);
        put(&mut a, "vault_entry", Some("picture".into()));
        put(&mut a, "vault_space", Some(store.to_string()));
        put(&mut a, "decoy", (store == "fake").then(|| "yes".into()));
        let name = text(f3.and_then(|f| f.get(20)));
        a.title = name.clone();
        put(&mut a, "original_name", name);
        put(
            &mut a,
            "album",
            albums
                .get(&format!("{store}#{album_id}"))
                .cloned()
                .flatten(),
        );
        a.occurred = date(f3.and_then(|f| f.get(21)));
        put(&mut a, "added", date(f3.and_then(|f| f.get(21))));
        put(&mut a, "original_date", date(f3.and_then(|f| f.get(22))));
        put(&mut a, "type", text(value.get(7).and_then(|f| f.get(30))));
        if let (Some(lat), Some(lon)) = (
            f3.and_then(|f| f.get(51)).and_then(Value::as_f64),
            f3.and_then(|f| f.get(52)).and_then(Value::as_f64),
        ) {
            if lat != 0.0 || lon != 0.0 {
                put(&mut a, "coordinates", Some(format!("{lat:.6}, {lon:.6}")));
            }
        }
        // The file: its dimensions, size, type and the SHA-1 of its plain bytes.
        if let Some(blob) = blobs.get(&format!("{store}#{id}")) {
            let b3 = blob.get(3);
            if let (Some(w), Some(h)) = (
                b3.and_then(|f| f.get(34)).and_then(Value::as_i64),
                b3.and_then(|f| f.get(35)).and_then(Value::as_i64),
            ) {
                put(&mut a, "dimensions", Some(format!("{w} x {h}")));
            }
            put(&mut a, "mime_type", text(b3.and_then(|f| f.get(10))));
            put_number(
                &mut a,
                "size",
                b3.and_then(|f| f.get(31)).and_then(Value::as_i64),
            );
            put(&mut a, "sha1", text(b3.and_then(|f| f.get(30))));
        }
        // The files in the volume (the key is published so the browser opens them).
        if let Some(base) = picture_path(&documents, store, &id) {
            for (column, path) in [
                ("file", base.clone()),
                ("preview_file", format!("{base}.preview")),
                ("thumbnail", format!("{base}.thumb")),
            ] {
                if (input.sibling)(&path).is_some() {
                    put(&mut a, column, Some(path));
                }
            }
        }
        put(&mut a, KEY_COLUMN, key_hex.clone());
        put(&mut a, "identifier", Some(id.to_string()));
        rows.push(a);
    }
    Ok(rows)
}

/// A vault file decrypted whole (`pad (1) | IV (16) | AES-128-CBC`), its padding removed.
fn decrypt_vault_file(data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
    if data.len() < 33 || !(data.len() - 1).is_multiple_of(16) {
        return None;
    }
    let pad = usize::from(data[0]);
    if pad > 16 {
        return None;
    }
    let mut plain = data[17..].to_vec();
    cbc::Decryptor::<aes::Aes128>::new_from_slices(key, &data[1..17])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    let keep = plain.len().checked_sub(pad)?;
    plain.truncate(keep);
    Some(plain)
}

/// The store and id of a record key `tb#<store>##k~|<id>`; only the user's vaults (`primary` the real
/// one, `fake` the decoy), not `account` or `breakin_alert`.
fn parse_key(key: &[u8]) -> Option<(&str, String)> {
    let text = std::str::from_utf8(key).ok()?;
    let rest = text.strip_prefix("tb#")?;
    let (store, after) = rest.split_once("##k~|")?;
    matches!(store, "primary" | "fake").then(|| (store, after.to_string()))
}

/// Whether the decoded structure holds a bcrypt hash anywhere (the vault's passcode, `$2…`, kept in
/// `storageV3.data` at a place that varies with the record's type).
fn has_bcrypt(v: &Value) -> bool {
    match v {
        Value::Str(s) => s.starts_with("$2") && s.len() == 60,
        Value::Array(a) => a.iter().any(has_bcrypt),
        Value::Map(m) => m.iter().any(|(_, x)| has_bcrypt(x)),
        _ => false,
    }
}

/// The vault's own passcode from the decrypted `storageV3.data`: a bcrypt hash, shown as `(hashed)`.
fn vault_passcode(data: &[u8]) -> Option<String> {
    let (value, _) = msgpack::decode(data)?;
    has_bcrypt(&value).then(|| "(hashed)".to_string())
}

#[cfg(test)]
mod tests;
