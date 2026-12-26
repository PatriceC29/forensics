//! The key spec of a GRDB/SQLCipher database of an iOS application (Signal, Session), found in
//! the phone's keychain: a generic password (`genp`) whose account is
//! `GRDBDatabaseCipherKeySpec` and whose access group ends with the application's bundle
//! identifier. Its secret is 48 bytes: the 32-byte key, then the 16-byte salt.
//!
//! Where the keychain comes from:
//! - an encrypted backup's, opened with the backup's class keys and written out by the volume
//!   (`/_Backup/keychain-backup (decrypted).json`, `filesystem::ios_backup::keychain`);
//! - an extraction's, as the extraction tool writes it beside the files
//!   (`<udid>_keychain.plist`: `genp`/`inet`/`cert`/`keys` lists of dictionaries with the
//!   attributes in the clear and `v_Data` the secret; GrayKey's, listed in the volume of its ZIP by
//!   `filesystem::graykey`) -- the files' own keychain is bound to the phone's hardware;
//! - an extraction's, left undecrypted (Cellebrite's `extra/KeychainDump/backup_keychain_v2.plist`:
//!   the items and the unwrapped keys, `cellebrite`);
//! - the case's secrets: the 96 hexadecimal digits (`x'<key><salt>'`).

use base64::Engine;
use serde_json::Value as Json;

/// The account of the item.
pub const SPEC_ACCOUNT: &str = "GRDBDatabaseCipherKeySpec";
/// A key spec: the key, then the salt.
pub const SPEC_LEN: usize = 48;

/// The key spec of the application whose access group ends with `group_suffix` in `bytes` (a
/// keychain written as JSON by the backup's volume, or a property list).
pub fn key_spec(bytes: &[u8], group_suffix: &str) -> Option<Vec<u8>> {
    secret(bytes, group_suffix, SPEC_ACCOUNT, Some(SPEC_LEN))
}

/// The secret of the generic password whose account is `account` and whose access group ends with
/// `group_suffix`, of `len` bytes when given (Snapchat's `egocipher.key.avoidkeyderivation`).
pub fn secret(
    bytes: &[u8],
    group_suffix: &str,
    account: &str,
    len: Option<usize>,
) -> Option<Vec<u8>> {
    if bytes.first() == Some(&b'{') {
        return from_json(bytes, group_suffix, account, len);
    }
    from_plist(bytes, group_suffix, account, len)
}

fn from_json(
    bytes: &[u8],
    group_suffix: &str,
    account: &str,
    len: Option<usize>,
) -> Option<Vec<u8>> {
    let doc: Json = serde_json::from_slice(bytes).ok()?;
    doc.get("items")?
        .as_array()?
        .iter()
        .filter(|i| {
            i.get("table").and_then(Json::as_str) == Some("genp")
                && i.get("acct").and_then(Json::as_str) == Some(account)
                && i.get("agrp")
                    .and_then(Json::as_str)
                    .is_some_and(|g| g.ends_with(group_suffix))
        })
        .filter_map(secret_bytes)
        .find(|spec| len.is_none_or(|l| spec.len() == l))
}

/// The bytes of the secret of an item written as JSON: kept beside when they are no text.
fn secret_bytes(item: &Json) -> Option<Vec<u8>> {
    match item.get("v_Data_b64") {
        Some(kept) => base64::engine::general_purpose::STANDARD
            .decode(kept.as_str()?)
            .ok(),
        None => Some(item.get("v_Data")?.as_str()?.as_bytes().to_vec()),
    }
}

fn from_plist(
    bytes: &[u8],
    group_suffix: &str,
    account: &str,
    len: Option<usize>,
) -> Option<Vec<u8>> {
    let doc = crate::util::plist_value(bytes).ok()?;
    // A keychain an extraction tool left encrypted (Cellebrite's `backup_keychain_v2.plist`).
    if let Some(items) = cellebrite::items(&doc) {
        return items
            .filter(|i| {
                i.table == "genp"
                    && i.text("acct") == account
                    && i.text("agrp").ends_with(group_suffix)
            })
            .filter_map(cellebrite::Item::secret)
            .find(|spec| len.is_none_or(|l| spec.len() == l));
    }
    // An attribute is text, or the bytes of text.
    let text = |v: Option<&plist::Value>| -> Option<String> {
        match v? {
            plist::Value::String(s) => Some(s.clone()),
            plist::Value::Data(d) => Some(String::from_utf8_lossy(d).into_owned()),
            _ => None,
        }
    };
    doc.as_dictionary()?
        .get("genp")?
        .as_array()?
        .iter()
        .filter_map(plist::Value::as_dictionary)
        .filter(|d| {
            text(d.get("acct")).as_deref() == Some(account)
                && text(d.get("agrp")).is_some_and(|g| g.ends_with(group_suffix))
        })
        .find_map(|d| {
            let spec = d.get("v_Data")?.as_data()?;
            len.is_none_or(|l| spec.len() == l).then(|| spec.to_vec())
        })
}

/// An extraction tool's keychain (left undecrypted: Cellebrite's
/// `extra/KeychainDump/backup_keychain_v2.plist`; or decrypted: GrayKey's
/// `<udid>_keychain.plist`), written out as JSON in the shape an encrypted backup's volume gives its
/// own (`cellebrite::as_json`, [`decrypted_json`]); `None` for any other file.
pub fn extraction_json(bytes: &[u8]) -> Option<Vec<u8>> {
    let doc = crate::util::plist_value(bytes).ok()?;
    let top = doc.as_dictionary()?;
    let json = if top.contains_key("keychainEntries") {
        cellebrite::as_json(&doc)?
    } else {
        decrypted_json(top)?
    };
    serde_json::to_vec(&json).ok()
}

/// A decrypted keychain's `genp`/`inet`/`cert`/`keys` lists as the one list of items of a backup's
/// (`{ "items": [ { "table", <attributes>..., "v_Data" } ] }`): a date as the keychain writes it
/// (`20260102030405Z`), bytes as that volume shows them (`insert`).
fn decrypted_json(top: &plist::Dictionary) -> Option<Json> {
    use crate::filesystem::ios_backup::keychain::insert;
    let tables = ["genp", "inet", "cert", "keys"];
    let list = |table: &str| top.get(table).and_then(plist::Value::as_array);
    // One with nothing in it may not be written at all.
    tables.iter().find_map(|table| list(table))?;
    let mut items = Vec::new();
    for table in tables {
        for entry in list(table).into_iter().flatten() {
            let Some(entry) = entry.as_dictionary() else {
                continue;
            };
            let mut item = serde_json::Map::new();
            for (name, v) in entry {
                let shown = match v {
                    plist::Value::String(s) => Json::from(s.as_str()),
                    plist::Value::Boolean(b) => Json::from(*b),
                    plist::Value::Integer(i) => i.as_signed().map_or(Json::Null, Json::from),
                    plist::Value::Date(d) => {
                        Json::from(d.to_xml_format().replace(['-', ':', 'T'], ""))
                    }
                    plist::Value::Data(d) => {
                        // An OCTET STRING.
                        insert(&mut item, name, 0x04, d);
                        continue;
                    }
                    _ => continue,
                };
                item.insert(name.clone(), shown);
            }
            item.insert("table".into(), Json::from(table));
            items.push(Json::Object(item));
        }
    }
    Some(serde_json::json!({ "items": items }))
}

/// Asked of an artefact's `sibling`: the keychain of the phone its file is of, wherever the extraction
/// put it (the first of [`files_for`]).
pub const BESIDE: &str = "*keychain*";

/// The keychain files (`*keychain*.plist` or `.json`) that may be those of the phone `path` is a file
/// of: in any folder above it (beside the archive of the phone's files), in an encrypted backup's
/// `/_Backup`, beside a GrayKey ZIP (`/_GrayKey`), or in `extra/KeychainDump` beside a Cellebrite
/// extraction's `filesystem1`. The nearest first.
pub fn files_for(fs: &dyn crate::filesystem::FileSystem, path: &str) -> Vec<String> {
    /// A keychain file is read at most this big.
    const MAX_KEYCHAIN: u64 = 64 << 20;
    /// Folders above looked in at most (a store is a few levels down; an archive adds some).
    const MAX_FOLDERS: usize = 16;
    let mut folders: Vec<String> = Vec::new();
    let mut dir = path;
    while let Some((parent, _)) = dir.rsplit_once('/') {
        folders.push(if parent.is_empty() { "/" } else { parent }.to_string());
        dir = parent;
    }
    folders.truncate(MAX_FOLDERS);
    // A Cellebrite extraction keeps the phone's keychain beside its files, not in them:
    // `<extraction>/extra/KeychainDump/` where the files are `<extraction>/filesystem1/`.
    let beside: Vec<String> = folders
        .iter()
        .filter_map(|f| f.rsplit_once('/'))
        .filter(|(_, name)| name.starts_with("filesystem"))
        .map(|(root, _)| format!("{root}/extra/KeychainDump"))
        .collect();
    folders.push("/_Backup".into());
    folders.push(crate::filesystem::graykey::DIR.into());
    folders.extend(beside);
    let mut out = Vec::new();
    for folder in &folders {
        for e in fs.read_dir(folder).unwrap_or_default() {
            let lower = e.name.to_lowercase();
            if !e.is_dir
                && !e.deleted
                && lower.contains("keychain")
                && (lower.ends_with(".plist") || lower.ends_with(".json"))
                && e.logical_size <= MAX_KEYCHAIN
            {
                out.push(format!("{}/{}", folder.trim_end_matches('/'), e.name));
            }
        }
    }
    out
}

/// A generic password of the keychain: its service, its account, its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generic {
    pub service: String,
    pub account: String,
    pub secret: Vec<u8>,
}

/// Every generic password whose access group ends with `group_suffix` (an application keeping
/// several items of one account apart by their service: Photo Vault).
pub fn generic_items(bytes: &[u8], group_suffix: &str) -> Vec<Generic> {
    let text = |v: Option<&plist::Value>| -> String {
        match v {
            Some(plist::Value::String(s)) => s.clone(),
            Some(plist::Value::Data(d)) => String::from_utf8_lossy(d).into_owned(),
            _ => String::new(),
        }
    };
    if bytes.first() == Some(&b'{') {
        let Ok(doc) = serde_json::from_slice::<Json>(bytes) else {
            return Vec::new();
        };
        let field = |i: &Json, k: &str| i.get(k).and_then(Json::as_str).unwrap_or("").to_string();
        return doc
            .get("items")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter(|i| field(i, "table") == "genp" && field(i, "agrp").ends_with(group_suffix))
            .filter_map(|i| {
                Some(Generic {
                    service: field(i, "svce"),
                    account: field(i, "acct"),
                    secret: secret_bytes(i)?,
                })
            })
            .collect();
    }
    let Ok(doc) = crate::util::plist_value(bytes) else {
        return Vec::new();
    };
    if let Some(items) = cellebrite::items(&doc) {
        return items
            .filter(|i| i.table == "genp" && i.text("agrp").ends_with(group_suffix))
            .filter_map(|i| {
                Some(Generic {
                    service: i.text("svce"),
                    account: i.text("acct"),
                    secret: i.secret()?,
                })
            })
            .collect();
    }
    doc.as_dictionary()
        .and_then(|d| d.get("genp"))
        .and_then(plist::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(plist::Value::as_dictionary)
        .filter(|d| text(d.get("agrp")).ends_with(group_suffix))
        .filter_map(|d| {
            Some(Generic {
                service: text(d.get("svce")),
                account: text(d.get("acct")),
                secret: d.get("v_Data")?.as_data()?.to_vec(),
            })
        })
        .collect()
}

/// A key spec typed as a password: 96 hexadecimal digits, with or without `x'…'`.
pub fn spec_from_password(password: &str) -> Option<Vec<u8>> {
    let p = password.trim();
    let p = p
        .strip_prefix("x'")
        .and_then(|p| p.strip_suffix('\''))
        .unwrap_or(p);
    if p.len() != SPEC_LEN * 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..p.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&p[i..i + 2], 16).ok())
        .collect()
}

mod cellebrite;
#[cfg(test)]
mod tests;
