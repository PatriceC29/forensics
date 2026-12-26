//! The phone's keychain as an extraction tool writes it out undecrypted (Cellebrite's
//! `extra/KeychainDump/backup_keychain_v2.plist`): `keychainEntries`, each `{table, classKeyIdx,
//! metadata: {ciphertext, wrappedKey}, data: {ciphertext, unwrappedKey}}`, and
//! `classKeyIdxToUnwrappedMetadataClassKey`. Both ciphertexts are `NSKeyedArchiver` archives of an
//! `SFAuthenticatedCiphertext` (a 32-byte initialization vector, the ciphertext, a 16-byte
//! authentication code): AES-256-GCM with no additional data. The item's secret is opened with
//! `data.unwrappedKey`; its attributes with a key `metadata.wrappedKey` holds, itself opened with the
//! class key of `classKeyIdx`. What they hold is Apple's DER dictionary: a SET of SEQUENCEs of a
//! UTF8String name and a value (`acct`, `agrp`, `svce`; `v_Data` is the secret).

use aes_gcm::aead::consts::{U16, U32};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use plist::Value;
use std::collections::HashMap;

type Gcm16 = aes_gcm::AesGcm<aes::Aes256, U16>;
type Gcm32 = aes_gcm::AesGcm<aes::Aes256, U32>;

/// The parts of an archived `SFAuthenticatedCiphertext`.
pub(super) fn parts(archive: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let doc = crate::util::plist_value(archive).ok()?;
    let top = doc.as_dictionary()?;
    let objects = top.get("$objects")?.as_array()?;
    let root_uid = top.get("$top")?.as_dictionary()?.get("root")?;
    let resolve = |v: &Value| -> Option<Value> {
        match v {
            Value::Uid(u) => objects.get(usize::try_from(u.get()).ok()?).cloned(),
            other => Some(other.clone()),
        }
    };
    let root = resolve(root_uid)?;
    let root = root.as_dictionary()?;
    let data =
        |name: &str| -> Option<Vec<u8>> { resolve(root.get(name)?)?.as_data().map(<[u8]>::to_vec) };
    Some((
        data("SFInitializationVector")?,
        data("SFCiphertext")?,
        data("SFAuthenticationCode")?,
    ))
}

/// Decrypts an archived `SFAuthenticatedCiphertext` with `key`.
pub(super) fn open(archive: &[u8], key: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let (iv, ct, tag) = parts(archive)?;
    let mut sealed = ct;
    sealed.extend_from_slice(&tag);
    let (iv, payload) = (iv.as_slice(), Payload { msg: &sealed, aad });
    match iv.len() {
        16 => Gcm16::new_from_slice(key)
            .ok()?
            .decrypt(iv.try_into().ok()?, payload)
            .ok(),
        32 => Gcm32::new_from_slice(key)
            .ok()?
            .decrypt(iv.try_into().ok()?, payload)
            .ok(),
        12 => Aes256Gcm::new_from_slice(key)
            .ok()?
            .decrypt(iv.try_into().ok()?, payload)
            .ok(),
        _ => None,
    }
}

/// An element of DER at the start of `b`: its tag, its content, the rest.
fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        // A length of more than three bytes is more than any item holds.
        if n == 0 || n > 3 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |l, &x| (l << 8) | usize::from(x));
        (len, &rest[n..])
    };
    (len <= rest.len()).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The pairs of a DER dictionary (`SET { SEQUENCE { UTF8String name, value } ... }`): the name, the
/// value's tag and its content. A malformed pair ends the list.
pub(super) fn dictionary(der: &[u8]) -> HashMap<String, (u8, Vec<u8>)> {
    /// Pairs read at most.
    const MAX_PAIRS: usize = 512;
    let mut out = HashMap::new();
    let Some((0x31, mut rest, _)) = element(der) else {
        return out;
    };
    while !rest.is_empty() && out.len() < MAX_PAIRS {
        let Some((0x30, pair, after)) = element(rest) else {
            break;
        };
        rest = after;
        let Some((0x0c, name, value)) = element(pair) else {
            break;
        };
        let Some((tag, content, _)) = element(value) else {
            break;
        };
        if let Ok(name) = std::str::from_utf8(name) {
            out.insert(name.to_string(), (tag, content.to_vec()));
        }
    }
    out
}

/// The table an item is of: the one the tool states when the item has the attribute only that table's have, else
/// the first whose own it has. The one stated is at times another's: on a real iPhone 11, ten certificates stated as
/// generic passwords, 55 keys as internet ones.
fn table_of(stated: &str, attributes: &HashMap<String, (u8, Vec<u8>)>) -> String {
    let has = |own: &str| attributes.get(own).is_some_and(|(_, v)| !v.is_empty());
    let of: Vec<&str> = [
        ("kcls", "keys"),
        ("slnr", "cert"),
        ("svce", "genp"),
        ("srvr", "inet"),
    ]
    .into_iter()
    .filter(|(own, _)| has(own))
    .map(|(_, table)| table)
    .collect();
    let table = match of.contains(&stated) {
        true => stated,
        false => of.first().unwrap_or(&stated),
    };
    table.to_string()
}

/// An item of a keychain, as far as its keys open it.
pub(super) struct Item {
    pub table: String,
    class: Option<i64>,
    /// `acct`, `agrp`, `svce`...: the DER tag and the content; `None`: they stay closed.
    attributes: Option<HashMap<String, (u8, Vec<u8>)>>,
    /// `v_Data`, likewise; `Some(None)`: the item opens and has no secret (38 of the 678 generic passwords of a real
    /// iPhone).
    secret: Option<Option<(u8, Vec<u8>)>>,
}

impl Item {
    /// The attribute `name` as text (empty: the item has none).
    pub fn text(&self, name: &str) -> String {
        let value = self.attributes.as_ref().and_then(|a| a.get(name));
        value.map_or_else(String::new, |(_, v)| {
            String::from_utf8_lossy(v).into_owned()
        })
    }

    pub fn secret(self) -> Option<Vec<u8>> {
        self.secret.flatten().map(|(_, content)| content)
    }
}

/// The items of the keychain `doc`, each opened when it is asked for; `None` when it is no such keychain.
pub(super) fn items(doc: &Value) -> Option<impl Iterator<Item = Item> + '_> {
    let top = doc.as_dictionary()?;
    let class_keys = top
        .get("classKeyIdxToUnwrappedMetadataClassKey")?
        .as_dictionary()?;
    let entries = top.get("keychainEntries")?.as_array()?;
    let bytes = |d: Option<&plist::Dictionary>, k: &str| -> Option<Vec<u8>> {
        Some(d?.get(k)?.as_data()?.to_vec())
    };
    let entries = entries.iter().filter_map(Value::as_dictionary);
    Some(entries.map(move |entry| {
        let class = entry.get("classKeyIdx").and_then(Value::as_signed_integer);
        let meta = entry.get("metadata").and_then(Value::as_dictionary);
        let data = entry.get("data").and_then(Value::as_dictionary);
        let attributes = class.and_then(|c| {
            let class_key = class_keys.get(&c.to_string())?.as_data()?;
            let key = open(&bytes(meta, "wrappedKey")?, class_key, b"")?;
            let plain = open(&bytes(meta, "ciphertext")?, &key, b"")?;
            Some(dictionary(&plain))
        });
        let secret = bytes(data, "ciphertext")
            .zip(bytes(data, "unwrappedKey"))
            .and_then(|(sealed, key)| open(&sealed, &key, b""))
            .map(|plain| dictionary(&plain).remove("v_Data"));
        let stated = entry.get("table").and_then(Value::as_string);
        let table = table_of(
            stated.unwrap_or_default(),
            attributes.as_ref().unwrap_or(&HashMap::new()),
        );
        Item {
            table,
            class,
            attributes,
            secret,
        }
    }))
}

/// The keychain `doc` written out in the clear, in the shape an encrypted backup's volume writes
/// its own (`filesystem::ios_backup::keychain`, read by the `ios.keychain` artefact): `{ "items":
/// [ { "table", "class", <attributes>..., "v_Data" } ], "closed": { "<table>:<class>": n } }` --
/// each value as that volume shows it (`insert`). An item whose attributes and secret both stay closed is
/// counted; one whose secret alone does says so (`"v_Data": null`).
pub(super) fn as_json(doc: &Value) -> Option<serde_json::Value> {
    use crate::filesystem::ios_backup::keychain::insert;
    use serde_json::{Map, Value as Json};
    let mut listed = Vec::new();
    let mut closed: Map<String, Json> = Map::new();
    for item in items(doc)? {
        if item.attributes.is_none() && item.secret.is_none() {
            let key = format!("{}:{}", item.table, item.class.unwrap_or(-1));
            let n = closed.get(&key).and_then(Json::as_u64).unwrap_or(0) + 1;
            closed.insert(key, Json::from(n));
            continue;
        }
        let mut out = Map::new();
        for (name, (tag, content)) in item.attributes.into_iter().flatten() {
            insert(&mut out, &name, tag, &content);
        }
        // What is this application's own comes after the attributes: none of them takes its place.
        out.remove("v_Data");
        match item.secret {
            Some(Some((tag, content))) => insert(&mut out, "v_Data", tag, &content),
            Some(None) => {}
            None => {
                out.insert("v_Data".into(), Json::Null);
            }
        }
        out.insert("table".into(), Json::from(item.table));
        out.insert("class".into(), Json::from(item.class));
        listed.push(Json::Object(out));
    }
    Some(serde_json::json!({ "items": listed, "closed": closed }))
}
