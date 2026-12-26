//! Proton Mail for iOS (`ch.protonmail.protonmail`): what opens its store.
//!
//! The application protects what it keeps with **its main key** (ProtonCore's `Keymaker`): 32 bytes, in
//! the keychain as the generic password `NoneProtection` of the access group `…ch.protonmail.protonmail`
//! when the user set no PIN (a PIN or Face ID wraps it otherwise: not opened here). A value "locked" with it
//! (`Locked<T>`) is **`IV (16) | AES-256-CTR`** (GopenPGP's `subtle` primitives) of a property list --
//! `[T]` for a string or data, `T` for a structure:
//!
//! - the Core Data store's transformable fields (`ZMESSAGE.ZTITLE`, `ZSENDER`, `ZTOLIST`...,
//!   `ZATTACHMENT.ZFILENAME`, `ZMIMETYPE`): `[String]`;
//! - the app group's preferences (`group.ch.protonmail.protonmail.plist`): `usersInfoKeyProtectedWithMainKey`
//!   and `authKeychainStoreKeyProtectedWithMainKey`, `[Data]` of `NSKeyedArchiver` archives -- the account's
//!   OpenPGP keys (`privateKey`, armored; an address key with its `Key.Token`, a message to the user's key
//!   whose words are that key's passphrase) and **the keys' passphrase** (`AuthCredential.Password`: what the
//!   mailbox password made, 31 characters).
//!
//! The messages' bodies are OpenPGP messages to the address keys (`mail::pgp`).

use plist::Value;

use super::pgp::KeyRing;
use crate::keyed_archive::KeyedArchive;

/// The keychain's access group of the application (its end).
pub const KEYCHAIN_GROUP: &str = "ch.protonmail.protonmail";
/// The account of the main key when no PIN protects it.
pub const MAIN_KEY_ACCOUNT: &str = "NoneProtection";
const IV: usize = 16;
/// A locked value opened at most.
const MAX_LOCKED: usize = 64 << 20;

/// A value locked with `key`: the property list it holds.
pub fn unlock(data: &[u8], key: &[u8]) -> Option<Value> {
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
    if key.len() != 32 || data.len() <= IV || data.len() > MAX_LOCKED {
        return None;
    }
    let key: [u8; 32] = key.try_into().ok()?;
    let cipher = aes::Aes256::new(&Array::from(key));
    // CTR: the counter is the IV, a 128-bit big-endian number, one block of key stream per value.
    let mut counter = u128::from_be_bytes(data[..IV].try_into().ok()?);
    let mut plain = Vec::with_capacity(data.len() - IV);
    for chunk in data[IV..].chunks(16) {
        let mut stream = Array::from(counter.to_be_bytes());
        cipher.encrypt_block(&mut stream);
        plain.extend(chunk.iter().zip(stream.iter()).map(|(c, k)| c ^ k));
        counter = counter.wrapping_add(1);
    }
    crate::util::plist_value(plain).ok()
}

/// A string locked with `key` (`Locked<String>`: a list of one string).
pub fn unlock_string(data: &[u8], key: &[u8]) -> Option<String> {
    match unlock(data, key)? {
        Value::Array(a) => a.into_iter().find_map(|v| v.into_string()),
        Value::String(s) => Some(s),
        _ => None,
    }
}

/// The archives of a locked `[Data]`.
fn archives(data: &[u8], key: &[u8]) -> Vec<Value> {
    let Some(Value::Array(items)) = unlock(data, key) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|v| v.into_data())
        .filter_map(|d| crate::util::plist_value(d).ok())
        .collect()
}

/// The objects of an archive.
fn objects(archive: &Value) -> impl Iterator<Item = &Value> {
    archive
        .as_dictionary()
        .and_then(|d| d.get("$objects"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The account's keys, opened.
pub struct Keys {
    /// The user's and the addresses' keys, unlocked.
    pub ring: KeyRing,
    /// The account's name (`AuthCredential.UserName`).
    pub account: Option<String>,
    /// How many keys there were, and how many opened.
    pub found: usize,
    pub opened: usize,
}

/// The keys the app group's preferences (`prefs`, a property list) hold, opened with `main_key`.
pub fn keys(prefs: &[u8], main_key: &[u8]) -> Option<Keys> {
    let doc = crate::util::plist_value(prefs).ok()?;
    let dict = doc.as_dictionary()?;
    let locked = |name: &str| dict.get(name).and_then(Value::as_data);
    // The keys' passphrase and the account.
    let (mut passphrase, mut account) = (None, None);
    for a in archives(
        locked("authKeychainStoreKeyProtectedWithMainKey")?,
        main_key,
    ) {
        let Some(ka) = KeyedArchive::new(&a) else {
            continue;
        };
        for obj in objects(&a) {
            if obj
                .as_dictionary()
                .is_some_and(|d| d.contains_key("AuthCredential.Password"))
            {
                passphrase = passphrase.or(ka.string(ka.field(obj, "AuthCredential.Password")));
                account = account.or(ka.string(ka.field(obj, "AuthCredential.UserName")));
            }
        }
    }
    let passphrase = passphrase?;
    // Every key of the account: `(armored key, its token)`.
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    for a in archives(locked("usersInfoKeyProtectedWithMainKey")?, main_key) {
        let Some(ka) = KeyedArchive::new(&a) else {
            continue;
        };
        for obj in objects(&a) {
            if !obj
                .as_dictionary()
                .is_some_and(|d| d.contains_key("Key.Token"))
            {
                continue;
            }
            let Some(key) = ka
                .string(ka.field(obj, "privateKey"))
                .filter(|k| k.contains("BEGIN PGP PRIVATE KEY"))
            else {
                continue;
            };
            let token = ka
                .string(ka.field(obj, "Key.Token"))
                .filter(|t| t.contains("BEGIN PGP MESSAGE"));
            if !found.iter().any(|(k, _)| *k == key) {
                found.push((key, token));
            }
        }
    }
    // The user's keys open with the passphrase; an address key with the words of its token, which
    // the user's key opens (an older address key, with the passphrase itself).
    let mut user = KeyRing::default();
    for (k, t) in &found {
        if t.is_none() {
            user.add(k.as_bytes(), "user key");
        }
    }
    let user = user.unlocked(std::slice::from_ref(&passphrase));
    let publics = super::pgp::PublicRing::default();
    let mut ring = KeyRing::default();
    let mut opened = 0;
    for (k, t) in &found {
        let mut one = KeyRing::default();
        if one.add(k.as_bytes(), "Proton Mail") == 0 {
            continue;
        }
        let mut tries = vec![passphrase.clone()];
        if let Some(words) = t
            .as_ref()
            .and_then(|t| user.decrypt(t.as_bytes(), &[], &publics).ok())
            .and_then(|d| String::from_utf8(d.plaintext).ok())
        {
            tries.insert(0, words);
        }
        let one = one.unlocked(&tries);
        if one.keys().count() > 0 {
            opened += 1;
        }
        ring.merge(one);
    }
    Some(Keys {
        ring,
        account,
        found: found.len(),
        opened,
    })
}

#[cfg(test)]
mod tests;
