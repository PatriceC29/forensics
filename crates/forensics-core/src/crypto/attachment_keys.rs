//! The keys of the attachments an instant messenger keeps encrypted on disk
//! (Signal Desktop: each file of `attachments.noindex/` has its own `localKey`,
//! kept in the message that names it). The application publishes them from
//! the case's messages whenever a case opens or a Messageries run ends, and
//! the container reader of such a file (`filesystem::embedded`) finds its key
//! here by the file's name -- a hash of its content, so one name is one file.
//! One case is open at a time, so one table is enough.

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

/// The `att_key` of a message whose file is the body of a Chromium cache entry
/// (WhatsApp Desktop's media cache): there is no key, the entry is only to be
/// opened as a container.
pub const IN_CACHE: &str = "simple-cache";

/// What opens one attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The 64 bytes of the `localKey`: the AES-256 key, then the HMAC key; none
    /// for a file in a cache entry ([`IN_CACHE`]); 80 for a WhatsApp media
    /// (`messenger::whatsapp_desktop::media`); 48 for a Snapchat memory (key, IV).
    pub key: Vec<u8>,
    /// The plain size: the file ends with padding.
    pub size: u64,
    /// What the application called the file, when it says.
    pub title: Option<String>,
    /// A body kept inside a block file of Chromium's cache (`data_<n>`) rather
    /// than in a file of its own.
    pub block: Option<Block>,
    /// The vault whose picture it is (`Private Photo Vault`, `KeepSafe`), when the key's length does not
    /// tell the application: **such a key opens a file only once the plain file is seen to be a picture or
    /// a video** -- a file of another vault, or of anything else, may have the same name.
    pub app: Option<&'static str>,
    /// The `Content-Encoding` of a body of a browser's HTTP cache ([`HTTP_CACHE`]),
    /// undone when it is read (gzip, Brotli...).
    pub encoding: Option<String>,
}

/// The `app` of a body of a browser's own HTTP cache: a response, kept as the
/// page received it (never a messenger's media).
pub const HTTP_CACHE: &str = "HTTP cache";

/// Where a body is in a block file of Chromium's cache, and the SHA-256 of
/// its bytes there: a block file of another cache (every cache has its
/// `data_3`) holds other bytes at the same place, and is told apart by them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub start: u64,
    pub len: u64,
    pub digest: [u8; 32],
}

/// The `att_key` of a message whose file is a body in a block file:
/// `block:<start>:<len>:<SHA-256 hex>[:<keys, base64>]`.
pub const BLOCK_PREFIX: &str = "block:";

/// The `att_key` of a body at `start..start + len` of a block file, whose
/// bytes hash to `digest`, and its keys when it is encrypted.
pub fn block_key(start: u64, len: u64, digest: &[u8; 32], keys: Option<&[u8]>) -> String {
    use base64::Engine;
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let mut out = format!("{BLOCK_PREFIX}{start}:{len}:{hex}");
    if let Some(k) = keys {
        out.push(':');
        out.push_str(&base64::engine::general_purpose::STANDARD.encode(k));
    }
    out
}

/// What [`block_key`] wrote: the place and digest, and the keys (none when the
/// body is plain).
pub fn parse_block_key(text: &str) -> Option<(Block, Vec<u8>)> {
    use base64::Engine;
    let mut parts = text.trim().strip_prefix(BLOCK_PREFIX)?.split(':');
    let start = parts.next()?.parse().ok()?;
    let len = parts.next()?.parse().ok()?;
    let hex = parts.next()?;
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut digest = [0u8; 32];
    for (i, d) in digest.iter_mut().enumerate() {
        *d = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    let keys = match parts.next() {
        Some(k) => base64::engine::general_purpose::STANDARD.decode(k).ok()?,
        None => Vec::new(),
    };
    Some((Block { start, len, digest }, keys))
}

/// The name a body in the block file `file` is kept under in the table: one
/// per place and content, never confused with a file's own name.
pub fn block_name(file: &str, block: &Block) -> String {
    let hex: String = block.digest[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{file}@{}@{hex}", block.start)
}

/// The table: **every entry of a name**, in the order published (two vaults of a case may both have a
/// file of that name).
static KEYS: RwLock<Option<HashMap<String, Vec<Entry>>>> = RwLock::new(None);

/// Replaces the table (by file name, one entry each).
pub fn set(entries: HashMap<String, Entry>) {
    set_all(entries);
}

/// Replaces the table with `entries`, a name possibly several times: none replaces another.
pub fn set_all(entries: impl IntoIterator<Item = (String, Entry)>) {
    let mut table: HashMap<String, Vec<Entry>> = HashMap::new();
    for (name, e) in entries {
        let all = table.entry(name).or_default();
        if !all.contains(&e) {
            all.push(e);
        }
    }
    *KEYS.write().unwrap_or_else(PoisonError::into_inner) = Some(table);
}

/// For the tests: the table is the process's, and tests run together -- a test that fills it holds this
/// for its whole run.
#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Empties it (the case closed).
pub fn clear() {
    *KEYS.write().unwrap_or_else(PoisonError::into_inner) = None;
}

/// The bodies kept in a block file named `file` (of any cache of the case:
/// the caller keeps those whose bytes are the digest's), in the file's order.
pub fn in_block_file(file: &str) -> Vec<(String, Entry)> {
    let prefix = format!("{file}@");
    let mut out: Vec<(String, Entry)> = KEYS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|t| {
            t.iter()
                .filter(|(n, _)| n.starts_with(&prefix))
                .flat_map(|(n, all)| all.iter().map(move |e| (n, e)))
                .filter(|(_, e)| e.block.is_some())
                .map(|(n, e)| (n.clone(), e.clone()))
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|(n, e)| (e.block.as_ref().map(|b| b.start), n.clone()));
    out
}

/// The entry of the file named `name` (the first published, when there are several: [`get_all`]).
pub fn get(name: &str) -> Option<Entry> {
    get_all(name).into_iter().next()
}

/// Every entry of the file named `name`.
pub fn get_all(name: &str) -> Vec<Entry> {
    KEYS.read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .and_then(|t| t.get(name).cloned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_key_reads_back_what_it_says() {
        let block = Block {
            start: 8192 + 4096,
            len: 15_450,
            digest: [0xab; 32],
        };
        let plain = block_key(block.start, block.len, &block.digest, None);
        assert_eq!(parse_block_key(&plain), Some((block.clone(), Vec::new())));
        let keyed = block_key(block.start, block.len, &block.digest, Some(&[7; 80]));
        assert_eq!(parse_block_key(&keyed), Some((block.clone(), vec![7; 80])));
        assert!(block_name("data_3", &block).starts_with("data_3@12288@abab"));
        for bad in ["", "block:", "block:1:2:zz", "simple-cache", "block:1:2:ab"] {
            assert_eq!(parse_block_key(bad), None, "{bad}");
        }
    }
}
