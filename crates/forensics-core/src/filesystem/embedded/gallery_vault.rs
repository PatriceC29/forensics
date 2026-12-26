//! GalleryVault (`com.thinkyeah.galleryvault`, a vault of hidden pictures and files): the files the
//! application keeps in `<storage>/.galleryvault_DoNotDelete_<n>/files/<xx>/<uuid>` and its own database
//! `backup/gv_db.dat`. Read from the application's code (`FileTailOperatorV1`, `LocalDecryptInputStreamV1`,
//! `ThinkSecurity`) and checked on a real extraction.
//!
//! **A vault file is the original file disguised, with its description at its end**:
//!
//! ```text
//! [ the file's bytes, its first `head_len` bytes replaced by a PNG stub ]  (`size` bytes)
//! ">>tyfs>>"
//! [ the real first `head_len` bytes, scrambled ]
//! [ tail: head_len (8, big-endian) | size (8) | full (1) | DES(key) len (8)... ]
//! ```
//!
//! more exactly, from the end: `"<<tyfs<<"`, `01 01`, the metadata's length (8) and the metadata (a JSON
//! -- `name`, `uuid`, `create_time_utc` -- under DES), the key's length (8) and the key (a few bytes,
//! under DES), `full` (1 byte), `size` (8), `head_len` (8). **The scrambling of a byte at position `i` of
//! the plain file is `b ^ key[i % key.len()] ^ (i as u8)`**; only the first `head_len` bytes are
//! scrambled -- the rest sits at the same place in the file as it was, unless `full` is set (the
//! database): it is then scrambled the same way, `i` being its position in the plain file.
//!
//! **The DES key of the tail is the application's own constant**: its code decrypts the string
//! `5283CBBD2FE1AAF43503D1DDD64DFDD6` with the key `good_gv0` (the text `good_gv` padded with `0` to the
//! 8 bytes DES takes) and gets `tianxiawuzei`; the key is then the first 8 bytes of it, `tianxiaw`. It is
//! the same on every phone: nothing here is a password.

use std::sync::Arc;

use des::cipher::{Array, BlockCipherDecrypt, KeyInit};

use super::super::archive::{Content, Item};
use super::{element, field};
use crate::datasource::{DataSource, SourceMetadata};

/// The mark before the scrambled head, and the mark that ends the file.
const HEAD_MARK: &[u8; 8] = b">>tyfs>>";
const TAIL_MARK: &[u8; 8] = b"<<tyfs<<";
/// What the application decrypts to get its DES secret, and the key that does it.
const SECRET_SEALED: [u8; 16] = [
    0x52, 0x83, 0xCB, 0xBD, 0x2F, 0xE1, 0xAA, 0xF4, 0x35, 0x03, 0xD1, 0xDD, 0xD6, 0x4D, 0xFD, 0xD6,
];
const SECRET_KEY: &[u8; 8] = b"good_gv0";
/// The metadata of a file is at most this big; a key, a few bytes.
const MAX_METADATA: u64 = 1 << 20;
const MAX_KEY: u64 = 64;
/// A vault file is rebuilt in memory only up to this size when it is shown whole.
const MAX_HEAD: u64 = 64 << 20;

/// One block of DES (ECB) opened.
fn des_block(key: &[u8; 8], block: &[u8]) -> Option<[u8; 8]> {
    let mut buf = Array::from(<[u8; 8]>::try_from(block).ok()?);
    des::Des::new(&Array::from(*key)).decrypt_block(&mut buf);
    Some(buf.into())
}

/// DES in ECB mode with PKCS#5 padding, as Java's `Cipher.getInstance("DES")` does.
fn des_open(key: &[u8; 8], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(8) {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(8) {
        out.extend(des_block(key, block)?);
    }
    let pad = usize::from(*out.last()?);
    (1..=8).contains(&pad).then_some(())?;
    let keep = out.len().checked_sub(pad)?;
    out[keep..]
        .iter()
        .all(|b| usize::from(*b) == pad)
        .then_some(())?;
    out.truncate(keep);
    Some(out)
}

/// The application's DES key for tails: the first 8 bytes of the string its code decrypts.
fn tail_key() -> Option<[u8; 8]> {
    let secret = des_open(SECRET_KEY, &SECRET_SEALED)?;
    // The key is the text padded with `0` to 16 characters; DES takes its first 8 bytes.
    let mut text = secret;
    text.resize(16, b'0');
    text[..8].try_into().ok()
}

/// What a vault file says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tail {
    /// The file's own name, its identifier and its creation (milliseconds since 1970), when the
    /// metadata says.
    pub name: Option<String>,
    pub uuid: Option<String>,
    pub created_ms: Option<i64>,
    key: Vec<u8>,
    /// Bytes of the plain file that are scrambled and kept after the mark.
    head_len: u64,
    /// The plain file's size.
    pub size: u64,
    /// The whole file is scrambled, not only its head.
    full: bool,
}

fn be64(source: &dyn DataSource, at: u64) -> Option<u64> {
    let b = source.read_range(at..at.checked_add(8)?).ok()?;
    Some(u64::from_be_bytes(b.as_slice().try_into().ok()?))
}

/// The tail of the vault file `source`, `None` for anything else.
pub fn read_tail(source: &dyn DataSource) -> Option<Tail> {
    let len = source.len();
    if len < 64 {
        return None;
    }
    let end = len - 8;
    if source.read_range(end..len).ok()? != TAIL_MARK {
        return None;
    }
    // `01 01` before the mark: the tail's version.
    let versions = source.read_range(end - 2..end).ok()?;
    if versions != [1, 1] {
        return None;
    }
    let mut at = end - 2;
    let meta_len = be64(source, at.checked_sub(8)?)?;
    at -= 8;
    if meta_len > MAX_METADATA {
        return None;
    }
    let meta_at = at.checked_sub(meta_len)?;
    let meta = source.read_range(meta_at..at).ok()?;
    at = meta_at;
    let key_len = be64(source, at.checked_sub(8)?)?;
    at -= 8;
    if key_len == 0 || key_len > MAX_KEY || key_len % 8 != 0 {
        return None;
    }
    let key_at = at.checked_sub(key_len)?;
    let sealed_key = source.read_range(key_at..at).ok()?;
    at = key_at;
    let full = source.read_range(at.checked_sub(1)?..at).ok()?.first() == Some(&1);
    at -= 1;
    let size = be64(source, at.checked_sub(8)?)?;
    at -= 8;
    let head_len = be64(source, at.checked_sub(8)?)?;
    let des_key = tail_key()?;
    let key = des_open(&des_key, &sealed_key)?;
    if key.is_empty() || head_len > size || size > len || head_len > MAX_HEAD {
        return None;
    }
    // The scrambled head sits after the mark that follows the `size` first bytes.
    let mark_at = size;
    if source.read_range(mark_at..mark_at + 8).ok()? != HEAD_MARK
        || mark_at + 8 + head_len > at.saturating_sub(8)
    {
        return None;
    }
    let (mut name, mut uuid, mut created_ms) = (None, None, None);
    if !meta.is_empty() {
        if let Some(j) = des_open(&des_key, &meta)
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        {
            name = j.get("name").and_then(|v| v.as_str()).map(str::to_string);
            uuid = j.get("uuid").and_then(|v| v.as_str()).map(str::to_string);
            created_ms = j
                .get("create_time_utc")
                .and_then(serde_json::Value::as_i64)
                .filter(|t| *t > 0);
        }
    }
    Some(Tail {
        name,
        uuid,
        created_ms,
        key,
        head_len,
        size,
        full,
    })
}

/// A scrambled byte at position `i` of the plain file.
fn unscramble(key: &[u8], b: u8, i: u64) -> u8 {
    b ^ key[(i % key.len() as u64) as usize] ^ (i as u8)
}

/// The plain file, read at random from the vault file.
pub struct Plain {
    source: Arc<dyn DataSource>,
    tail: Tail,
    meta: SourceMetadata,
}

impl Plain {
    pub fn new(source: Arc<dyn DataSource>, tail: Tail, name: &str) -> Self {
        let mut meta = source.metadata().clone();
        meta.display_name = name.to_string();
        meta.size = tail.size;
        meta.readonly_verified = true;
        Plain { source, tail, meta }
    }
}

impl DataSource for Plain {
    fn len(&self) -> u64 {
        self.tail.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.tail.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        let t = &self.tail;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            // The scrambled head is after the mark; the rest is in place.
            let (from, n, scrambled) = if pos < t.head_len {
                let n = (t.head_len - pos).min((want - done) as u64) as usize;
                (size + 8 + pos, n, true)
            } else {
                (pos, want - done, t.full)
            };
            let bytes = self.source.read_range(from..from + n as u64)?;
            if bytes.len() != n {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vault file cut short",
                ));
            }
            for (k, b) in bytes.iter().enumerate() {
                buf[done + k] = if scrambled {
                    unscramble(&t.key, *b, pos + k as u64)
                } else {
                    *b
                };
            }
            done += n;
        }
        Ok(want)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.meta
    }
}

/// Whether `source` is a vault file (its tail is read and its DES key opens).
pub fn sniff(source: &dyn DataSource) -> bool {
    read_tail(source).is_some()
}

/// The plain file of the vault file `source`, as the one element of a container: named as its metadata says
/// (else by its identifier).
pub(super) fn items(source: &Arc<dyn DataSource>) -> Option<Vec<Item>> {
    let tail = read_tail(source.as_ref())?;
    let name = tail
        .name
        .clone()
        .map(|n| n.replace(['/', '\\'], "_"))
        .filter(|n| !n.is_empty())
        .or_else(|| tail.uuid.clone())
        .unwrap_or_else(|| "vault-file".to_string());
    let mut fields = vec![field("Embedded in", "GalleryVault (hidden file)")];
    if let Some(u) = &tail.uuid {
        fields.push(field("Vault identifier", u.clone()));
    }
    if let Some(t) = tail.created_ms.and_then(crate::util::unix_millis_text) {
        fields.push(field("Created (UTC)", t));
    }
    let (src, label, size) = (Arc::clone(source), name.clone(), tail.size);
    let content = Content::Lazy(Box::new(move || {
        Ok(Box::new(Plain::new(Arc::clone(&src), tail.clone(), &label)) as Box<dyn DataSource>)
    }));
    Some(vec![element(name, size, content, fields)])
}

#[cfg(test)]
mod tests;

/// Test helpers other modules' tests use (a plain file under the application's disguise).
#[cfg(test)]
pub mod tests_support {
    pub fn disguise(plain: &[u8]) -> Vec<u8> {
        super::tests::disguise_for_tests(plain)
    }
}
