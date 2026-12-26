//! A Signal Desktop attachment (`attachments.noindex/<xx>/<sha256>`) is
//! encrypted with a key of its own (`localKey` in the message that names it,
//! `crypto::attachment_keys`): `IV (16) | AES-256-CBC ciphertext | HMAC-SHA-256
//! (32)` over IV and ciphertext, the plain file followed by zeros up to the
//! cipher's size. Shown here as a container of one element, the plain file,
//! which is read at random (CBC needs only the block before): nothing is
//! decrypted before it is read, nor kept.
//!
//! A Snapchat memory (`messenger::snapchat_memories`) is read the same way again: a 48-byte key (cipher
//! key, IV), AES-256-CBC from the file's start, no MAC; the plain file may begin 8 bytes in (those
//! 8 bytes are not the picture's: told by the magic number that follows).
//!
//! A Threema file on Android (`messenger::threema_android`) is read the same way again: the 32-byte
//! master key, `IV (16) | AES-256-CBC (PKCS#7)`, no MAC; its plain size is told by the padding.
//!
//! A Private Photo Vault picture on an iPhone (`artifacts::ios_photo_vault`, `PPV_Pics/<id>.<ext>`) is read
//! the same way as Threema's: the item's 32-byte key, `IV (16) | AES-256-CBC (PKCS#7)`.
//!
//! A Wickr file on an iPhone (`messenger::wickr`, `<app group>/downloads/<guid>`) is read the same way
//! once more: the 33-byte key of the message that names it, `cipher (0) | IV (12) | tag (16) |
//! AES-256-GCM ciphertext`; GCM authenticates the whole, so it is opened whole (up to
//! [`WICKR_MAX`]) and kept for the reads.
//!
//! A Silent Phone SCloud object (`messenger::silent_phone`, named by its locator in the application's
//! cache) is read the same way once more: a 34-byte key (`SC`, the AES-128 key, the IV), AES-128-CBC
//! from the file's start; the plain object is a header (`SCld`, the lengths), metadata, then the data --
//! what is shown. Objects are small (a segment is a fraction of a file): opened whole.
//!
//! A WhatsApp media its web view cached encrypted (`f_<n>` of the HTTP cache,
//! `messenger::whatsapp_desktop::media`) is read the same way: an 80-byte key
//! (cipher key, IV, MAC key), the ciphertext from the file's start, a 10-byte
//! MAC at its end.

use std::sync::Arc;

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::super::archive::{Content, Item};
use super::{element, field};
use crate::crypto::attachment_keys::{self, Entry};
use crate::datasource::{DataSource, SourceMetadata};
use crate::error::ForensicsError;
use crate::messenger::snapchat_memories::KEY_LEN as SNAP_KEYS_LEN;
use crate::messenger::whatsapp_desktop::media as whatsapp;

/// Threema Android's key: the master key alone.
const THREEMA_KEY_LEN: usize = 32;
/// Wickr's key: the cipher (0, AES-256-GCM), then 32 bytes.
const WICKR_KEY_LEN: usize = 33;
/// Wire Android's key: `WIR`, then the AES-256 key of an asset (`IV | AES-256-CBC`, PKCS#7).
const WIRE_KEY_LEN: usize = crate::messenger::wire_android::KEY_LEN;
/// IV, tag and cipher byte a Wickr file adds to the plain one.
const WICKR_OVERHEAD: u64 = 29;
/// A listed Wickr file keeps its decryption for its first read up to this size.
const WICKR_KEEP_UP_TO: u64 = 4 << 20;
/// A Wickr file is opened whole up to this size.
const WICKR_MAX: u64 = 256 << 20;
/// Silent Phone's SCloud key: `SC`, AES-128 key, IV.
const SCLOUD_KEY_LEN: usize = crate::messenger::silent_phone::SCLOUD_KEY_LEN;
const BLOCK: usize = 16;
const MAC: usize = 32;
/// A file up to this size has its HMAC checked when it is opened (a bigger
/// one is read for nothing but this); a wrong key is told apart from a damaged
/// file that way.
const VERIFY_UP_TO: u64 = 64 << 20;

/// The plain file inside `source`, if `name` is an attachment the case holds
/// the key of and the key fits.
pub(super) fn items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name?;
    let entry = chosen(source, attachment_keys::get_all(name))?;
    // A Wickr file is opened -- GCM's tag checked -- to be listed: a wrong key or a damaged file is
    // left out. A small one keeps that decryption for its first read; a bigger one is decrypted
    // again when read (a listed container may stay cached: its plain text is not held for it).
    if is_whole(entry.key.len()) {
        let plain = whole_plain(source.as_ref(), &entry.key)?;
        let shown = shown_name(&entry, name);
        let size = plain.len() as u64;
        let first = std::sync::Mutex::new((size <= WICKR_KEEP_UP_TO).then_some(plain));
        let (src, label) = (Arc::clone(source), shown.clone());
        let origin = origin(&entry);
        let content = Content::Lazy(Box::new(move || {
            let kept = first
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            // Either way the same source: the encrypted file's properties, the plain bytes.
            Ok(Box::new(match kept {
                Some(p) => Decrypted::kept(Arc::clone(&src), &label, p),
                None => Decrypted::new(Arc::clone(&src), &entry, &label)?,
            }) as Box<dyn DataSource>)
        }));
        return Some(vec![element(
            shown,
            size,
            content,
            vec![field("Embedded in", origin)],
        )]);
    }
    fits(source, &entry)?;
    let shown = shown_name(&entry, name);
    let origin = origin(&entry);
    // A memory is as long as its ciphertext, less what precedes the picture.
    let size = if entry.key.len() == SNAP_KEYS_LEN {
        source.len() - memory_skip(source.as_ref(), &entry.key)?
    } else if entry.key.len() == SCLOUD_KEY_LEN {
        scloud_size(source.as_ref(), &entry.key)?
    } else if entry.key.len() == THREEMA_KEY_LEN {
        threema_size(source.as_ref(), &entry.key)?
    } else {
        entry.size
    };
    let (src, label) = (Arc::clone(source), shown.clone());
    let content = Content::Lazy(Box::new(move || {
        Ok(Box::new(Decrypted::new(Arc::clone(&src), &entry, &label)?) as Box<dyn DataSource>)
    }));
    Some(vec![element(
        shown,
        size,
        content,
        vec![field("Embedded in", origin)],
    )])
}

/// The entry that opens `source` among those of its name: **a vault's (its `app` said) only when its key
/// gives a picture or a video** -- the file of another vault, or anything else of that name, is not
/// opened with it --, else the application's own (its key's length tells it, its checks are its own):
/// the first that fits it, when several caches of the case name a file alike.
fn chosen(source: &Arc<dyn DataSource>, all: Vec<Entry>) -> Option<Entry> {
    let (vaults, others): (Vec<Entry>, Vec<Entry>) = all.into_iter().partition(|e| e.app.is_some());
    vaults
        .into_iter()
        .find(|e| {
            vault_head(source.as_ref(), &e.key).is_some_and(|h| super::looks_like_vault_file(&h))
        })
        .or_else(|| {
            // Several caches of the case may have a file of this name, each with
            // its own key: the one whose key opens this file (its shape, its MAC).
            let at = others
                .iter()
                .position(|e| fits(source, e).is_some())
                .unwrap_or(0);
            others.into_iter().nth(at)
        })
}

/// The first 16 plain bytes of a vault picture encrypted as `IV (16) | AES-256-CBC` (Private Photo Vault).
fn vault_head(source: &dyn DataSource, key: &[u8]) -> Option<Vec<u8>> {
    if key.len() != THREEMA_KEY_LEN {
        return None;
    }
    let raw = source.read_range(0..(2 * BLOCK) as u64).ok()?;
    if raw.len() < 2 * BLOCK {
        return None;
    }
    let mut plain = raw[BLOCK..].to_vec();
    cbc::Decryptor::<aes::Aes256>::new_from_slices(key, &raw[..BLOCK])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    Some(plain)
}

/// Where a Snapchat memory's picture starts in its decrypted file: 0, or 8 when the first 8 bytes are not
/// the picture's (what follows is then a known magic number); `None` when neither fits.
fn memory_skip(source: &dyn DataSource, key: &[u8]) -> Option<u64> {
    let head = source.read_range(0..source.len().min(32)).ok()?;
    if head.len() < 16 || key.len() != SNAP_KEYS_LEN {
        return None;
    }
    let mut plain = head[..head.len() / 16 * 16].to_vec();
    cbc::Decryptor::<aes::Aes256>::new_from_slices(&key[..32], &key[32..48])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    let known = |b: &[u8]| {
        b.starts_with(&[0xff, 0xd8, 0xff])
            || b.starts_with(&[0x89, b'P', b'N', b'G'])
            || b.starts_with(b"RIFF")
            || b.starts_with(b"GIF8")
            || b.get(4..8) == Some(b"ftyp")
    };
    if known(&plain) {
        Some(0)
    } else if plain.len() >= 16 && known(&plain[8..]) {
        Some(8)
    } else {
        None
    }
}

/// The plain size of a Threema file: what precedes the PKCS#7 padding of its last block, `None`
/// when the key does not leave a valid padding (a wrong key, a damaged file) or the file is not
/// `IV | blocks`.
fn threema_size(source: &dyn DataSource, key: &[u8]) -> Option<u64> {
    let len = source.len();
    if key.len() != THREEMA_KEY_LEN || len < (2 * BLOCK) as u64 || !len.is_multiple_of(BLOCK as u64)
    {
        return None;
    }
    let tail = source.read_range(len - (2 * BLOCK) as u64..len).ok()?;
    if tail.len() != 2 * BLOCK {
        return None;
    }
    let mut last = tail[BLOCK..].to_vec();
    cbc::Decryptor::<aes::Aes256>::new_from_slices(key, &tail[..BLOCK])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut last)
        .ok()?;
    let pad = usize::from(*last.last()?);
    (1..=BLOCK)
        .contains(&pad)
        .then(|| last[BLOCK - pad..].iter().all(|b| usize::from(*b) == pad))
        .filter(|ok| *ok)?;
    Some(len - BLOCK as u64 - pad as u64)
}

/// The keys of the files opened whole to be listed: Wickr's and Wire's.
fn is_whole(key_len: usize) -> bool {
    key_len == WICKR_KEY_LEN || key_len == WIRE_KEY_LEN
}

/// A file of [`is_whole`]'s kinds opened with its key.
fn whole_plain(source: &dyn DataSource, key: &[u8]) -> Option<Vec<u8>> {
    if key.len() == WIRE_KEY_LEN {
        wire_plain(source, key)
    } else {
        wickr_plain(source, key)
    }
}

/// A Wire asset opened with its key: `IV (16) | AES-256-CBC`, PKCS#7 -- `None` for a wrong key (the
/// padding is not one) or a file of another shape.
fn wire_plain(source: &dyn DataSource, key: &[u8]) -> Option<Vec<u8>> {
    let len = source.len();
    if key.len() != WIRE_KEY_LEN
        || &key[..3] != b"WIR"
        || !(2 * BLOCK as u64..=WICKR_MAX).contains(&len)
        || !len.is_multiple_of(BLOCK as u64)
    {
        return None;
    }
    let all = source.read_range(0..len).ok()?;
    let mut plain = all[BLOCK..].to_vec();
    cbc::Decryptor::<aes::Aes256>::new_from_slices(&key[3..], &all[..BLOCK])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    let pad = usize::from(*plain.last()?);
    if !(1..=BLOCK).contains(&pad)
        || plain.len() < pad
        || !plain[plain.len() - pad..]
            .iter()
            .all(|b| usize::from(*b) == pad)
    {
        return None;
    }
    plain.truncate(plain.len() - pad);
    Some(plain)
}

/// A Wickr file opened with its key: `None` for a wrong key or a damaged file (GCM's tag).
fn wickr_plain(source: &dyn DataSource, key: &[u8]) -> Option<Vec<u8>> {
    let len = source.len();
    if !(WICKR_OVERHEAD..=WICKR_MAX).contains(&len) {
        return None;
    }
    crate::messenger::wickr::open_owned(source.read_range(0..len).ok()?, key)
}

/// The data size an SCloud object's header gives, when it fits the file (`None` for another key).
fn scloud_size(source: &dyn DataSource, key: &[u8]) -> Option<u64> {
    let head = source.read_range(0..BLOCK as u64).ok()?;
    let (meta, data) = crate::messenger::silent_phone::scloud_lengths(&head, key)?;
    (32u64.checked_add(meta)?.checked_add(data)? <= source.len()).then_some(data)
}

/// An SCloud object's data, opened whole (up to [`WICKR_MAX`]).
fn scloud_plain(source: &dyn DataSource, key: &[u8]) -> Option<Vec<u8>> {
    let len = source.len();
    if len > WICKR_MAX {
        return None;
    }
    crate::messenger::silent_phone::scloud_data(source.read_range(0..len).ok()?, key)
}

/// What holds the plain file, by the kind of key.
fn origin(entry: &Entry) -> &'static str {
    if entry.app == Some("Private Photo Vault") {
        "Private Photo Vault picture (encrypted in the vault)"
    } else if entry.key.len() == SCLOUD_KEY_LEN {
        "Silent Phone SCloud object (encrypted in the application's cache)"
    } else if entry.key.len() == WICKR_KEY_LEN {
        "Wickr file (encrypted in the application's folder)"
    } else if entry.key.len() == WIRE_KEY_LEN {
        "Wire asset (encrypted in the application's cache)"
    } else if entry.key.len() == THREEMA_KEY_LEN {
        "Threema file (encrypted on the shared storage)"
    } else if entry.key.len() == SNAP_KEYS_LEN {
        "Snapchat memory (encrypted in the application's cache)"
    } else if entry.key.len() == whatsapp::KEYS_LEN {
        "WhatsApp media (encrypted, in the web view's cache)"
    } else {
        "Signal attachment (encrypted on disk)"
    }
}

/// Whether `entry`'s key opens `source` (its shape, and its HMAC up to
/// [`VERIFY_UP_TO`]).
fn fits(source: &Arc<dyn DataSource>, entry: &Entry) -> Option<()> {
    let len = source.len();
    if is_whole(entry.key.len()) {
        return whole_plain(source.as_ref(), &entry.key).map(|_| ());
    }
    if entry.key.len() == SCLOUD_KEY_LEN {
        return scloud_size(source.as_ref(), &entry.key).map(|_| ());
    }
    if entry.key.len() == THREEMA_KEY_LEN {
        return threema_size(source.as_ref(), &entry.key).map(|_| ());
    }
    if entry.key.len() == SNAP_KEYS_LEN {
        // Whole blocks, and a picture's magic number once decrypted: that is all a memory shows.
        return (len >= BLOCK as u64 * 2 && len.is_multiple_of(BLOCK as u64))
            .then(|| memory_skip(source.as_ref(), &entry.key))
            .flatten()
            .map(|_| ());
    }
    if entry.key.len() == whatsapp::KEYS_LEN {
        // PKCS7 pads to the next block, a whole one when the file fills its last.
        let sealed = (entry.size / BLOCK as u64 + 1) * BLOCK as u64 + whatsapp::MAC_LEN as u64;
        if len != sealed {
            return None;
        }
        if len <= VERIFY_UP_TO {
            let all = source.read_range(0..len).ok()?;
            whatsapp::authentic(&all, &entry.key).then_some(())?;
        }
        return Some(());
    }
    if entry.key.len() != 64
        || len < (BLOCK + BLOCK + MAC) as u64
        || !(len - (BLOCK + MAC) as u64).is_multiple_of(BLOCK as u64)
        || entry.size > len
    {
        return None;
    }
    if len <= VERIFY_UP_TO && !authentic(source.as_ref(), &entry.key[32..])? {
        return None;
    }
    Some(())
}

/// The plain file of an encrypted `source` that the base64 `local_key` opens
/// (a conversation's avatar: the key is in the conversation, not in a message),
/// `size` being its plain size when the application says (else the cipher's,
/// zeros included).
pub fn decrypted(
    source: &Arc<dyn DataSource>,
    local_key: &str,
    size: Option<u64>,
) -> Option<Arc<dyn DataSource>> {
    use base64::Engine;
    let key = base64::engine::general_purpose::STANDARD
        .decode(local_key.trim())
        .ok()?;
    // What the cipher holds: the file and its padding, after the IV, before the MAC.
    let cipher = source.len().saturating_sub((BLOCK + MAC) as u64);
    let size = if key.len() == THREEMA_KEY_LEN {
        // No MAC: the padding tells the size (None, and `fits` refuses, for a wrong key).
        threema_size(source.as_ref(), &key).unwrap_or(0)
    } else {
        size.filter(|s| *s > 0 && *s <= cipher).unwrap_or(cipher)
    };
    let entry = Entry {
        key,
        size,
        title: None,
        block: None,
        app: None,
        encoding: None,
    };
    fits(source, &entry)?;
    let plain = Decrypted::new(Arc::clone(source), &entry, "avatar").ok()?;
    Some(Arc::new(plain))
}

/// The name the plain file is listed under: the application's, else the file's own.
fn shown_name(entry: &Entry, name: &str) -> String {
    entry
        .title
        .as_deref()
        .map(|t| t.replace(['/', '\\'], "_"))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| name.to_string())
}

/// The plain file as the file table lists it under its encrypted file `name`
/// (the treatment writes its row without opening anything; it is read through
/// the container, [`items`]).
pub fn listed_items(name: &str, entry: &Entry) -> Vec<Item> {
    vec![element(
        shown_name(entry, name),
        entry.size,
        Content::Refused("read through its encrypted file".into()),
        vec![field("Embedded in", origin(entry))],
    )]
}

/// Whether the HMAC at the file's end is that of what precedes it.
fn authentic(source: &dyn DataSource, mac_key: &[u8]) -> Option<bool> {
    mac_holds(source, mac_key, &[], MAC)
}

/// Whether the last `mac_len` bytes of `source` are the first of the
/// HMAC-SHA-256 (`mac_key`) of `prefix` then everything before them -- read a
/// megabyte at a time, whatever the file's size.
fn mac_holds(
    source: &dyn DataSource,
    mac_key: &[u8],
    prefix: &[u8],
    mac_len: usize,
) -> Option<bool> {
    let len = source.len();
    let body = len.checked_sub(mac_len as u64)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(mac_key).ok()?;
    mac.update(prefix);
    let mut at = 0u64;
    while at < body {
        let n = (body - at).min(1 << 20);
        let bytes = source.read_range(at..at + n).ok()?;
        if bytes.len() as u64 != n {
            return None;
        }
        mac.update(&bytes);
        at += n;
    }
    let stored = source.read_range(body..len).ok()?;
    Some(mac.finalize().into_bytes()[..mac_len] == stored[..])
}

/// A large file's MAC, not checked when it was listed (it would be read whole
/// then): checked when it is opened, before any of it is given -- a file
/// altered is refused, whatever its size.
fn check_when_opened(source: &dyn DataSource, entry: &Entry) -> Result<(), ForensicsError> {
    if source.len() <= VERIFY_UP_TO {
        return Ok(());
    }
    let holds = match entry.key.len() {
        64 => mac_holds(source, &entry.key[32..], &[], MAC),
        whatsapp::KEYS_LEN => mac_holds(
            source,
            &entry.key[48..80],
            &entry.key[32..48],
            whatsapp::MAC_LEN,
        ),
        _ => return Ok(()),
    };
    match holds {
        Some(true) => Ok(()),
        _ => Err(ForensicsError::FileSystem(
            "the attachment's MAC does not match: altered, or not this key's".into(),
        )),
    }
}

struct Decrypted {
    source: Arc<dyn DataSource>,
    key: [u8; 32],
    /// WhatsApp's: the IV is the key's, the ciphertext starts the file.
    iv: Option<[u8; BLOCK]>,
    /// Bytes of the plain text before the file (a Snapchat memory's 8 bytes, or none).
    skip: u64,
    size: u64,
    /// A Wickr file's plain bytes (GCM opens it whole).
    whole: Option<Vec<u8>>,
    meta: SourceMetadata,
}

impl Decrypted {
    /// A file already decrypted whole (`plain`), with the properties of the encrypted `source` as
    /// [`Decrypted::new`] gives them.
    fn kept(source: Arc<dyn DataSource>, name: &str, plain: Vec<u8>) -> Self {
        let mut meta = source.metadata().clone();
        meta.display_name = name.to_string();
        meta.size = plain.len() as u64;
        meta.readonly_verified = true;
        Decrypted {
            source,
            key: [0; 32],
            iv: None,
            skip: 0,
            size: plain.len() as u64,
            whole: Some(plain),
            meta,
        }
    }

    fn new(source: Arc<dyn DataSource>, entry: &Entry, name: &str) -> Result<Self, ForensicsError> {
        check_when_opened(source.as_ref(), entry)?;
        let key: [u8; 32] = entry.key[..32]
            .try_into()
            .map_err(|_| ForensicsError::FileSystem("bad attachment key".into()))?;
        let mut meta = source.metadata().clone();
        meta.display_name = name.to_string();
        meta.size = entry.size;
        meta.readonly_verified = true;
        let memory = entry.key.len() == SNAP_KEYS_LEN;
        let iv = (entry.key.len() == whatsapp::KEYS_LEN || memory)
            .then(|| entry.key[32..48].try_into().ok())
            .flatten();
        let skip = if memory {
            memory_skip(source.as_ref(), &entry.key).ok_or_else(|| {
                ForensicsError::FileSystem("not a Snapchat memory of this key".into())
            })?
        } else {
            0
        };
        let whole = if is_whole(entry.key.len()) {
            Some(
                whole_plain(source.as_ref(), &entry.key)
                    .ok_or_else(|| ForensicsError::FileSystem("not a file of this key".into()))?,
            )
        } else if entry.key.len() == SCLOUD_KEY_LEN {
            Some(scloud_plain(source.as_ref(), &entry.key).ok_or_else(|| {
                ForensicsError::FileSystem("not an SCloud object of this key".into())
            })?)
        } else {
            None
        };
        let size = if let Some(w) = &whole {
            w.len() as u64
        } else if memory {
            source.len().saturating_sub(skip)
        } else if entry.key.len() == THREEMA_KEY_LEN {
            threema_size(source.as_ref(), &entry.key).ok_or_else(|| {
                ForensicsError::FileSystem("not a Threema file of this key".into())
            })?
        } else {
            entry.size
        };
        meta.size = size;
        Ok(Decrypted {
            source,
            key,
            iv,
            skip,
            size,
            whole,
            meta,
        })
    }
}

impl DataSource for Decrypted {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        if let Some(whole) = &self.whole {
            let from = offset as usize;
            let n = buf.len().min(whole.len() - from);
            buf[..n].copy_from_slice(&whole[from..from + n]);
            return Ok(n);
        }
        // What the caller reads is `skip` bytes into the plain text.
        let n_wanted = ((offset + buf.len() as u64).min(self.size) - offset) as usize;
        let offset = offset + self.skip;
        let end = offset + n_wanted as u64;
        let first = offset / BLOCK as u64;
        let last = (end - 1) / BLOCK as u64;
        // The ciphertext of blocks first..=last, with the block before it (or
        // the IV) in front: they sit at 16*first.. in the file.
        let raw = match self.iv {
            None => self
                .source
                .read_range(first * BLOCK as u64..(last + 2) * BLOCK as u64)?,
            Some(iv) if first == 0 => {
                let mut raw = iv.to_vec();
                raw.extend(self.source.read_range(0..(last + 1) * BLOCK as u64)?);
                raw
            }
            Some(_) => self
                .source
                .read_range((first - 1) * BLOCK as u64..(last + 1) * BLOCK as u64)?,
        };
        let blocks = (last - first + 1) as usize;
        if raw.len() < (blocks + 1) * BLOCK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "attachment cut short",
            ));
        }
        let mut plain = raw[BLOCK..(blocks + 1) * BLOCK].to_vec();
        cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.key, &raw[..BLOCK])
            .map_err(|_| std::io::Error::other("bad attachment key"))?
            .decrypt_padded::<NoPadding>(&mut plain)
            .map_err(|_| std::io::Error::other("attachment not decryptable"))?;
        let from = (offset - first * BLOCK as u64) as usize;
        let n = (end - offset) as usize;
        buf[..n].copy_from_slice(&plain[from..from + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.meta
    }
}

#[cfg(test)]
mod tests;
