//! Encrypted APFS volumes (FileVault, a volume added with a passphrase): the
//! key hierarchy, and the decryption of what the volume stores.
//!
//! **Keybags** (`kb_locker_t`): the container's (`nx_keylocker`, a block range
//! in the container superblock) holds, for each volume, the **volume key**
//! blob (tag 2: the VEK wrapped by a KEK) and where the **volume keybag** is
//! (tag 3: a block range) with the passphrase hint (tag 4). The volume keybag
//! (`recs`) holds the **unlock records** (tag 3), one per user and one for the
//! recovery key: each a small DER-like blob of the KEK wrapped by a key
//! derived from the user's secret. Both keybags are themselves encrypted: AES-128-XTS
//! with the container's UUID (the volume's, for its own keybag) as both keys.
//!
//! **Unlocking**: `PBKDF2-HMAC-SHA256(secret, salt, iterations)` gives the key
//! that unwraps the KEK (RFC 3394 AES key wrap; its integrity check is what
//! says the secret is right), which unwraps the VEK. **Using the VEK**: a
//! 16-byte VEK is the first AES-128-XTS key, and the second (the tweak key) is
//! the first 16 bytes of `SHA-256(VEK || UUID of the VEK blob)` -- found on a
//! real FileVault 2 container (no document says so); a 32-byte one is the two
//! keys. Every 512-byte sector of the container is encrypted with its sector
//! number counted from the container's start (`block * 8 + n`) as the tweak
//! (the "one key" volumes of macOS; per-file keys, as on iOS and on Macs with Apple
//! silicon, are not read, and cannot be from an image: `filesystem::apfs::refuse_per_file_keys`).
//! **An extent whose `crypto_id` is not its own block number** (the file was
//! moved after it was written: the tweak stays the one of its first place)
//! is decrypted with the `crypto_id` as the block number the tweak counts
//! from ([`ExtentTweaks`]) -- found on a real volume, where those files were
//! most of the user's.
//!
//! The metadata of an unlocked volume (file system tree, extents) and its
//! files' data are decrypted by [`DecryptingSource`]: it decrypts what it reads
//! of the container, so it is handed only to what reads *the volume's* blocks
//! (the container's own objects, and the volume's object map, are plain).
//!
//! Passwords are never kept, and never in an error message; the hint is the
//! user's own.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use aes::cipher::{BlockCipherDecrypt, KeyInit};
use aes::{Aes128, Aes256};
use sha2::{Digest, Sha256};
use xts_mode::{get_tweak_default, Xts128};

use super::{apfs_err, check_fletcher};
use crate::datasource::{DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// Blocks of a keybag at most (the real ones are one).
const MAX_KEYBAG_BLOCKS: u64 = 64;
/// Entries of a keybag at most.
const MAX_ENTRIES: usize = 4096;
/// PBKDF2 iterations at most (the real ones are ~10^5): an on-disk count
/// never makes the application compute for hours.
const MAX_ITERATIONS: u64 = 20_000_000;
/// Unlock records tried at most (one per user, the recovery key, iCloud: a real
/// volume has a handful). Each costs a PBKDF2 per secret tried: without this a
/// crafted keybag of thousands of records would hold a mount for hours.
const MAX_UNLOCK_RECORDS: usize = 32;

const TAG_VOLUME_KEY: u16 = 2;
const TAG_UNLOCK_RECORD: u16 = 3;
const TAG_HINT: u16 = 4;

/// A keybag entry.
struct Entry {
    uuid: [u8; 16],
    tag: u16,
    data: Vec<u8>,
}

/// The two AES-128-XTS keys of a volume.
#[derive(Clone)]
pub(crate) struct VolumeKeys {
    k1: [u8; 16],
    k2: [u8; 16],
}

// Never printed: a key does not belong in a log or a panic message.
impl std::fmt::Debug for VolumeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VolumeKeys(..)")
    }
}

/// Why a volume did not open.
#[derive(Debug)]
pub(crate) enum UnlockError {
    /// None of the secrets opens it (and the volume's own hint, if it has one).
    NoSecretMatches { tried: usize, hint: Option<String> },
    /// The key hierarchy is not one this reads.
    Unsupported(String),
}

/// What a refusal because no secret opens the volume starts with: the
/// interface, which only receives strings, tells a locked volume (to ask for a
/// secret) from one that cannot be read by it (`ui/src/utils/lockedVolume.ts`).
/// Rust code uses `ForensicsError::is_locked`.
const LOCKED_MARK: &str = "volume APFS chiffré : aucun des";

impl From<UnlockError> for ForensicsError {
    fn from(e: UnlockError) -> Self {
        match e {
            UnlockError::NoSecretMatches { tried, hint } => {
                let hint = hint
                    .map(|h| format!(" Indice du mot de passe : « {h} »."))
                    .unwrap_or_default();
                ForensicsError::VolumeLocked(format!(
                    "{LOCKED_MARK} {tried} secrets du cas ne l'ouvre.{hint} \
                     Ajoutez le mot de passe ou la clé de récupération aux secrets du cas."
                ))
            }
            UnlockError::Unsupported(m) => apfs_err(format!("volume APFS chiffré : {m}")),
        }
    }
}

fn xts(k1: &[u8], k2: &[u8]) -> Option<Xts128<Aes128>> {
    Some(Xts128::new(
        Aes128::new_from_slice(k1).ok()?,
        Aes128::new_from_slice(k2).ok()?,
    ))
}

/// A keybag's blocks, read and decrypted (AES-128-XTS, `uuid` as both keys,
/// the block address as the tweak) and checked by their Fletcher-64.
fn read_keybag(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    start: u64,
    count: u64,
    uuid: &[u8; 16],
) -> Result<Vec<u8>, UnlockError> {
    if count == 0 || count > MAX_KEYBAG_BLOCKS {
        return Err(UnlockError::Unsupported(format!(
            "trousseau de {count} blocs"
        )));
    }
    let bytes = start
        .checked_mul(block_size as u64)
        .and_then(|b| b.checked_add(container_offset))
        .ok_or_else(|| UnlockError::Unsupported("adresse de trousseau invalide".into()))?;
    let mut raw = source
        .read_range(bytes..bytes + count * block_size as u64)
        .map_err(|e| UnlockError::Unsupported(format!("trousseau illisible ({e})")))?;
    if raw.len() as u64 != count * block_size as u64 {
        return Err(UnlockError::Unsupported("trousseau tronqué".into()));
    }
    let cipher = xts(uuid, uuid).ok_or_else(|| UnlockError::Unsupported("clé".into()))?;
    cipher.decrypt_area(&mut raw, 512, u128::from(start) * 8, get_tweak_default);
    check_fletcher(&raw).map_err(|_| {
        UnlockError::Unsupported("trousseau illisible (somme de contrôle invalide)".into())
    })?;
    Ok(raw)
}

/// `kb_locker_t`'s entries (after the 32-byte object header and 16 of its
/// own): uuid, tag, key length, 4 bytes of padding, the key data, the whole
/// padded to 16.
fn parse_entries(kb: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let n = kb
        .get(34..36)
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize)
        .min(MAX_ENTRIES);
    let mut at = 48usize;
    for _ in 0..n {
        let Some(head) = kb.get(at..at + 24) else {
            break;
        };
        let len = u16::from_le_bytes([head[18], head[19]]) as usize;
        let Some(data) = kb.get(at + 24..at + 24 + len) else {
            break;
        };
        out.push(Entry {
            uuid: head[..16].try_into().unwrap_or([0; 16]),
            tag: u16::from_le_bytes([head[16], head[17]]),
            data: data.to_vec(),
        });
        at += (24 + len).div_ceil(16) * 16;
    }
    out
}

/// What a wrapped-key blob says (a DER-like `SEQUENCE { 0x80 version, 0x81
/// MAC, 0x82 flags, 0xA3 { 0x80 version, 0x81 UUID, 0x82 flags, 0x83 wrapped
/// key, 0x84 iterations, 0x85 salt } }`).
#[derive(Default, Debug)]
struct Blob {
    uuid: Option<[u8; 16]>,
    wrapped: Vec<u8>,
    iterations: Option<u64>,
    salt: Vec<u8>,
}

/// `(tag, value)` of the BER-style elements in `data` (short and long lengths).
fn elements(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 2 <= data.len() {
        let tag = data[at];
        let first = data[at + 1] as usize;
        let (len, header) = if first < 0x80 {
            (first, 2)
        } else {
            let n = first & 0x7f;
            if n == 0 || n > 4 || at + 2 + n > data.len() {
                break;
            }
            (
                data[at + 2..at + 2 + n]
                    .iter()
                    .fold(0usize, |a, b| (a << 8) | *b as usize),
                2 + n,
            )
        };
        let Some(value) = data.get(at + header..at + header + len) else {
            break;
        };
        out.push((tag, value));
        at += header + len;
    }
    out
}

fn parse_blob(data: &[u8]) -> Option<Blob> {
    let outer = elements(data);
    let (_, seq) = outer.iter().find(|(t, _)| *t == 0x30)?;
    let (_, inner) = elements(seq).into_iter().find(|(t, _)| *t == 0xA3)?;
    let mut blob = Blob::default();
    for (tag, value) in elements(inner) {
        match tag {
            0x81 => blob.uuid = value.try_into().ok(),
            0x83 => blob.wrapped = value.to_vec(),
            0x84 => {
                blob.iterations =
                    Some(value.iter().take(8).fold(0u64, |a, b| (a << 8) | *b as u64));
            }
            0x85 => blob.salt = value.to_vec(),
            _ => {}
        }
    }
    (!blob.wrapped.is_empty()).then_some(blob)
}

/// RFC 3394 AES key unwrap, whose integrity value says the key was right.
fn unwrap_key<C: BlockCipherDecrypt<BlockSize = aes::cipher::consts::U16>>(
    cipher: &C,
    wrapped: &[u8],
) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().ok()?;
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| c.try_into().unwrap_or([0; 8]))
        .collect();
    for j in (0..6).rev() {
        for i in (0..n).rev() {
            let t = (n * j + i + 1) as u64;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(&r[i]);
            for (x, y) in block[..8].iter_mut().zip(t.to_be_bytes()) {
                *x ^= y;
            }
            let mut b = aes::Block::from(block);
            cipher.decrypt_block(&mut b);
            a.copy_from_slice(&b[..8]);
            r[i].copy_from_slice(&b[8..]);
        }
    }
    (a == [0xA6; 8]).then(|| r.concat())
}

/// A key unwrapped with an AES key of 128 or 256 bits.
pub(crate) fn unwrap_with(key: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    match key.len() {
        16 => unwrap_key(&Aes128::new_from_slice(key).ok()?, wrapped),
        32 => unwrap_key(&Aes256::new_from_slice(key).ok()?, wrapped),
        _ => None,
    }
}

/// The KEK a record gives for `secret`: the wrapped field holds 24 bytes of
/// wrap and zeros (a 128-bit KEK, a key derived to 16 bytes) or 40 (256-bit).
fn open_record(blob: &Blob, secret: &str) -> Option<Vec<u8>> {
    let iterations = blob
        .iterations
        .filter(|i| (1..=MAX_ITERATIONS).contains(i))?;
    // The 16-byte key is the first half of the 32-byte one (PBKDF2's first
    // block is already 32 bytes): one derivation for both.
    let mut derived = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        secret.as_bytes(),
        &blob.salt,
        iterations as u32,
        &mut derived,
    );
    for (derived_len, wrapped_len) in [(16usize, 24usize), (32, 40)] {
        if let Some(kek) = blob
            .wrapped
            .get(..wrapped_len)
            .and_then(|w| unwrap_with(&derived[..derived_len], w))
        {
            return Some(kek);
        }
    }
    None
}

/// The VEK `kek` unwraps from the volume key blob, as the two XTS keys.
fn volume_keys(kek: &[u8], blob: &Blob) -> Option<VolumeKeys> {
    let wrapped_len = if kek.len() == 16 { 24 } else { 40 };
    let vek = unwrap_with(kek, blob.wrapped.get(..wrapped_len)?)?;
    match vek.len() {
        16 => {
            let mut h = Sha256::new();
            h.update(&vek);
            h.update(blob.uuid?);
            let tweak = h.finalize();
            Some(VolumeKeys {
                k1: vek.try_into().ok()?,
                k2: tweak[..16].try_into().ok()?,
            })
        }
        32 => Some(VolumeKeys {
            k1: vek[..16].try_into().ok()?,
            k2: vek[16..].try_into().ok()?,
        }),
        _ => None,
    }
}

/// Opens a volume with the first of `secrets` that fits one of its unlock
/// records. `container_uuid` and `keylocker` come from the container
/// superblock, `volume_uuid` from the volume's.
#[cfg(test)]
pub(crate) fn unlock(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    container_uuid: &[u8; 16],
    keylocker: (u64, u64),
    volume_uuid: &[u8; 16],
    secrets: &[String],
) -> Result<VolumeKeys, UnlockError> {
    let container_kb = read_keybag(
        source,
        container_offset,
        block_size,
        keylocker.0,
        keylocker.1,
        container_uuid,
    )?;
    unlock_from(
        source,
        container_offset,
        block_size,
        &container_kb,
        volume_uuid,
        secrets,
    )
}

/// The volume's keys for this session: those a secret already found for this
/// very encryption (its wrapped key, see [`remembered_keys`]), else unlocked with
/// `secrets` and kept. `look_up: false` tries `secrets` whatever was found
/// before (a password typed to be checked). The container's keybag is read once.
pub(crate) fn session_keys(
    source: &dyn DataSource,
    container_offset: u64,
    info: &super::ApfsVolumeInfo,
    secrets: &[String],
    look_up: bool,
) -> Result<VolumeKeys, UnlockError> {
    let (block_size, volume_uuid) = (info.block_size, &info.volume_uuid_raw);
    let container_kb = read_keybag(
        source,
        container_offset,
        block_size,
        info.keylocker.0,
        info.keylocker.1,
        &info.container_uuid,
    )?;
    let fingerprint = fingerprint_in(&container_kb, volume_uuid);
    if look_up {
        if let Some(keys) = fingerprint.as_deref().and_then(remembered_keys) {
            return Ok(keys);
        }
    }
    let keys = unlock_from(
        source,
        container_offset,
        block_size,
        &container_kb,
        volume_uuid,
        secrets,
    )?;
    if let Some(f) = &fingerprint {
        remember_keys(f, &keys);
    }
    Ok(keys)
}

/// [`unlock`] with the container's keybag already read and decrypted.
fn unlock_from(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    container_kb: &[u8],
    volume_uuid: &[u8; 16],
    secrets: &[String],
) -> Result<VolumeKeys, UnlockError> {
    let mine: Vec<Entry> = parse_entries(container_kb)
        .into_iter()
        .filter(|e| &e.uuid == volume_uuid)
        .collect();
    let range = mine
        .iter()
        .find(|e| e.tag == TAG_UNLOCK_RECORD && e.data.len() >= 16)
        .map(|e| {
            (
                u64::from_le_bytes(e.data[..8].try_into().unwrap_or([0; 8])),
                u64::from_le_bytes(e.data[8..16].try_into().unwrap_or([0; 8])),
            )
        })
        .ok_or_else(|| UnlockError::Unsupported("pas de trousseau de volume".into()))?;
    let key_blob = mine
        .iter()
        .find(|e| e.tag == TAG_VOLUME_KEY)
        .and_then(|e| parse_blob(&e.data))
        .ok_or_else(|| UnlockError::Unsupported("clé de volume illisible".into()))?;
    let volume_kb = read_keybag(
        source,
        container_offset,
        block_size,
        range.0,
        range.1,
        volume_uuid,
    )?;
    let volume_entries = parse_entries(&volume_kb);
    // The hints the users gave: in the volume's keybag, a tag 4 entry each.
    let mut hints: Vec<String> = volume_entries
        .iter()
        .chain(mine.iter())
        .filter(|e| e.tag == TAG_HINT)
        .map(|e| {
            String::from_utf8_lossy(&e.data)
                .trim_end_matches('\0')
                .to_string()
        })
        .filter(|h| !h.is_empty())
        .collect();
    hints.dedup();
    let hint = (!hints.is_empty()).then(|| hints.join(" / "));
    let records: Vec<Blob> = volume_entries
        .into_iter()
        .filter(|e| e.tag == TAG_UNLOCK_RECORD)
        .filter_map(|e| parse_blob(&e.data))
        .filter(|b| b.iterations.is_some())
        .take(MAX_UNLOCK_RECORDS)
        .collect();
    if records.is_empty() {
        return Err(UnlockError::Unsupported(
            "aucun enregistrement de déverrouillage par mot de passe".into(),
        ));
    }
    for secret in secrets {
        // A recovery key typed loosely (no dashes, lower case) is also tried
        // in the form macOS shows it in, which is what its record is keyed by.
        let forms = std::iter::once(secret.clone()).chain(recovery_key_form(secret));
        for form in forms {
            for record in &records {
                if let Some(kek) = open_record(record, &form) {
                    if let Some(keys) = volume_keys(&kek, &key_blob) {
                        return Ok(keys);
                    }
                }
            }
        }
    }
    Err(UnlockError::NoSecretMatches {
        tried: secrets.len(),
        hint,
    })
}

/// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (the personal recovery key as macOS shows
/// it; its record is derived from exactly that text) from 24 letters and
/// digits typed with or without dashes or spaces, in any case. `None` for
/// anything else, or when it already is in that form.
fn recovery_key_form(typed: &str) -> Option<String> {
    let chars: Vec<char> = typed
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if chars.len() != 24 || !chars.iter().all(char::is_ascii_alphanumeric) {
        return None;
    }
    let form = chars
        .chunks(4)
        .map(|g| g.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-");
    (form != typed).then_some(form)
}

/// The keys of the volumes unlocked in this session, by the volume's own wrapped
/// key (the `TAG_VOLUME_KEY` entry of its container's keybag): a second mount of
/// the same volume, its snapshots, a look at its properties do not derive them
/// again (each derivation is a PBKDF2 per secret and unlock record). Another
/// evidence item with the same UUIDs but encrypted again has another wrapped key,
/// so it never meets these keys. In memory only, forgotten when the case changes
/// ([`forget_unlocked_keys`]).
static UNLOCKED: Mutex<Vec<(Vec<u8>, VolumeKeys)>> = Mutex::new(Vec::new());

/// What identifies a volume's encryption: its wrapped volume key (the volume's
/// `TAG_VOLUME_KEY` entry of the container's decrypted keybag).
fn fingerprint_in(container_kb: &[u8], volume_uuid: &[u8; 16]) -> Option<Vec<u8>> {
    parse_entries(container_kb)
        .into_iter()
        .find(|e| &e.uuid == volume_uuid && e.tag == TAG_VOLUME_KEY)
        .map(|e| e.data)
}

/// [`fingerprint_in`] of a volume, its container's keybag read here (tests).
#[cfg(test)]
fn key_fingerprint(
    source: &dyn DataSource,
    container_offset: u64,
    block_size: u32,
    container_uuid: &[u8; 16],
    keylocker: (u64, u64),
    volume_uuid: &[u8; 16],
) -> Option<Vec<u8>> {
    let kb = read_keybag(
        source,
        container_offset,
        block_size,
        keylocker.0,
        keylocker.1,
        container_uuid,
    )
    .ok()?;
    fingerprint_in(&kb, volume_uuid)
}

/// The keys a secret already opened this encryption with, this session.
fn remembered_keys(fingerprint: &[u8]) -> Option<VolumeKeys> {
    UNLOCKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|(f, _)| f == fingerprint)
        .map(|(_, k)| k.clone())
}

/// Keeps the keys a secret opened this encryption with, for the session.
fn remember_keys(fingerprint: &[u8], keys: &VolumeKeys) {
    let mut all = UNLOCKED.lock().unwrap_or_else(PoisonError::into_inner);
    if !all.iter().any(|(f, _)| f == fingerprint) {
        all.push((fingerprint.to_vec(), keys.clone()));
    }
}

/// Forgets every volume's keys (the case changed: another case must open its
/// volumes with its own secrets).
pub fn forget_unlocked_keys() {
    UNLOCKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

/// The extents whose data was encrypted where it is not (anymore): physical
/// block -> (blocks, block number its tweak counts from). Filled by the
/// catalog as it resolves a file's extents, read by [`DecryptingSource`].
pub(crate) struct ExtentTweaks {
    map: Mutex<BTreeMap<u64, (u64, u64)>>,
    limit: usize,
    /// The container's size in blocks: no extent ends beyond it.
    blocks: u64,
}

/// Extents remembered at most (a volume of millions of files must not grow
/// this without bound).
const MAX_TWEAKS: usize = 4_000_000;

impl Default for ExtentTweaks {
    fn default() -> Self {
        ExtentTweaks {
            map: Mutex::default(),
            limit: MAX_TWEAKS,
            blocks: u64::MAX,
        }
    }
}

impl ExtentTweaks {
    /// For a container of `blocks` blocks.
    pub(crate) fn for_container(blocks: u64) -> Self {
        ExtentTweaks {
            blocks,
            ..Self::default()
        }
    }

    #[cfg(test)]
    fn with_limit(limit: usize) -> Self {
        ExtentTweaks {
            limit,
            ..Self::default()
        }
    }

    /// Remembers that the extent at `phys_block` was encrypted at `crypto_id`.
    /// Refused -- the caller then refuses the file rather than hand out random
    /// bytes -- once full for a new extent, or for a `crypto_id` whose tweak no
    /// 64-bit number holds (a damaged or crafted extent record).
    pub(crate) fn register(
        &self,
        phys_block: u64,
        blocks: u64,
        crypto_id: u64,
    ) -> Result<(), &'static str> {
        // An extent within the container: a damaged length would otherwise give
        // its tweak to every block after it, the volume's own metadata included.
        if phys_block
            .checked_add(blocks)
            .is_none_or(|end| end > self.blocks)
        {
            return Err("étendue chiffrée hors du conteneur (enregistrement d'étendue endommagé)");
        }
        // A tweak is (crypto_id + block) * sectors per block, plus the sector.
        let most = (super::MAX_BLOCK_SIZE / 512) as u64;
        if crypto_id
            .checked_add(blocks)
            .and_then(|e| e.checked_mul(most))
            .is_none()
        {
            return Err("crypto_id d'une étendue chiffrée hors limites (enregistrement d'étendue endommagé)");
        }
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() < self.limit || map.contains_key(&phys_block) {
            map.insert(phys_block, (blocks.max(1), crypto_id));
            Ok(())
        } else {
            Err("trop d'étendues chiffrées déplacées pour déchiffrer ce fichier")
        }
    }

    #[cfg(test)]
    fn tweak_block(&self, block: u64) -> Option<u64> {
        tweak_in(
            &self.map.lock().unwrap_or_else(PoisonError::into_inner),
            block,
        )
    }
}

/// The block number the tweak of `block` counts from, if its extent moved.
fn tweak_in(map: &BTreeMap<u64, (u64, u64)>, block: u64) -> Option<u64> {
    let (start, (blocks, crypto_id)) = map.range(..=block).next_back()?;
    // `crypto_id` comes from the disk: an absurd one is no tweak, not an overflow.
    (block - start < *blocks).then(|| crypto_id.checked_add(block - start))?
}

/// A container whose volume is unlocked, read through: every sector is
/// decrypted by its number from the container's start. Hand it only to what
/// reads the volume's own blocks (see the module's documentation).
pub(crate) struct DecryptingSource {
    inner: Arc<dyn DataSource>,
    container_offset: u64,
    /// Sectors in a block.
    sectors_per_block: u64,
    tweaks: Arc<ExtentTweaks>,
    cipher: Xts128<Aes128>,
    metadata: SourceMetadata,
}

impl DecryptingSource {
    pub(crate) fn new(
        inner: Arc<dyn DataSource>,
        container_offset: u64,
        block_size: u32,
        tweaks: Arc<ExtentTweaks>,
        keys: &VolumeKeys,
    ) -> Result<Self, ForensicsError> {
        let cipher = xts(&keys.k1, &keys.k2).ok_or_else(|| apfs_err("clé de volume invalide"))?;
        let metadata = inner.metadata().clone();
        Ok(Self {
            inner,
            container_offset,
            sectors_per_block: (u64::from(block_size) / 512).max(1),
            tweaks,
            cipher,
            metadata,
        })
    }
}

fn partial_sector() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "partial sector at the end of the container",
    )
}

impl DecryptingSource {
    /// Reads `out.len()` bytes of the container from `rel` (relative to its
    /// start), as many as there are.
    fn fill(&self, rel: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut got = 0usize;
        while got < out.len() {
            let n = self
                .inner
                .read_at(self.container_offset + rel + got as u64, &mut out[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        Ok(got)
    }

    /// Decrypts whole sectors, the first being `first_sector`, block by block:
    /// the tweak counts from the block's own number, or from the one its
    /// extent was encrypted at. The extents' map is read once, under its lock,
    /// for the blocks of the call; the decryption itself runs without it (the
    /// workers of a treatment decrypt side by side).
    fn decrypt_sectors(&self, first_sector: u64, data: &mut [u8]) {
        let spb = self.sectors_per_block;
        let end = first_sector + (data.len() / 512) as u64;
        if end == first_sector {
            return;
        }
        let (first_block, last_block) = (first_sector / spb, (end - 1) / spb);
        // The sector each block's tweak counts from, when its extent moved.
        let moved: Vec<Option<u64>> = {
            let map = self
                .tweaks
                .map
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Extents do not overlap: one starting inside the range, or the one
            // before it reaching in, is all that can move a block of it.
            let any = map.range(first_block..=last_block).next().is_some()
                || tweak_in(&map, first_block).is_some();
            if any {
                (first_block..=last_block)
                    .map(|b| tweak_in(&map, b).and_then(|from| from.checked_mul(spb)))
                    .collect()
            } else {
                Vec::new()
            }
        };
        let mut sector = first_sector;
        while sector < end {
            let block = sector / spb;
            let within = sector % spb;
            let n = (spb - within).min(end - sector);
            let base = moved.get((block - first_block) as usize).copied().flatten();
            // `register` bounds a moved extent's tweak: the sum always fits.
            let tweak = base.map_or(Some(sector), |b| b.checked_add(within));
            debug_assert!(tweak.is_some(), "a registered tweak overflowed");
            let tweak = tweak.unwrap_or(sector);
            let at = ((sector - first_sector) * 512) as usize;
            self.cipher.decrypt_area(
                &mut data[at..at + (n * 512) as usize],
                512,
                u128::from(tweak),
                get_tweak_default,
            );
            sector += n;
        }
    }
}

impl DataSource for DecryptingSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.inner.len();
        if offset >= len || buf.is_empty() {
            return Ok(0);
        }
        let Some(rel) = offset.checked_sub(self.container_offset) else {
            return self.inner.read_at(offset, buf);
        };
        let want = (len - offset).min(buf.len() as u64) as usize;
        // Whole 512-byte sectors around the request.
        let first = rel / 512 * 512;
        let last = (rel + want as u64).div_ceil(512) * 512;
        // A request on sector boundaries (what a file system makes) is read and
        // decrypted in place; any other goes through a buffer of whole sectors.
        if first == rel && last == rel + want as u64 {
            let got = self.fill(first, &mut buf[..want])?;
            let whole = got / 512 * 512;
            self.decrypt_sectors(first / 512, &mut buf[..whole]);
            if got > whole {
                return Err(partial_sector());
            }
            return Ok(got);
        }
        let mut sectors = vec![0u8; (last - first) as usize];
        let got = self.fill(first, &mut sectors)?;
        // A short read ends in a partial sector: only whole ones decrypt.
        let whole = got / 512 * 512;
        self.decrypt_sectors(first / 512, &mut sectors[..whole]);
        let from = (rel - first) as usize;
        let n = got.saturating_sub(from).min(want);
        if from + n > whole {
            return Err(partial_sector());
        }
        buf[..n].copy_from_slice(&sectors[from..from + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

#[cfg(test)]
mod tests {
    use aes::cipher::BlockCipherEncrypt;

    use super::*;
    use crate::datasource::memory::BytesSource;

    const BLOCK: usize = 4096;

    fn wrap(key: &[u8], plain: &[u8]) -> Vec<u8> {
        let cipher = Aes128::new_from_slice(key).unwrap();
        let n = plain.len() / 8;
        let mut a = [0xA6u8; 8];
        let mut r: Vec<[u8; 8]> = plain.chunks(8).map(|c| c.try_into().unwrap()).collect();
        for j in 0..6 {
            for (i, item) in r.iter_mut().enumerate() {
                let mut block = [0u8; 16];
                block[..8].copy_from_slice(&a);
                block[8..].copy_from_slice(item);
                let mut b = aes::Block::from(block);
                cipher.encrypt_block(&mut b);
                a.copy_from_slice(&b[..8]);
                for (x, y) in a.iter_mut().zip(((n * j + i + 1) as u64).to_be_bytes()) {
                    *x ^= y;
                }
                item.copy_from_slice(&b[8..]);
            }
        }
        [a.to_vec(), r.concat()].concat()
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else {
            out.extend([0x81, value.len() as u8]);
        }
        out.extend(value);
        out
    }

    /// A key blob as the keybags hold it: the wrapped key padded to 40 bytes.
    fn blob(uuid: &[u8; 16], wrapped: &[u8], pbkdf2: Option<(u32, &[u8])>) -> Vec<u8> {
        let mut padded = wrapped.to_vec();
        padded.resize(40, 0);
        let mut inner = [
            tlv(0x80, &[0]),
            tlv(0x81, uuid),
            tlv(0x82, &[2, 0, 0, 0, 2, 0, 0x75, 0x60]),
            tlv(0x83, &padded),
        ]
        .concat();
        if let Some((iterations, salt)) = pbkdf2 {
            inner.extend(tlv(0x84, &iterations.to_be_bytes()[1..]));
            inner.extend(tlv(0x85, salt));
        }
        tlv(
            0x30,
            &[
                tlv(0x80, &[0]),
                tlv(0x81, &[7; 32]),
                tlv(0x82, &[0; 8]),
                tlv(0xA3, &inner),
            ]
            .concat(),
        )
    }

    /// A keybag object: header, entries `(uuid, tag, data)`, checksummed and
    /// encrypted at `paddr` with `uuid` as both keys.
    fn keybag(entries: &[([u8; 16], u16, Vec<u8>)], uuid: &[u8; 16], paddr: u64) -> Vec<u8> {
        let mut b = vec![0u8; BLOCK];
        b[24..28].copy_from_slice(&0x6b657973u32.to_le_bytes());
        b[32..34].copy_from_slice(&2u16.to_le_bytes());
        b[34..36].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut at = 48;
        for (u, tag, data) in entries {
            b[at..at + 16].copy_from_slice(u);
            b[at + 16..at + 18].copy_from_slice(&tag.to_le_bytes());
            b[at + 18..at + 20].copy_from_slice(&(data.len() as u16).to_le_bytes());
            b[at + 24..at + 24 + data.len()].copy_from_slice(data);
            at += (24 + data.len()).div_ceil(16) * 16;
        }
        let sum = super::super::fletcher64(&b[8..]);
        b[..8].copy_from_slice(&sum.to_le_bytes());
        xts(uuid, uuid).unwrap().encrypt_area(
            &mut b,
            512,
            u128::from(paddr) * 8,
            get_tweak_default,
        );
        b
    }

    const CONTAINER: [u8; 16] = [0xC0; 16];
    const VOLUME: [u8; 16] = [0x7A; 16];
    const KEY_UUID: [u8; 16] = [0x4C; 16];
    const VEK: [u8; 16] = *b"0123456789abcdef";

    /// A container of 8 blocks: the container keybag at 1, the volume's at 2,
    /// a sector of a volume block at 5 encrypted with the volume's keys.
    fn image(password: &str) -> (Vec<u8>, VolumeKeys) {
        let salt = [9u8; 16];
        let mut derived = [0u8; 16];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 1000, &mut derived);
        let kek = *b"kek-kek-kek-kek!";
        let record = blob(&KEY_UUID, &wrap(&derived, &kek), Some((1000, &salt)));
        let vek_blob = blob(&KEY_UUID, &wrap(&kek, &VEK), None);
        let mut range = 2u64.to_le_bytes().to_vec();
        range.extend(1u64.to_le_bytes());
        let container_kb = keybag(
            &[
                (VOLUME, TAG_UNLOCK_RECORD, range),
                (VOLUME, TAG_VOLUME_KEY, vek_blob),
                (VOLUME, TAG_HINT, b"le chien".to_vec()),
            ],
            &CONTAINER,
            1,
        );
        let volume_kb = keybag(&[([1; 16], TAG_UNLOCK_RECORD, record)], &VOLUME, 2);
        let keys = volume_keys(
            &kek,
            &parse_blob(&blob(&KEY_UUID, &wrap(&kek, &VEK), None)).unwrap(),
        )
        .unwrap();
        let mut img = vec![0u8; 8 * BLOCK];
        img[BLOCK..2 * BLOCK].copy_from_slice(&container_kb);
        img[2 * BLOCK..3 * BLOCK].copy_from_slice(&volume_kb);
        let mut data = vec![0u8; BLOCK];
        data[..11].copy_from_slice(b"hello apfs!");
        xts(&keys.k1, &keys.k2)
            .unwrap()
            .encrypt_area(&mut data, 512, 5 * 8, get_tweak_default);
        img[5 * BLOCK..6 * BLOCK].copy_from_slice(&data);
        (img, keys)
    }

    fn unlock_with(img: &[u8], secrets: &[&str]) -> Result<VolumeKeys, UnlockError> {
        let secrets: Vec<String> = secrets.iter().map(|s| s.to_string()).collect();
        unlock(
            &BytesSource::new(img.to_vec()),
            0,
            BLOCK as u32,
            &CONTAINER,
            (1, 1),
            &VOLUME,
            &secrets,
        )
    }

    #[test]
    fn the_right_secret_opens_the_volume_and_its_sectors_decrypt() {
        let (img, expected) = image("azerty");
        let keys = unlock_with(&img, &["nope", "azerty"]).unwrap();
        assert_eq!((keys.k1, keys.k2), (expected.k1, expected.k2));
        // The tweak key is SHA-256(VEK || the blob's UUID), first half.
        let mut h = Sha256::new();
        h.update(VEK);
        h.update(KEY_UUID);
        assert_eq!(keys.k2[..], h.finalize()[..16]);
        let source = DecryptingSource::new(
            Arc::new(BytesSource::new(img)),
            0,
            BLOCK as u32,
            Arc::default(),
            &keys,
        )
        .unwrap();
        // Unaligned, across the sector: the plaintext at 5 * 4096 + 6.
        let mut buf = [0u8; 5];
        assert_eq!(source.read_at(5 * BLOCK as u64 + 6, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"apfs!");
        assert_eq!(
            source
                .read_range(5 * BLOCK as u64..5 * BLOCK as u64 + 11)
                .unwrap(),
            b"hello apfs!"
        );
    }

    #[test]
    fn an_extent_moved_after_it_was_written_decrypts_with_its_crypto_id() {
        let (mut img, keys) = image("azerty");
        // Block 6 holds what was encrypted at block 3 (and block 7 what was at 4),
        // 4096 bytes each: its sectors count their tweak from 3 * 8.
        let cipher = xts(&keys.k1, &keys.k2).unwrap();
        for (at, from, text) in [
            (6usize, 3u128, &b"moved block"[..]),
            (7, 4, &b"second one"[..]),
        ] {
            let mut data = vec![0u8; BLOCK];
            data[..text.len()].copy_from_slice(text);
            cipher.encrypt_area(&mut data, 512, from * 8, get_tweak_default);
            img[at * BLOCK..(at + 1) * BLOCK].copy_from_slice(&data);
        }
        let tweaks = Arc::new(ExtentTweaks::default());
        let source = DecryptingSource::new(
            Arc::new(BytesSource::new(img)),
            0,
            BLOCK as u32,
            Arc::clone(&tweaks),
            &keys,
        )
        .unwrap();
        let head = |block: u64, n: usize| {
            source
                .read_range(block * BLOCK as u64..block * BLOCK as u64 + n as u64)
                .unwrap()
        };
        // Not registered: read at its own place, garbage.
        assert_ne!(head(6, 11), b"moved block");
        tweaks.register(6, 2, 3).unwrap();
        assert_eq!(head(6, 11), b"moved block");
        assert_eq!(head(7, 10), b"second one");
        // A read across the end of the extent: the next block is the container's own.
        assert_ne!(head(8, 4), b"\0\0\0\0");
        // The block before is untouched.
        let (img2, _) = image("azerty");
        assert_eq!(
            source
                .read_range(5 * BLOCK as u64..5 * BLOCK as u64 + 11)
                .unwrap(),
            DecryptingSource::new(
                Arc::new(BytesSource::new(img2)),
                0,
                BLOCK as u32,
                Arc::default(),
                &keys
            )
            .unwrap()
            .read_range(5 * BLOCK as u64..5 * BLOCK as u64 + 11)
            .unwrap()
        );
    }

    #[test]
    fn a_wrong_secret_says_so_with_the_hint_and_never_the_secret() {
        let (img, _) = image("azerty");
        let Err(UnlockError::NoSecretMatches { tried, hint }) =
            unlock_with(&img, &["a", "b", "azertyuiop"])
        else {
            panic!("a wrong secret must not open the volume");
        };
        assert_eq!((tried, hint.as_deref()), (3, Some("le chien")));
        let e = ForensicsError::from(UnlockError::NoSecretMatches { tried, hint }).to_string();
        assert!(e.contains("le chien") && !e.contains("azerty"), "{e}");
        assert!(e.contains(LOCKED_MARK));
        assert!(
            ForensicsError::from(UnlockError::NoSecretMatches { tried, hint: None }).is_locked()
        );
        assert!(!apfs_err("no NXSB magic").is_locked());
        assert!(matches!(
            unlock_with(&img, &[]),
            Err(UnlockError::NoSecretMatches { tried: 0, .. })
        ));
    }

    #[test]
    fn a_damaged_keybag_is_refused_never_panics() {
        let (img, _) = image("azerty");
        for cut in [0, 100, BLOCK, BLOCK + 100, 3 * BLOCK] {
            let _ = unlock_with(&img[..cut], &["azerty"]);
        }
        for step in [3usize, 17, 101] {
            let mut bad = img.clone();
            for i in (BLOCK..3 * BLOCK).step_by(step) {
                bad[i] = bad[i].wrapping_add(0x35);
            }
            assert!(unlock_with(&bad, &["azerty"]).is_err());
        }
        // Elements that claim more than there is.
        assert!(parse_blob(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(elements(&[0x83, 0x82, 0x7f]).is_empty());
        assert!(unwrap_with(&[0; 16], &[0; 23]).is_none());
    }

    /// A real encrypted container (`FORENSICS_AFF4`, `FORENSICS_APFS_PASSWORD`):
    /// the volume is mounted and its system version read.
    #[test]
    #[ignore]
    fn real_encrypted_volume() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::datasource::vdisk;
        use crate::filesystem::apfs::ApfsParser;
        use crate::filesystem::FileSystemParser;
        let (Ok(path), Ok(password)) = (
            std::env::var("FORENSICS_AFF4"),
            std::env::var("FORENSICS_APFS_PASSWORD"),
        ) else {
            return;
        };
        let disk: Arc<dyn DataSource> =
            Arc::new(vdisk::open(std::path::Path::new(&path)).unwrap().unwrap());
        let container = super::super::read_container(disk.as_ref(), 0).unwrap();
        let v = container.volumes.iter().find(|v| v.role == 0).unwrap();
        crate::crypto::document_passwords::set(vec!["wrong".into()]);
        let source = Arc::new(
            super::super::ApfsVolumeSource::new(Arc::clone(&disk), 0, &v.uuid, v.name.clone())
                .unwrap(),
        );
        let err = ApfsParser
            .mount(source.clone())
            .err()
            .map(|e| e.to_string());
        eprintln!("with a wrong secret: {err:?}");
        // Tried alone, to offer to keep a typed one.
        assert!(!crate::filesystem::apfs::password_opens(source.as_ref(), "wrong").unwrap());
        assert!(crate::filesystem::apfs::password_opens(source.as_ref(), &password).unwrap());
        crate::crypto::document_passwords::set(vec![password]);
        let fs = ApfsParser.mount(source).unwrap();
        let root = fs.read_dir("/").unwrap();
        eprintln!(
            "root: {:?}",
            root.iter().map(|e| e.name.clone()).collect::<Vec<_>>()
        );
        let version = fs
            .open_file("/System/Library/CoreServices/SystemVersion.plist")
            .unwrap();
        eprintln!(
            "{}",
            String::from_utf8_lossy(&version.read_range(0..version.len().min(600)).unwrap())
        );
        if let Ok(dir) = std::env::var("FORENSICS_APFS_DIR") {
            for e in fs.read_dir(&dir).unwrap() {
                if e.is_dir {
                    eprintln!("D {}", e.name);
                    continue;
                }
                match fs.open_file(&format!("{dir}/{}", e.name)) {
                    Ok(f) => {
                        let n = f.len().min(48);
                        let b = f.read_range(0..n).unwrap_or_default();
                        let printable = b
                            .iter()
                            .filter(|c| c.is_ascii_graphic() || **c == b' ' || **c == b'\n')
                            .count();
                        eprintln!(
                            "F {} size {} printable {}/{} head {:02x?}",
                            e.name,
                            f.len(),
                            printable,
                            b.len(),
                            &b[..b.len().min(16)]
                        );
                    }
                    Err(err) => eprintln!("F {} cannot open: {err}", e.name),
                }
            }
        }
        if std::env::var("FORENSICS_APFS_SCAN").is_ok() {
            // Every file of a text or picture extension, its beginning judged.
            let (mut checked, mut bad) = (0usize, Vec::new());
            let mut stack = vec![std::env::var("FORENSICS_APFS_ROOT").unwrap_or("/".into())];
            while let Some(dir) = stack.pop() {
                if checked > 30000 {
                    break;
                }
                let Ok(list) = fs.read_dir(&dir) else {
                    continue;
                };
                for e in list {
                    let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                    if e.is_dir {
                        if !path.starts_with("/System")
                            && !path.contains("/Library/Caches")
                            && !path.starts_with("/private/var/db")
                            && !path.starts_with("/.")
                        {
                            stack.push(path);
                        }
                        continue;
                    }
                    let ext = e
                        .name
                        .rsplit_once('.')
                        .map(|(_, x)| x.to_lowercase())
                        .unwrap_or_default();
                    let kind = match ext.as_str() {
                        "txt" | "log" | "json" | "sh" | "py" | "md" | "csv" | "h" | "c" | "js"
                        | "css" | "html" | "xml" | "strings" | "conf" | "history" | "session"
                        | "rb" | "pl" => "text",
                        "sqlite" | "db" | "sqlitedb" | "mp3" | "mp4" | "mov" | "heic" | "doc"
                        | "xls" | "ppt" => "other",
                        "png" => "png",
                        "jpg" | "jpeg" => "jpeg",
                        "gif" => "gif",
                        "pdf" => "pdf",
                        "zip" | "docx" | "xlsx" => "zip",
                        "plist" => "plist",
                        _ => continue,
                    };
                    let Ok(f) = fs.open_file(&path) else { continue };
                    if f.is_empty() {
                        continue;
                    }
                    let b = f.read_range(0..f.len().min(512)).unwrap_or_default();
                    // Garbled = looks random and is not a format that is (gzip, zip, a picture...).
                    let mut counts = [0usize; 256];
                    for c in &b {
                        counts[*c as usize] += 1;
                    }
                    let entropy: f64 = counts
                        .iter()
                        .filter(|n| **n > 0)
                        .map(|n| {
                            let p = *n as f64 / b.len() as f64;
                            -p * p.log2()
                        })
                        .sum();
                    let known = [
                        &b"\x1f\x8b"[..],
                        b"PK",
                        b"\x89PNG",
                        b"\xff\xd8",
                        b"GIF8",
                        b"%PDF",
                        b"bplist",
                        b"\xff\xfe",
                        b"\xfe\xff",
                        b"BZh",
                        b"\xfd7zXZ",
                        b"SQLite format 3",
                        b"ftyp",
                        b"\xd0\xcf\x11\xe0",
                        b"ID3",
                    ]
                    .iter()
                    .any(|m| b.starts_with(m));
                    let _ = kind;
                    let boxed = b.get(4..8).is_some_and(|t| {
                        [
                            &b"ftyp"[..],
                            b"moov",
                            b"mdat",
                            b"wide",
                            b"free",
                            b"skip",
                            b"pnot",
                        ]
                        .contains(&t)
                    });
                    let ok = known || boxed || b.len() < 64 || entropy < 7.0;
                    checked += 1;
                    if !ok {
                        bad.push((path, f.len()));
                    }
                }
            }
            eprintln!("SCAN checked {checked}, unreadable {}", bad.len());
            for (p, n) in bad.iter().take(25) {
                eprintln!("SCAN bad {p} ({n} bytes)");
            }
        }
        if let Ok(file) = std::env::var("FORENSICS_APFS_FILE") {
            let f = fs.open_file(&file).unwrap();
            eprintln!(
                "FILE {file}: {} bytes head {:02x?}",
                f.len(),
                f.read_range(0..f.len().min(24)).unwrap()
            );
        }
        // `root|name,name*|outdir|files-per-name`: copies what is found under
        // `root` (a name ending in `*` is a prefix) to `outdir`, with its path,
        // to try readers on a real volume.
        if let Ok(spec) = std::env::var("FORENSICS_APFS_FIND") {
            let parts: Vec<&str> = spec.split('|').collect();
            let (root, names, out) = (parts[0], parts[1], std::path::Path::new(parts[2]));
            let wanted: Vec<&str> = names.split(',').collect();
            let mut stack = vec![root.to_string()];
            let mut copied = 0;
            while let Some(dir) = stack.pop() {
                let Ok(list) = fs.read_dir(&dir) else {
                    continue;
                };
                for e in list {
                    let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                    let hit = wanted.iter().any(|w| match w.strip_suffix('*') {
                        Some(prefix) => e.name.starts_with(prefix),
                        None => e.name == *w,
                    });
                    if e.is_dir {
                        if hit {
                            // A whole folder wanted: every file in it.
                            let mut inner = vec![path.clone()];
                            while let Some(d) = inner.pop() {
                                for f in fs.read_dir(&d).unwrap_or_default() {
                                    let fp = format!("{}/{}", d.trim_end_matches('/'), f.name);
                                    if f.is_dir {
                                        inner.push(fp);
                                    } else if let Ok(src) = fs.open_file(&fp) {
                                        let dest = out.join(fp.trim_start_matches('/'));
                                        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
                                        std::fs::write(
                                            dest,
                                            src.read_range(0..src.len().min(256 << 20))
                                                .unwrap_or_default(),
                                        )
                                        .unwrap();
                                        copied += 1;
                                    }
                                }
                            }
                        } else if !path.starts_with("/System") && !path.contains("/Library/Caches")
                        {
                            stack.push(path);
                        }
                    } else if hit {
                        if let Ok(src) = fs.open_file(&path) {
                            let dest = out.join(path.trim_start_matches('/'));
                            std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
                            std::fs::write(
                                dest,
                                src.read_range(0..src.len().min(256 << 20))
                                    .unwrap_or_default(),
                            )
                            .unwrap();
                            copied += 1;
                        }
                    }
                }
            }
            eprintln!("FIND copied {copied}");
        }
        let ls = fs.open_file("/bin/ls").unwrap();
        eprintln!(
            "/bin/ls: {} bytes, head {:02x?}",
            ls.len(),
            ls.read_range(0..8).unwrap()
        );
        let users = fs.read_dir("/Users").unwrap();
        eprintln!(
            "users: {:?}",
            users.iter().map(|e| e.name.clone()).collect::<Vec<_>>()
        );
        // A big file read through, to the end: every extent decrypts.
        let big = fs.open_file("/usr/lib/libSystem.B.dylib").unwrap();
        eprintln!(
            "libSystem: {} bytes, tail {:02x?}",
            big.len(),
            big.read_range(big.len().saturating_sub(4)..big.len())
                .unwrap()
        );
    }

    /// Copies folders out of a real encrypted container to look at them
    /// (`FORENSICS_AFF4`, `FORENSICS_APFS_PASSWORD`, `FORENSICS_EXTRACT`: folders
    /// of the data volume separated by `|`, `FORENSICS_EXTRACT_OUT`: where to).
    #[test]
    #[ignore]
    fn real_extract_folders() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::datasource::vdisk;
        use crate::filesystem::apfs::ApfsParser;
        use crate::filesystem::FileSystemParser;
        let (Ok(path), Ok(password), Ok(folders), Ok(out)) = (
            std::env::var("FORENSICS_AFF4"),
            std::env::var("FORENSICS_APFS_PASSWORD"),
            std::env::var("FORENSICS_EXTRACT"),
            std::env::var("FORENSICS_EXTRACT_OUT"),
        ) else {
            return;
        };
        let disk: Arc<dyn DataSource> =
            Arc::new(vdisk::open(std::path::Path::new(&path)).unwrap().unwrap());
        crate::crypto::document_passwords::set(vec![password]);
        let container = super::super::read_container(disk.as_ref(), 0).unwrap();
        let v = container.volumes.iter().find(|v| v.role == 0).unwrap();
        let source = Arc::new(
            super::super::ApfsVolumeSource::new(Arc::clone(&disk), 0, &v.uuid, v.name.clone())
                .unwrap(),
        );
        let fs = ApfsParser.mount(source).unwrap();
        let mut copied = 0u64;
        for folder in folders.split('|') {
            let mut stack = vec![folder.to_string()];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = fs.read_dir(&dir) else {
                    continue;
                };
                for e in entries {
                    let inner = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                    if e.is_dir {
                        stack.push(inner);
                        continue;
                    }
                    let Ok(f) = fs.open_file(&inner) else {
                        continue;
                    };
                    if f.len() > 256 << 20 {
                        continue;
                    }
                    let Ok(bytes) = f.read_range(0..f.len()) else {
                        continue;
                    };
                    let target = std::path::Path::new(&out).join(inner.trim_start_matches('/'));
                    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                    std::fs::write(&target, bytes).unwrap();
                    copied += 1;
                }
            }
        }
        eprintln!("copied {copied} files");
    }

    /// Which volumes of a real encrypted container open with the password, and
    /// what their snapshots look like read plain and decrypted
    /// (`FORENSICS_AFF4`, `FORENSICS_APFS_PASSWORD`).
    #[test]
    #[ignore]
    fn real_encrypted_container_volumes() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::datasource::vdisk;
        use crate::filesystem::apfs::ApfsParser;
        use crate::filesystem::FileSystemParser;
        let (Ok(path), Ok(password)) = (
            std::env::var("FORENSICS_AFF4"),
            std::env::var("FORENSICS_APFS_PASSWORD"),
        ) else {
            return;
        };
        let disk: Arc<dyn DataSource> =
            Arc::new(vdisk::open(std::path::Path::new(&path)).unwrap().unwrap());
        crate::crypto::document_passwords::set(vec![password]);
        let container = super::super::read_container(disk.as_ref(), 0).unwrap();
        for v in &container.volumes {
            let info = super::super::read_volume(disk.as_ref(), 0, &v.uuid).unwrap();
            eprintln!(
                "VOLUME {} role {:#x} encrypted {} flags {:#x} snapshots {}",
                v.name,
                v.role,
                info.is_encrypted(),
                info.fs_flags,
                info.details().num_snapshots
            );
            let source = Arc::new(
                super::super::ApfsVolumeSource::new(Arc::clone(&disk), 0, &v.uuid, v.name.clone())
                    .unwrap(),
            );
            match ApfsParser.mount(source) {
                Ok(fs) => eprintln!(
                    "  mounted, root has {} entries",
                    fs.read_dir("/").map(|l| l.len()).unwrap_or(0)
                ),
                Err(e) => eprintln!("  mount failed: {e}"),
            }
            let plain = super::super::list_snapshots(disk.as_ref(), 0, &v.uuid);
            eprintln!(
                "  snapshots read plain: {:?}",
                plain.as_ref().map(|l| l.len()).map_err(|e| e.to_string())
            );
            if info.is_encrypted() {
                if let Ok(keys) = unlock(
                    disk.as_ref(),
                    0,
                    info.block_size,
                    &info.container_uuid,
                    info.keylocker,
                    &info.volume_uuid_raw,
                    &crate::crypto::document_passwords::get(),
                ) {
                    let view = DecryptingSource::new(
                        Arc::clone(&disk),
                        0,
                        info.block_size,
                        Arc::default(),
                        &keys,
                    )
                    .unwrap();
                    let dec = super::super::list_snapshots(&view, 0, &v.uuid);
                    eprintln!(
                        "  snapshots read decrypted: {:?}",
                        dec.as_ref()
                            .map(|l| l
                                .iter()
                                .map(|s| (s.name.clone(), s.xid))
                                .collect::<Vec<_>>())
                            .map_err(|e| e.to_string())
                    );
                }
            }
        }
    }

    /// What decrypting costs on top of reading (`FORENSICS_AFF4`, `FORENSICS_APFS_PASSWORD`).
    #[test]
    #[ignore]
    fn real_decryption_throughput() {
        use crate::datasource::vdisk;
        let (Ok(path), Ok(password)) = (
            std::env::var("FORENSICS_AFF4"),
            std::env::var("FORENSICS_APFS_PASSWORD"),
        ) else {
            return;
        };
        let disk: Arc<dyn DataSource> =
            Arc::new(vdisk::open(std::path::Path::new(&path)).unwrap().unwrap());
        let container = super::super::read_container(disk.as_ref(), 0).unwrap();
        let v = container.volumes.iter().find(|v| v.role == 0).unwrap();
        let info = super::super::read_volume(disk.as_ref(), 0, &v.uuid).unwrap();
        let keys = unlock(
            disk.as_ref(),
            0,
            info.block_size,
            &info.container_uuid,
            info.keylocker,
            &info.volume_uuid_raw,
            &[password],
        )
        .unwrap();
        let view =
            DecryptingSource::new(Arc::clone(&disk), 0, info.block_size, Arc::default(), &keys)
                .unwrap();
        for chunk in [4096usize, 65536, 1 << 20] {
            let mut buf = vec![0u8; chunk];
            for (name, src) in [
                ("raw", disk.as_ref() as &dyn DataSource),
                ("decrypting", &view as &dyn DataSource),
            ] {
                let t = std::time::Instant::now();
                let mut at = 20u64 << 30;
                let end = at + (256 << 20);
                while at < end {
                    at += src.read_at(at, &mut buf).unwrap() as u64;
                }
                let secs = t.elapsed().as_secs_f64();
                eprintln!(
                    "THROUGHPUT chunk {chunk:>8} {name:>10}: {:.0} MB/s",
                    256.0 / secs
                );
            }
        }
    }

    /// The fixture: a volume made by macOS 15's `diskutil apfs addVolume
    /// -passphrase motdepasse-test -passphraseHint "indice de test"` in a 16 MiB
    /// image (GPT, the container at 20 480 blocks): its own keybags and key
    /// sizes (a 256-bit KEK, a 40-byte wrap, a 256-bit VEK).
    fn macos15_image() -> Arc<dyn DataSource> {
        use std::io::Read;
        let gz = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/apfs_encrypted_macos15.dmg.gz"),
        )
        .unwrap();
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(gz.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        Arc::new(BytesSource::new(raw))
    }

    #[test]
    fn an_extent_past_the_cap_is_refused_and_an_absurd_crypto_id_is_no_tweak() {
        let tweaks = ExtentTweaks::with_limit(2);
        assert!(tweaks.register(10, 1, 100).is_ok());
        assert!(tweaks.register(20, 1, 200).is_ok());
        // Full: a new extent is refused (its file must not read as random bytes),
        // one already known is still updated.
        assert!(tweaks
            .register(30, 1, 300)
            .unwrap_err()
            .contains("trop d'étendues"));
        assert!(tweaks.register(10, 1, 101).is_ok());
        assert_eq!(tweaks.tweak_block(10), Some(101));
        // A crypto_id from the disk whose tweak no u64 holds: refused (its file is
        // then refused too), never registered to read with a wrong tweak.
        let wild = ExtentTweaks::default();
        assert!(wild
            .register(5, 4, u64::MAX)
            .unwrap_err()
            .contains("hors limites"));
        assert!(wild.register(5, 4, u64::MAX / 64).is_err());
        assert_eq!(wild.tweak_block(5), None);
        // A length running past the container's end (a damaged record): refused,
        // its tweak never given to the blocks after it.
        let bounded = ExtentTweaks::for_container(1000);
        assert!(bounded.register(900, 50, 7).is_ok());
        assert!(bounded
            .register(990, 1 << 50, 7)
            .unwrap_err()
            .contains("hors du conteneur"));
        assert_eq!(bounded.tweak_block(995), None);
        assert_eq!(bounded.tweak_block(905), Some(12));
    }

    #[test]
    fn a_loosely_typed_recovery_key_gets_its_displayed_form() {
        let shown = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ";
        assert_eq!(recovery_key_form(shown), None);
        assert_eq!(
            recovery_key_form("abcd efgh jklm npqr stuv wxyz").as_deref(),
            Some(shown)
        );
        assert_eq!(
            recovery_key_form("ABCDEFGHJKLMNPQRSTUVWXYZ").as_deref(),
            Some(shown)
        );
        assert_eq!(recovery_key_form("azertyuiop"), None);
    }

    #[test]
    fn a_volume_with_a_key_for_each_file_is_refused_with_what_to_do() {
        use crate::filesystem::apfs::refuse_per_file_keys;
        let disk = macos15_image();
        let offset = (0..4096u64)
            .map(|b| b * 4096)
            .find(|o| super::super::looks_like_container(disk.as_ref(), *o))
            .expect("a container");
        let container = super::super::read_container(disk.as_ref(), offset).unwrap();
        let v = container
            .volumes
            .iter()
            .find(|v| v.name == "Chiffre")
            .unwrap();
        let mut info = super::super::read_volume(disk.as_ref(), offset, &v.uuid).unwrap();
        assert!(refuse_per_file_keys(&info).is_ok());
        // No "one key" flag: the volume of an Apple silicon Mac.
        info.fs_flags &= !0x8;
        let refusal = refuse_per_file_keys(&info).unwrap_err().to_string();
        assert!(
            refusal.contains("clés par fichier") && refusal.contains("copie logique"),
            "{refusal}"
        );
        assert!(!ForensicsError::FileSystem(refusal).is_locked());
    }

    #[test]
    fn a_volume_made_by_macos_15_opens_with_its_passphrase_and_reads_back() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::filesystem::apfs::ApfsParser;
        use crate::filesystem::FileSystemParser;
        use md5::Digest;
        let disk = macos15_image();
        let offset = (0..4096u64)
            .map(|b| b * 4096)
            .find(|o| super::super::looks_like_container(disk.as_ref(), *o))
            .expect("a container");
        let container = super::super::read_container(disk.as_ref(), offset).unwrap();
        let v = container
            .volumes
            .iter()
            .find(|v| v.name == "Chiffre")
            .unwrap();
        let info = super::super::read_volume(disk.as_ref(), offset, &v.uuid).unwrap();
        assert!(info.is_encrypted() && info.is_one_key());
        forget_unlocked_keys();
        let mount = || {
            let source = Arc::new(
                super::super::ApfsVolumeSource::new(
                    Arc::clone(&disk),
                    offset,
                    &v.uuid,
                    v.name.clone(),
                )
                .unwrap(),
            );
            ApfsParser.mount(source)
        };
        // Wrong secrets: refused with the volume's hint, and not with the secret.
        crate::crypto::document_passwords::set(vec!["pas-le-bon".into()]);
        let refused = mount().err().unwrap();
        let err = refused.to_string();
        assert!(
            refused.is_locked() && err.contains("indice de test") && !err.contains("pas-le-bon"),
            "{err}"
        );
        crate::crypto::document_passwords::set(vec!["pas-le-bon".into(), "motdepasse-test".into()]);
        let fs = mount().unwrap();
        let names: Vec<String> = fs
            .read_dir("/")
            .unwrap()
            .iter()
            .map(|e| e.name.clone())
            .collect();
        assert!(
            ["docs", "big.bin", "hello.txt"]
                .iter()
                .all(|n| names.iter().any(|x| x == n)),
            "{names:?}"
        );
        let text = |p: &str| {
            let f = fs.open_file(p).unwrap();
            String::from_utf8(f.read_range(0..f.len()).unwrap()).unwrap()
        };
        assert_eq!(text("/hello.txt"), "bonjour du volume chiffré\n");
        assert_eq!(text("/docs/n.txt"), "second fichier\n");
        let big = fs.open_file("/big.bin").unwrap();
        let bytes = big.read_range(0..big.len()).unwrap();
        assert_eq!(bytes.len(), 300_000);
        assert_eq!(
            format!("{:x}", md5::Md5::digest(&bytes)),
            "3f8873b0f85fd1d7a39cdfbee8fcbe0d"
        );
        // Opened once, the volume's keys serve the session: no secret needed (and
        // no derivation) for the next mount -- until the case closes.
        crate::crypto::document_passwords::set(Vec::new());
        assert!(mount().is_ok());
        forget_unlocked_keys();
        assert!(mount().err().unwrap().is_locked());
        // Keys kept for another encryption of the same UUIDs (a disk encrypted
        // again, another image of it) are never used for this one: its wrapped
        // key differs, the cache misses, the volume asks for its secret.
        let wrong = VolumeKeys {
            k1: [7; 16],
            k2: [9; 16],
        };
        let fingerprint = key_fingerprint(
            disk.as_ref(),
            offset,
            info.block_size,
            &info.container_uuid,
            info.keylocker,
            &info.volume_uuid_raw,
        )
        .unwrap();
        let mut other = fingerprint.clone();
        other[0] ^= 1;
        remember_keys(&other, &wrong);
        crate::crypto::document_passwords::set(Vec::new());
        assert!(mount().err().unwrap().is_locked());
        forget_unlocked_keys();
    }

    /// Lists directories of an APFS volume's live state (`FORENSICS_IMAGE`;
    /// `FORENSICS_APFS_OFFSET`, default 0; `FORENSICS_APFS_ROLE`, default 0x40,
    /// the data volume; `FORENSICS_APFS_PASSWORD` when encrypted;
    /// `FORENSICS_APFS_LS`: paths separated by `:`, a trailing `/*` goes one
    /// level down): to see what a real machine holds before writing a reader.
    /// `FORENSICS_APFS_FIND` (`<folder>:<suffix>`) lists, recursively, the files of
    /// a folder whose name ends with one of the suffixes (separated by `|`).
    /// `FORENSICS_APFS_COPY` (paths separated by `:`) with `FORENSICS_APFS_DEST`
    /// copies those files, under their own paths, into a scratch directory.
    #[test]
    #[ignore]
    fn real_apfs_ls() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::datasource::provider::{OpenHint, SourceProviderRegistry};
        use crate::filesystem::apfs::ApfsParser;
        use crate::filesystem::FileSystemParser;
        let Ok(path) = std::env::var("FORENSICS_IMAGE") else {
            return;
        };
        let list = std::env::var("FORENSICS_APFS_LS").unwrap_or_default();
        let env_num = |name: &str, default: u64| {
            std::env::var(name).map_or(default, |v| match v.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
                None => v.parse().unwrap(),
            })
        };
        let offset = env_num("FORENSICS_APFS_OFFSET", 0);
        let role = env_num("FORENSICS_APFS_ROLE", 0x40);
        let registry = SourceProviderRegistry::with_defaults(|| {
            Err(crate::error::ForensicsError::NoProviderFor)
        });
        let disk: Arc<dyn DataSource> =
            Arc::from(registry.open(OpenHint::Image(path.into())).unwrap());
        let container = super::super::read_container(disk.as_ref(), offset).unwrap();
        let v = container
            .volumes
            .iter()
            .find(|v| u64::from(v.role) == role)
            .unwrap();
        crate::crypto::document_passwords::set(
            std::env::var("FORENSICS_APFS_PASSWORD")
                .into_iter()
                .collect(),
        );
        let source = Arc::new(
            super::super::ApfsVolumeSource::new(disk, offset, &v.uuid, v.name.clone()).unwrap(),
        );
        let fs = ApfsParser.mount(source).unwrap();
        if let Ok(find) = std::env::var("FORENSICS_APFS_FIND") {
            let (root, suffix) = find.rsplit_once(':').unwrap();
            let mut stack = vec![root.to_string()];
            let mut seen = 0usize;
            while let Some(dir) = stack.pop() {
                for e in fs.read_dir(&dir).unwrap_or_default() {
                    let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                    if e.is_dir {
                        stack.push(path);
                    } else if suffix.split('|').any(|s| path.ends_with(s)) {
                        seen += 1;
                        eprintln!("LS find {path} {}", e.logical_size);
                    }
                }
            }
            eprintln!("LS found {seen}");
        }
        if let (Ok(files), Ok(dest)) = (
            std::env::var("FORENSICS_APFS_COPY"),
            std::env::var("FORENSICS_APFS_DEST"),
        ) {
            for file in files.split(':').filter(|f| !f.is_empty()) {
                let Ok(f) = fs.open_file(file) else {
                    eprintln!("LS copy {file}: not found");
                    continue;
                };
                let to = std::path::Path::new(&dest).join(file.trim_start_matches('/'));
                std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                std::fs::write(&to, f.read_range(0..f.len()).unwrap()).unwrap();
                eprintln!("LS copy {file}: {} bytes", f.len());
            }
        }
        for dir in list.split(':').filter(|d| !d.is_empty()) {
            let (dir, deep) = match dir.strip_suffix("/*") {
                Some(d) => (d, true),
                None => (dir, false),
            };
            let entries = match fs.read_dir(dir) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("LS {dir}: unreadable ({e})");
                    continue;
                }
            };
            for e in entries {
                let size = if e.is_dir {
                    String::new()
                } else {
                    format!(" {}", e.logical_size)
                };
                eprintln!(
                    "LS {dir}/{}{}{size}",
                    e.name,
                    if e.is_dir { "/" } else { "" }
                );
                if deep && e.is_dir {
                    let sub = format!("{dir}/{}", e.name);
                    for c in fs.read_dir(&sub).unwrap_or_default() {
                        eprintln!("LS   {sub}/{}{}", c.name, if c.is_dir { "/" } else { "" });
                    }
                }
            }
        }
        crate::crypto::document_passwords::set(Vec::new());
    }

    /// The live state and every snapshot of an encrypted volume (`FORENSICS_IMAGE`,
    /// `FORENSICS_APFS_PASSWORD`, `FORENSICS_APFS_OFFSET`): what each holds under
    /// `/Users` (three levels, `Library` left out), and what changed from one to the next.
    #[test]
    #[ignore]
    fn real_encrypted_snapshots() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::datasource::provider::{OpenHint, SourceProviderRegistry};
        use crate::filesystem::apfs::ApfsParser;
        use crate::filesystem::FileSystemParser;
        use std::collections::BTreeSet;
        let (Ok(path), Ok(password), Ok(offset)) = (
            std::env::var("FORENSICS_IMAGE"),
            std::env::var("FORENSICS_APFS_PASSWORD"),
            std::env::var("FORENSICS_APFS_OFFSET"),
        ) else {
            return;
        };
        let offset: u64 = offset.parse().unwrap();
        let registry = SourceProviderRegistry::with_defaults(|| {
            Err(crate::error::ForensicsError::NoProviderFor)
        });
        let disk: Arc<dyn DataSource> =
            Arc::from(registry.open(OpenHint::Image(path.into())).unwrap());
        let container = super::super::read_container(disk.as_ref(), offset).unwrap();
        let v = container
            .volumes
            .iter()
            .find(|v| v.role == 0x40)
            .expect("a data volume");
        crate::crypto::document_passwords::set(vec![password]);
        fn tree(
            fs: &dyn crate::filesystem::FileSystem,
            dir: &str,
            depth: u32,
            out: &mut BTreeSet<String>,
        ) {
            let Ok(entries) = fs.read_dir(dir) else {
                return;
            };
            for e in entries {
                if e.name == "Library" {
                    continue;
                }
                let p = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                out.insert(p.clone());
                if e.is_dir && depth > 1 {
                    tree(fs, &p, depth - 1, out);
                }
            }
        }
        let snapshots = super::super::list_snapshots(disk.as_ref(), offset, &v.uuid).unwrap();
        let mut states: Vec<(String, Option<u64>)> = snapshots
            .iter()
            .map(|s| {
                (
                    format!("{} ({})", s.name, s.created.clone().unwrap_or_default()),
                    Some(s.xid),
                )
            })
            .collect();
        states.push(("live".into(), None));
        let mut previous: Option<BTreeSet<String>> = None;
        for (label, xid) in states {
            let source = Arc::new(
                match xid {
                    Some(x) => super::super::ApfsVolumeSource::new_snapshot(
                        Arc::clone(&disk),
                        offset,
                        &v.uuid,
                        x,
                        label.clone(),
                    ),
                    None => super::super::ApfsVolumeSource::new(
                        Arc::clone(&disk),
                        offset,
                        &v.uuid,
                        v.name.clone(),
                    ),
                }
                .unwrap(),
            );
            let fs = match ApfsParser.mount(source) {
                Ok(fs) => fs,
                Err(e) => {
                    eprintln!("SNAP {label}: mount failed: {e}");
                    continue;
                }
            };
            let mut now = BTreeSet::new();
            tree(fs.as_ref(), "/Users", 3, &mut now);
            eprintln!("SNAP {label}: {} entries under /Users", now.len());
            if let Some(prev) = &previous {
                for added in now.difference(prev) {
                    eprintln!("SNAP   + {added}");
                }
                for gone in prev.difference(&now) {
                    eprintln!("SNAP   - {gone}");
                }
            } else {
                for n in &now {
                    eprintln!("SNAP   = {n}");
                }
            }
            for name in [
                "/Users/mac/Documents/test.txt",
                "/Users/mac/Documents/test copie.txt",
            ] {
                if let Ok(f) = fs.open_file(name) {
                    let head = f.read_range(0..f.len().min(60)).unwrap_or_default();
                    eprintln!(
                        "SNAP   {name}: {} bytes {:?}",
                        f.len(),
                        String::from_utf8_lossy(&head)
                    );
                }
            }
            previous = Some(now);
        }
        crate::crypto::document_passwords::set(Vec::new());
    }

    /// Every APFS container of an image (`FORENSICS_IMAGE`): its volumes, whether
    /// they are encrypted, how many snapshots they hold. To find which real
    /// images can test what.
    #[test]
    #[ignore]
    fn real_apfs_survey() {
        use crate::datasource::provider::{OpenHint, SourceProviderRegistry};
        let Ok(path) = std::env::var("FORENSICS_IMAGE") else {
            return;
        };
        let registry = SourceProviderRegistry::with_defaults(|| {
            Err(crate::error::ForensicsError::NoProviderFor)
        });
        let disk: Arc<dyn DataSource> =
            Arc::from(registry.open(OpenHint::Image(path.into())).unwrap());
        let mut offsets = vec![0u64];
        if let Ok(Some((_, parts))) =
            crate::partition::PartitionSchemeRegistry::with_defaults().identify(disk.as_ref())
        {
            offsets.extend(parts.iter().map(|p| p.start));
        }
        for offset in offsets {
            if !super::super::looks_like_container(disk.as_ref(), offset) {
                continue;
            }
            let Ok(container) = super::super::read_container(disk.as_ref(), offset) else {
                eprintln!("SURVEY container at {offset}: unreadable");
                continue;
            };
            for v in &container.volumes {
                let Ok(info) = super::super::read_volume(disk.as_ref(), offset, &v.uuid) else {
                    continue;
                };
                let listed =
                    super::super::list_snapshots(disk.as_ref(), offset, &v.uuid).map(|l| l.len());
                eprintln!(
                    "SURVEY offset {offset} volume {:?} role {:#x} encrypted {} snapshots (superblock) {} (listed) {:?}",
                    v.name, v.role, info.is_encrypted(), info.details().num_snapshots, listed.map_err(|e| e.to_string())
                );
            }
        }
    }
}
