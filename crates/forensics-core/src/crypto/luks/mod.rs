//! LUKS, Linux's disk encryption (`cryptsetup`): versions 1 and 2, read-only,
//! opened with a pass phrase. A volume is a header, key slots, and the encrypted
//! payload; the *master key* is never stored in the clear but split into
//! "anti-forensic" stripes, encrypted with a key the pass phrase derives:
//!
//! 1. **Derive** the slot key from the pass phrase -- PBKDF2 (LUKS1; LUKS2's
//!    `pbkdf2`), or argon2i / argon2id (LUKS2's default).
//! 2. **Decrypt** the slot's key material with it (AES-XTS or AES-CBC, 512-byte
//!    sectors numbered from the start of the material).
//! 3. **Merge** the stripes (`AF_merge`: XOR each stripe into an accumulator that
//!    is diffused by the hash between stripes) into the master key.
//! 4. **Check** it against the volume's digest (PBKDF2 of the master key): this is
//!    what tells a right pass phrase from a wrong one -- the decryption of the
//!    material never fails.
//!
//! The payload is then read through [`LuksSource`] like any other volume: each
//! read decrypts the sectors it covers (`aes-xts-plain64`, `aes-cbc-essiv:sha256`,
//! `aes-cbc-plain64`; the IV of a LUKS2 volume's 4 096-byte sectors counts 512-byte
//! units, as dm-crypt does without `iv_large_sectors`). Serpent, Twofish and the other ciphers
//! are named and refused; so are key slots of other types and LUKS2 volumes with
//! an integrity or reencryption segment.
//!
//! Layouts (LUKS1 "On-Disk Format", LUKS2 specification): LUKS1's header is
//! big-endian, 592 bytes, eight 48-byte key slots; LUKS2's binary header
//! (4 096 bytes) is followed by a JSON area that holds the key slots, segments and
//! digests.

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, PoisonError};

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockCipherEncrypt, BlockModeDecrypt, InnerIvInit, KeyInit};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use hmac::Hmac;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use xts_mode::{get_tweak_default, Xts128};

use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

const MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const MAGIC_BACKUP: &[u8; 6] = b"SKUL\xba\xbe";
const LUKS1_SLOTS: usize = 8;
const LUKS1_SLOT_ACTIVE: u32 = 0x00AC_71F3;
const SECTOR: usize = 512;
/// Bounds on what a header may ask for (a damaged one can say anything).
const MAX_KEY_BYTES: usize = 128;
const MAX_STRIPES: usize = 1 << 16;
const MAX_MATERIAL: u64 = 64 << 20;
const MAX_JSON: u64 = 4 << 20;
/// Most a header may ask a pass phrase to cost: cryptsetup aims at a second or two
/// (a few million PBKDF2 iterations; argon2 up to 1 GiB, time cost in the tens). A
/// damaged header must not hang the reader or ask for memory it will not get (an
/// allocation failure aborts the process). Smaller in tests, which mutate headers.
const MAX_ITERATIONS: u32 = 20_000_000;
/// Twice cryptsetup's ceiling for the memory cost it benchmarks (1 GiB); the
/// blocks are reserved with a checked allocation, so a machine short of memory
/// gets an error, never an abort.
const MAX_ARGON_MEMORY_KIB: u32 = 2 << 20;
/// Time cost x memory (KiB): the work argon2 does, bounded as a whole -- 1 GiB at 4 passes
/// and 32 MiB at 1000 passes (a small-memory setting) are both real; a minute or so at most.
const MAX_ARGON_WORK: u64 = 1 << 27;
const MAX_ARGON_LANES: u32 = 64;

fn err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::Luks(msg.into())
}

fn be16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}
fn be32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn be64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |s| {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(
        &b.iter()
            .copied()
            .take_while(|&c| c != 0)
            .collect::<Vec<u8>>(),
    )
    .into_owned()
}

/// Whether `source` starts with a LUKS header (either version).
pub fn detect(source: &dyn DataSource) -> bool {
    source.read_range(0..8).is_ok_and(|b| {
        b.len() == 8
            && (&b[..6] == MAGIC || &b[..6] == MAGIC_BACKUP)
            && matches!(be16(&b, 6), 1 | 2)
    })
}

/// A hash a header names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

impl Hash {
    fn named(name: &str) -> Result<Self, ForensicsError> {
        match name.to_lowercase().as_str() {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(err(format!("hash '{other}' is not supported"))),
        }
    }

    fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            d.finalize().to_vec()
        }
        match self {
            Self::Sha1 => run::<Sha1>(parts),
            Self::Sha256 => run::<Sha256>(parts),
            Self::Sha512 => run::<Sha512>(parts),
        }
    }

    fn pbkdf2(self, pass: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        let iterations = iterations.max(1);
        let _ = match self {
            Self::Sha1 => pbkdf2::pbkdf2::<Hmac<Sha1>>(pass, salt, iterations, out),
            Self::Sha256 => pbkdf2::pbkdf2::<Hmac<Sha256>>(pass, salt, iterations, out),
            Self::Sha512 => pbkdf2::pbkdf2::<Hmac<Sha512>>(pass, salt, iterations, out),
        };
    }
}

/// How the sectors of an area or of the payload are encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    XtsPlain64,
    CbcEssivSha256,
    CbcPlain64,
}

/// `aes-xts-plain64`, `aes-cbc-essiv:sha256`...
fn parse_cipher(spec: &str) -> Result<Mode, ForensicsError> {
    let s = spec.to_lowercase();
    let mode = match s.as_str() {
        "aes-xts-plain64" | "aes-xts-plain" => Mode::XtsPlain64,
        "aes-cbc-essiv:sha256" => Mode::CbcEssivSha256,
        "aes-cbc-plain64" | "aes-cbc-plain" => Mode::CbcPlain64,
        other => return Err(err(format!("cipher '{other}' is not supported"))),
    };
    Ok(mode)
}

/// A keyed sector cipher.
enum Cipher {
    Xts128(Box<Xts128<Aes128>>),
    Xts256(Box<Xts128<Aes256>>),
    Cbc128 {
        key: Box<Aes128>,
        essiv: Option<Box<Aes256>>,
    },
    Cbc256 {
        key: Box<Aes256>,
        essiv: Option<Box<Aes256>>,
    },
}

impl Cipher {
    fn new(mode: Mode, key: &[u8]) -> Result<Self, ForensicsError> {
        let bad = || err("key of an unexpected size");
        let essiv = |key: &[u8]| -> Box<Aes256> {
            // ESSIV: the salt is the hash of the key, used as an AES-256 key.
            let salt: [u8; 32] = Sha256::digest(key).into();
            Box::new(Aes256::new((&salt).into()))
        };
        Ok(match (mode, key.len()) {
            (Mode::XtsPlain64, 32) => Self::Xts128(Box::new(Xts128::new(
                Aes128::new(<&[u8; 16]>::try_from(&key[..16]).map_err(|_| bad())?.into()),
                Aes128::new(<&[u8; 16]>::try_from(&key[16..]).map_err(|_| bad())?.into()),
            ))),
            (Mode::XtsPlain64, 64) => Self::Xts256(Box::new(Xts128::new(
                Aes256::new(<&[u8; 32]>::try_from(&key[..32]).map_err(|_| bad())?.into()),
                Aes256::new(<&[u8; 32]>::try_from(&key[32..]).map_err(|_| bad())?.into()),
            ))),
            (Mode::CbcEssivSha256 | Mode::CbcPlain64, 16) => Self::Cbc128 {
                key: Box::new(Aes128::new(
                    <&[u8; 16]>::try_from(key).map_err(|_| bad())?.into(),
                )),
                essiv: (mode == Mode::CbcEssivSha256).then(|| essiv(key)),
            },
            (Mode::CbcEssivSha256 | Mode::CbcPlain64, 32) => Self::Cbc256 {
                key: Box::new(Aes256::new(
                    <&[u8; 32]>::try_from(key).map_err(|_| bad())?.into(),
                )),
                essiv: (mode == Mode::CbcEssivSha256).then(|| essiv(key)),
            },
            _ => return Err(bad()),
        })
    }

    /// Decrypts one sector in place; `n` is the sector number its IV or tweak is made of.
    fn decrypt_sector(&self, n: u64, buf: &mut [u8]) {
        let iv = |essiv: &Option<Box<Aes256>>| -> [u8; 16] {
            let mut iv = [0u8; 16];
            iv[..8].copy_from_slice(&n.to_le_bytes());
            if let Some(e) = essiv {
                let mut block = aes::Block::from(iv);
                e.encrypt_block(&mut block);
                iv.copy_from_slice(&block);
            }
            iv
        };
        match self {
            Self::Xts128(x) => x.decrypt_sector(buf, get_tweak_default(u128::from(n))),
            Self::Xts256(x) => x.decrypt_sector(buf, get_tweak_default(u128::from(n))),
            Self::Cbc128 { key, essiv } => {
                let iv = iv(essiv);
                if let Ok(d) =
                    cbc::Decryptor::<Aes128>::inner_iv_init(key.as_ref().clone(), &iv.into())
                        .decrypt_padded::<NoPadding>(buf)
                {
                    let _ = d;
                }
            }
            Self::Cbc256 { key, essiv } => {
                let iv = iv(essiv);
                if let Ok(d) =
                    cbc::Decryptor::<Aes256>::inner_iv_init(key.as_ref().clone(), &iv.into())
                        .decrypt_padded::<NoPadding>(buf)
                {
                    let _ = d;
                }
            }
        }
    }

    /// `data` (whole sectors of `sector` bytes) decrypted, `first` being the number of
    /// its first 512-byte sector. dm-crypt counts the IV in 512-byte units even for
    /// LUKS2's 4 096-byte sectors (no `iv_large_sectors`): a sector of 4 096 bytes
    /// has the number of its first 512 (verified against the kernel).
    fn decrypt(&self, first: u64, sector: usize, data: &mut [u8]) {
        let step = (sector / SECTOR) as u64;
        for (i, chunk) in data.chunks_exact_mut(sector).enumerate() {
            self.decrypt_sector(first + i as u64 * step, chunk);
        }
    }
}

/// `AF_merge`: the master key out of its stripes.
fn af_merge(material: &[u8], key_len: usize, stripes: usize, hash: Hash) -> Option<Vec<u8>> {
    if stripes == 0 || material.len() < key_len.checked_mul(stripes)? {
        return None;
    }
    let ds = hash.size();
    let diffuse = |buf: &mut [u8]| {
        let mut out = Vec::with_capacity(buf.len());
        for (i, chunk) in buf.chunks(ds).enumerate() {
            let h = hash.digest(&[&(i as u32).to_be_bytes(), chunk]);
            out.extend_from_slice(&h[..chunk.len()]);
        }
        buf.copy_from_slice(&out);
    };
    let mut d = vec![0u8; key_len];
    for s in 0..stripes - 1 {
        for (x, y) in d.iter_mut().zip(&material[s * key_len..(s + 1) * key_len]) {
            *x ^= y;
        }
        diffuse(&mut d);
    }
    let last = &material[(stripes - 1) * key_len..stripes * key_len];
    Some(d.iter().zip(last).map(|(a, b)| a ^ b).collect())
}

/// What a key slot is, for the unlock.
struct Slot {
    /// How the pass phrase becomes the slot key.
    kdf: Kdf,
    key_len: usize,
    stripes: usize,
    af_hash: Hash,
    /// The key material: where (bytes), how long (bytes), how encrypted.
    area_offset: u64,
    area_len: u64,
    area_cipher: Mode,
    area_key_len: usize,
    digest: usize,
}

enum Kdf {
    Pbkdf2 {
        hash: Hash,
        salt: Vec<u8>,
        iterations: u32,
    },
    Argon2 {
        id: bool,
        salt: Vec<u8>,
        time: u32,
        memory_kib: u32,
        cpus: u32,
    },
}

/// A digest that checks a master key.
struct Digest_ {
    hash: Hash,
    salt: Vec<u8>,
    iterations: u32,
    expected: Vec<u8>,
}

/// Where the payload is and how it is encrypted.
struct Segment {
    offset: u64,
    /// `None`: to the end of the device.
    size: Option<u64>,
    mode: Mode,
    sector: usize,
    iv_tweak: u64,
}

/// A header, parsed: enough to try pass phrases and to show.
pub struct LuksHeader {
    pub version: u16,
    pub uuid: String,
    pub label: String,
    /// `aes-xts-plain64`...
    pub cipher: String,
    pub key_bits: usize,
    pub active_slots: usize,
    pub kdfs: Vec<String>,
    slots: Vec<Slot>,
    digests: Vec<Digest_>,
    segment: Segment,
}

impl LuksHeader {
    pub fn parse(source: &dyn DataSource) -> Result<Self, ForensicsError> {
        let head = source
            .read_range(0..4096)
            .map_err(|e| err(format!("header unreadable: {e}")))?;
        if head.len() < 592 || !(&head[..6] == MAGIC || &head[..6] == MAGIC_BACKUP) {
            return Err(err("not a LUKS header"));
        }
        match be16(&head, 6) {
            1 => Self::parse1(&head),
            2 => Self::parse2(source, &head),
            v => Err(err(format!("LUKS version {v} is not known"))),
        }
    }

    fn parse1(h: &[u8]) -> Result<Self, ForensicsError> {
        let cipher_name = text(&h[8..40]);
        let cipher_mode = text(&h[40..72]);
        let hash = Hash::named(&text(&h[72..104]))?;
        let payload = u64::from(be32(h, 104)) * SECTOR as u64;
        let key_len = be32(h, 108) as usize;
        if key_len == 0 || key_len > MAX_KEY_BYTES {
            return Err(err("LUKS1: invalid key size"));
        }
        let cipher = format!("{cipher_name}-{cipher_mode}");
        let mode = parse_cipher(&cipher)?;
        // Run for every pass phrase a slot opens: a cost past what any real
        // volume uses is refused, never billions of rounds per secret tried.
        let iterations = be32(h, 164);
        if iterations > MAX_ITERATIONS {
            return Err(err("LUKS1: digest iteration count out of range"));
        }
        let digest = Digest_ {
            hash,
            expected: h[112..132].to_vec(),
            salt: h[132..164].to_vec(),
            iterations,
        };
        let mut slots = Vec::new();
        for i in 0..LUKS1_SLOTS {
            let s = 208 + i * 48;
            if be32(h, s) != LUKS1_SLOT_ACTIVE {
                continue;
            }
            let stripes = be32(h, s + 44) as usize;
            if stripes == 0 || stripes > MAX_STRIPES {
                continue;
            }
            slots.push(Slot {
                kdf: Kdf::Pbkdf2 {
                    hash,
                    salt: h[s + 8..s + 40].to_vec(),
                    iterations: be32(h, s + 4).min(MAX_ITERATIONS),
                },
                key_len,
                stripes,
                af_hash: hash,
                area_offset: u64::from(be32(h, s + 40)) * SECTOR as u64,
                area_len: ((key_len * stripes).div_ceil(SECTOR) * SECTOR) as u64,
                area_cipher: mode,
                area_key_len: key_len,
                digest: 0,
            });
        }
        Ok(Self {
            version: 1,
            uuid: text(&h[168..208]),
            label: String::new(),
            cipher,
            key_bits: key_len * 8,
            active_slots: slots.len(),
            kdfs: vec![format!("pbkdf2-{}", text(&h[72..104]))],
            slots,
            digests: vec![digest],
            segment: Segment {
                offset: payload,
                size: None,
                mode,
                sector: SECTOR,
                iv_tweak: 0,
            },
        })
    }

    fn parse2(source: &dyn DataSource, head: &[u8]) -> Result<Self, ForensicsError> {
        let hdr_size = be64(head, 8);
        if !(16384..=MAX_JSON + 4096).contains(&hdr_size) {
            return Err(err("LUKS2: invalid header size"));
        }
        let json_raw = source
            .read_range(4096..hdr_size)
            .map_err(|e| err(format!("LUKS2 metadata unreadable: {e}")))?;
        let end = json_raw
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(json_raw.len());
        let j: Value = serde_json::from_slice(&json_raw[..end])
            .map_err(|e| err(format!("LUKS2 metadata is not valid JSON: {e}")))?;
        let num = |v: &Value| -> Option<u64> {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        };
        let b64 = |v: &Value| -> Option<Vec<u8>> {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_str()?)
                .ok()
        };
        // Segments: the first of type `crypt`.
        let seg = j
            .get("segments")
            .and_then(Value::as_object)
            .and_then(|m| {
                m.values()
                    .find(|s| s.get("type").and_then(Value::as_str) == Some("crypt"))
            })
            .ok_or_else(|| err("LUKS2: no encrypted segment"))?;
        let seg_cipher = seg.get("encryption").and_then(Value::as_str).unwrap_or("");
        let segment = Segment {
            offset: seg.get("offset").and_then(num).unwrap_or(0),
            size: seg.get("size").and_then(num),
            mode: parse_cipher(seg_cipher)?,
            sector: seg.get("sector_size").and_then(num).unwrap_or(512) as usize,
            iv_tweak: seg.get("iv_tweak").and_then(num).unwrap_or(0),
        };
        if !matches!(segment.sector, 512 | 1024 | 2048 | 4096) {
            return Err(err("LUKS2: invalid sector size"));
        }
        let mut digests = Vec::new();
        let mut digest_of_slot: std::collections::HashMap<String, usize> = Default::default();
        for d in j
            .get("digests")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
        {
            if d.get("type").and_then(Value::as_str) != Some("pbkdf2") {
                continue;
            }
            let (Some(hash), Some(salt), Some(expected), Some(iterations)) = (
                d.get("hash")
                    .and_then(Value::as_str)
                    .and_then(|h| Hash::named(h).ok()),
                d.get("salt").and_then(b64),
                d.get("digest").and_then(b64),
                d.get("iterations").and_then(num),
            ) else {
                continue;
            };
            for k in d
                .get("keyslots")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(k) = k.as_str() {
                    digest_of_slot.insert(k.to_string(), digests.len());
                }
            }
            digests.push(Digest_ {
                hash,
                salt,
                iterations: u32::try_from(iterations)
                    .unwrap_or(u32::MAX)
                    .min(MAX_ITERATIONS),
                expected,
            });
        }
        let mut slots = Vec::new();
        let mut kdfs = Vec::new();
        for (id, s) in j
            .get("keyslots")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if s.get("type").and_then(Value::as_str) != Some("luks2") {
                continue;
            }
            let (Some(key_len), Some(af), Some(area), Some(kdf)) = (
                s.get("key_size").and_then(num),
                s.get("af"),
                s.get("area"),
                s.get("kdf"),
            ) else {
                continue;
            };
            let key_len = key_len as usize;
            let stripes = af.get("stripes").and_then(num).unwrap_or(0) as usize;
            let area_len = area.get("size").and_then(num).unwrap_or(0);
            if key_len == 0
                || key_len > MAX_KEY_BYTES
                || stripes == 0
                || stripes > MAX_STRIPES
                || area_len > MAX_MATERIAL
                || area.get("type").and_then(Value::as_str) != Some("raw")
            {
                continue;
            }
            let (Some(af_hash), Some(area_cipher), Some(salt), Some(&digest)) = (
                af.get("hash")
                    .and_then(Value::as_str)
                    .and_then(|h| Hash::named(h).ok()),
                area.get("encryption")
                    .and_then(Value::as_str)
                    .and_then(|c| parse_cipher(c).ok()),
                kdf.get("salt").and_then(b64),
                digest_of_slot.get(id),
            ) else {
                continue;
            };
            let kind = kdf.get("type").and_then(Value::as_str).unwrap_or("");
            let kdf = match kind {
                "pbkdf2" => {
                    let Some(hash) = kdf
                        .get("hash")
                        .and_then(Value::as_str)
                        .and_then(|h| Hash::named(h).ok())
                    else {
                        continue;
                    };
                    kdfs.push(format!("pbkdf2-{}", hash_name(hash)));
                    Kdf::Pbkdf2 {
                        hash,
                        salt,
                        iterations: kdf
                            .get("iterations")
                            .and_then(num)
                            .map_or(1, |i| u32::try_from(i).unwrap_or(u32::MAX))
                            .min(MAX_ITERATIONS),
                    }
                }
                "argon2i" | "argon2id" => {
                    kdfs.push(kind.to_string());
                    Kdf::Argon2 {
                        id: kind == "argon2id",
                        salt,
                        time: kdf.get("time").and_then(num).unwrap_or(1) as u32,
                        memory_kib: kdf
                            .get("memory")
                            .and_then(num)
                            .unwrap_or(0)
                            .min(u64::from(u32::MAX)) as u32,
                        cpus: kdf.get("cpus").and_then(num).unwrap_or(1) as u32,
                    }
                }
                _ => continue,
            };
            // The area's key is allocated before anything checks it: a size
            // no cipher has is a damaged slot, not terabytes asked for.
            let area_key_len = area.get("key_size").and_then(num).unwrap_or(key_len as u64);
            if area_key_len == 0 || area_key_len > MAX_KEY_BYTES as u64 {
                continue;
            }
            let area_key_len = area_key_len as usize;
            slots.push(Slot {
                kdf,
                key_len,
                stripes,
                af_hash,
                area_offset: area.get("offset").and_then(num).unwrap_or(0),
                area_len,
                area_cipher,
                area_key_len,
                digest,
            });
        }
        let cipher = seg_cipher.to_string();
        Ok(Self {
            version: 2,
            uuid: text(&head[168..208]),
            label: text(&head[24..72]),
            cipher,
            key_bits: slots.first().map_or(0, |s| s.key_len * 8),
            active_slots: slots.len(),
            kdfs,
            slots,
            digests,
            segment,
        })
    }

    /// The master key a pass phrase opens, if any slot takes it.
    fn master_key(
        &self,
        source: &dyn DataSource,
        pass: &[u8],
    ) -> Result<Option<Vec<u8>>, ForensicsError> {
        for slot in &self.slots {
            let mut slot_key = vec![0u8; slot.area_key_len];
            match &slot.kdf {
                Kdf::Pbkdf2 {
                    hash,
                    salt,
                    iterations,
                } => {
                    hash.pbkdf2(pass, salt, *iterations, &mut slot_key);
                }
                Kdf::Argon2 {
                    id,
                    salt,
                    time,
                    memory_kib,
                    cpus,
                } => {
                    if *memory_kib == 0
                        || *memory_kib > MAX_ARGON_MEMORY_KIB
                        || *time == 0
                        || u64::from(*time) * u64::from(*memory_kib) > MAX_ARGON_WORK
                        || *cpus > MAX_ARGON_LANES
                    {
                        return Err(err("LUKS2: argon2 memory cost out of range"));
                    }
                    let algo = if *id {
                        argon2::Algorithm::Argon2id
                    } else {
                        argon2::Algorithm::Argon2i
                    };
                    let params = argon2::Params::new(
                        *memory_kib,
                        *time,
                        (*cpus).max(1),
                        Some(slot_key.len()),
                    )
                    .map_err(|e| err(format!("LUKS2: argon2 parameters: {e}")))?;
                    let mut blocks: Vec<argon2::Block> = Vec::new();
                    blocks
                        .try_reserve_exact(params.block_count())
                        .map_err(|_| err("LUKS2: not enough memory for argon2"))?;
                    blocks.resize(params.block_count(), argon2::Block::new());
                    argon2::Argon2::new(algo, argon2::Version::V0x13, params)
                        .hash_password_into_with_memory(pass, salt, &mut slot_key, &mut blocks)
                        .map_err(|e| err(format!("LUKS2: argon2: {e}")))?;
                }
            }
            let len = slot.area_len.min(MAX_MATERIAL) as usize;
            let mut material = source
                .read_range(slot.area_offset..slot.area_offset + len as u64)
                .map_err(|e| err(format!("key material unreadable: {e}")))?;
            material.truncate(material.len() / SECTOR * SECTOR);
            let Ok(cipher) = Cipher::new(slot.area_cipher, &slot_key) else {
                continue;
            };
            cipher.decrypt(0, SECTOR, &mut material);
            let Some(mk) = af_merge(&material, slot.key_len, slot.stripes, slot.af_hash) else {
                continue;
            };
            let Some(d) = self.digests.get(slot.digest) else {
                continue;
            };
            let mut check = vec![0u8; d.expected.len()];
            d.hash.pbkdf2(&mk, &d.salt, d.iterations, &mut check);
            if check == d.expected {
                return Ok(Some(mk));
            }
        }
        Ok(None)
    }
}

fn hash_name(h: Hash) -> &'static str {
    match h {
        Hash::Sha1 => "sha1",
        Hash::Sha256 => "sha256",
        Hash::Sha512 => "sha512",
    }
}

/// Opens a LUKS volume with a pass phrase: the decrypted payload as a data source, or
/// `Ok(None)` when no key slot takes it (so a list of candidates can be tried).
pub fn unlock(
    source: Arc<dyn DataSource>,
    pass: &str,
) -> Result<Option<Arc<dyn DataSource>>, ForensicsError> {
    unlock_key(source, pass.as_bytes())
}

/// [`unlock`] with a key given as bytes: a key file's content (`crypttab`), which a
/// key slot takes as it takes a pass phrase.
pub fn unlock_key(
    source: Arc<dyn DataSource>,
    key: &[u8],
) -> Result<Option<Arc<dyn DataSource>>, ForensicsError> {
    let header = LuksHeader::parse(source.as_ref())?;
    let Some(mk) = header.master_key(source.as_ref(), key)? else {
        return Ok(None);
    };
    let cipher = Cipher::new(header.segment.mode, &mk)?;
    let seg = &header.segment;
    let total = source.len();
    let payload = total.saturating_sub(seg.offset);
    let size = seg.size.map_or(payload, |s| s.min(payload));
    let metadata = SourceMetadata {
        display_name: format!("LUKS{} volume", header.version),
        backend_kind: BackendKind::LuksVolume,
        origin_path: None,
        size,
        created: None,
        modified: None,
        accessed: None,
        readonly_verified: source.metadata().readonly_verified,
        platform_attributes: Default::default(),
    };
    Ok(Some(Arc::new(LuksSource {
        parent: source,
        cipher,
        offset: seg.offset,
        sector: seg.sector,
        iv_tweak: seg.iv_tweak,
        // LUKS1's IV counts 512-byte sectors; LUKS2's counts sectors of its own size.
        size,
        last: Mutex::new(None),
        metadata,
    })))
}

/// The decrypted payload as an ordinary [`DataSource`].
pub struct LuksSource {
    parent: Arc<dyn DataSource>,
    cipher: Cipher,
    offset: u64,
    sector: usize,
    iv_tweak: u64,
    size: u64,
    /// The last sector decrypted: filesystem readers re-read the same one a lot.
    last: Mutex<Option<(u64, Vec<u8>)>>,
    metadata: SourceMetadata,
}

impl DataSource for LuksSource {
    fn len(&self) -> u64 {
        self.size
    }

    fn sequential(&self) -> bool {
        self.parent.sequential()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        let sector = self.sector as u64;
        let first = offset / sector;
        let last = (offset + want as u64 - 1) / sector;
        let n = (last - first + 1) as usize;
        let mut data = vec![0u8; n * self.sector];
        // A single sector read again and again is served from the last one decrypted.
        let cached = if n == 1 {
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .filter(|(s, _)| *s == first)
                .map(|(_, d)| d.clone())
        } else {
            None
        };
        if let Some(d) = cached {
            data.copy_from_slice(&d);
        } else {
            let mut got = 0;
            while got < data.len() {
                let k = self
                    .parent
                    .read_at(self.offset + first * sector + got as u64, &mut data[got..])?;
                if k == 0 {
                    break;
                }
                got += k;
            }
            data[got..].fill(0);
            // The IV counts 512-byte units: the first 512 of the first sector.
            self.cipher.decrypt(
                first * (sector / SECTOR as u64) + self.iv_tweak,
                self.sector,
                &mut data,
            );
            if n == 1 {
                *self.last.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((first, data.clone()));
            }
        }
        let start = (offset - first * sector) as usize;
        buf[..want].copy_from_slice(&data[start..start + want]);
        Ok(want)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}
