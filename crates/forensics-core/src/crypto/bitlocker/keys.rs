//! Key derivation and VMK/FVEK unwrap — `libbde`'s "Keys" and "FVE Volume
//! Master Key"/"FVE key"/"FVE Stretch encrypted key"/"FVE AES-CCM encrypted
//! key" sections. All actual cipher operations go through vetted
//! RustCrypto crates (`aes`, `ccm`) — this module only implements the
//! *format*-level key-unwrap sequence around them (which nested entry to
//! read, in what order, with which derived key), never AES/CCM itself.

use aes::Aes256;
use ccm::aead::array::Array;
use ccm::aead::{AeadInOut, KeyInit};
use ccm::consts::{U12, U16};
use ccm::Ccm;
use sha2::{Digest, Sha256};

use super::format::{parse_metadata_entries, FveMetadataBlock, FveMetadataEntry};
use crate::crypto::{Secret, SecretKind};
use crate::error::ForensicsError;

fn fmt_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::BitLocker(msg.into())
}

// libbde's "FVE metadata value types": the ones the VMK/FVEK unwrap path
// actually reads. Entry *types* aren't needed here -- properties/nested
// entries are always entry_type 0, only value_type tells them apart.
const VALUE_TYPE_KEY: u16 = 0x0001;
const VALUE_TYPE_STRETCH_KEY: u16 = 0x0003;
const VALUE_TYPE_AES_CCM_ENCRYPTED_KEY: u16 = 0x0005;
const VALUE_TYPE_VOLUME_MASTER_KEY: u16 = 0x0008;
const ENTRY_TYPE_VMK: u16 = 0x0002;
const ENTRY_TYPE_FVEK: u16 = 0x0003;

// libbde's "key_protection_types" -- which `SecretKind` can even apply to
// a given VMK is decided by this field alone (offset 26 of the VMK
// entry's own data), checked *before* touching that VMK's properties at
// all. Load-bearing for more than correctness: skipping a
// kind/protector mismatch up front is what keeps `unlock_vmk` from
// running the expensive stretch loop below against combinations that
// can never succeed -- see that loop's own doc comment.
const PROTECTION_TYPE_CLEAR_KEY: u16 = 0x0000;
const PROTECTION_TYPE_STARTUP_KEY: u16 = 0x0200;
const PROTECTION_TYPE_RECOVERY_PASSWORD: u16 = 0x0800;
const PROTECTION_TYPE_PASSWORD: u16 = 0x2000;

// `libbde_password.c`'s own loop only runs `iteration_count < 0x000fffff`
// (0x000fffff = 1,048,575) times chaining `last_sha256_hash` -- but it
// then does *one more* SHA256 call **outside** that loop, over the
// post-loop state (count now at 0x000fffff, last_sha256_hash from the
// loop's final round), and *that* one -- not the last loop round -- is
// the real output key. Chasing a suspected off-by-one here (2026-09-23,
// a real volume's known-correct password wasn't unlocking) confirmed the
// two are exactly equivalent: a single uniform loop over `0..0x100000`
// where round `n` (0-indexed) hashes `{last_sha256 from round n-1 (or
// zero for n=0), initial_sha256, salt, count=n}` produces, at n=0xfffff,
// bit-for-bit the same value libbde's separate "loop + 1" derives --
// verified by hand, not just by this comment's say-so. `0x100000` was
// already correct; kept as one loop rather than split into "loop + one
// more call outside it" only because that's simpler code for the same
// result.
const STRETCH_ITERATIONS: u32 = 0x100000;

/// The 88-byte structure `libbde`'s stretch-key algorithm hashes
/// `STRETCH_ITERATIONS` times: `{last_sha256[32], initial_sha256[32],
/// salt[16], count:u64 LE}`. Identical for the recovery-password and
/// user-password cases -- only how `initial_sha256` is computed differs
/// between them (see `recovery_password_initial_hash`/
/// `user_password_initial_hash` below).
fn stretch_key(initial_sha256: [u8; 32], salt: [u8; 16]) -> [u8; 32] {
    let mut last_sha256 = [0u8; 32];
    let mut buf = [0u8; 32 + 32 + 16 + 8];
    buf[32..64].copy_from_slice(&initial_sha256);
    buf[64..80].copy_from_slice(&salt);
    for count in 0..STRETCH_ITERATIONS as u64 {
        buf[0..32].copy_from_slice(&last_sha256);
        buf[80..88].copy_from_slice(&count.to_le_bytes());
        last_sha256 = Sha256::digest(buf).into();
    }
    last_sha256
}

/// A valid 48-digit recovery password: 8 groups of 6 digits, each divisible
/// by 11, packed into a 128-bit key (2 bytes per group, `group / 11` as a
/// little-endian `u16`). Accepts either the raw 48 digits or the usual
/// dash-grouped display form -- only digits are significant.
fn recovery_password_to_128bit(input: &str) -> Result<[u8; 16], ForensicsError> {
    let digits: Vec<u8> = input.bytes().filter(u8::is_ascii_digit).collect();
    if digits.len() != 48 {
        return Err(fmt_err(
            "la clé de récupération doit comporter 48 chiffres (8 groupes de 6)",
        ));
    }
    let mut key = [0u8; 16];
    for (i, chunk) in digits.chunks(6).enumerate() {
        let text = std::str::from_utf8(chunk).unwrap();
        let group: u32 = text
            .parse()
            .map_err(|_| fmt_err("clé de récupération invalide"))?;
        if !group.is_multiple_of(11) {
            return Err(fmt_err(format!(
                "groupe {} de la clé de récupération invalide (non divisible par 11)",
                i + 1
            )));
        }
        let value = (group / 11) as u16;
        key[i * 2..i * 2 + 2].copy_from_slice(&value.to_le_bytes());
    }
    Ok(key)
}

/// Format-checks a 48-digit recovery key (8 groups of 6 digits, each
/// divisible by 11) without deriving anything from it -- for the
/// case-wide BitLocker trousseau's "add a recovery key" command, so a
/// malformed entry is refused immediately rather than only failing
/// silently the first time it's tried against a locked volume.
pub fn validate_recovery_key(s: &str) -> Result<(), ForensicsError> {
    recovery_password_to_128bit(s).map(|_| ())
}

fn recovery_password_initial_hash(digits: &str) -> Result<[u8; 32], ForensicsError> {
    let key128 = recovery_password_to_128bit(digits)?;
    Ok(Sha256::digest(key128).into())
}

fn user_password_initial_hash(password: &str) -> [u8; 32] {
    let utf16le: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let once: [u8; 32] = Sha256::digest(&utf16le).into();
    Sha256::digest(once).into()
}

type BdeCcm = Ccm<Aes256, U16, U12>;

/// AES-256-CCM unwrap of one FVE-AES-CCM-encrypted-key entry's `data`
/// (`libbde`'s "FVE AES-CCM encrypted key": nonce date/time(8) +
/// nonce counter(4) + tag(16) + ciphertext). Returns the plaintext
/// "Unencrypted data" blob (`libbde`'s own name for it) unparsed --
/// `unencrypted_data_key_bytes` below picks the actual key material out of
/// it, since both VMK and FVEK unwrap share this same envelope.
fn ccm_unwrap(key: &[u8; 32], entry_data: &[u8]) -> Result<Vec<u8>, ForensicsError> {
    if entry_data.len() < 12 + 16 {
        return Err(fmt_err("entrée AES-CCM tronquée"));
    }
    let nonce = Array::<u8, U12>::try_from(&entry_data[0..12]).unwrap();
    let tag = Array::<u8, U16>::try_from(&entry_data[12..28]).unwrap();
    let mut plaintext = entry_data[28..].to_vec();
    let cipher_key = Array::<u8, _>::try_from(key.as_slice()).unwrap();
    let cipher = BdeCcm::new(&cipher_key);
    cipher
        .decrypt_inout_detached(&nonce, b"", plaintext.as_mut_slice().into(), &tag)
        .map_err(|_| {
            fmt_err("échec du déballage AES-CCM (secret incorrect ou métadonnées corrompues)")
        })?;
    Ok(plaintext)
}

/// Picks the key bytes out of a CCM-decrypted "Unencrypted data" blob
/// (`libbde`: size(4) + version(2) + unknown(2) + encryption_method(4) +
/// key_data). The leading `size` field isn't trusted for slicing -- the
/// real (already-verified-by-CCM) plaintext length is authoritative.
fn unencrypted_data_key_bytes(plaintext: &[u8]) -> Result<Vec<u8>, ForensicsError> {
    if plaintext.len() < 12 {
        return Err(fmt_err("bloc de clé déchiffré tronqué"));
    }
    Ok(plaintext[12..].to_vec())
}

fn find_nested(entries: &[FveMetadataEntry], value_type: u16) -> Option<&FveMetadataEntry> {
    entries.iter().find(|e| e.value_type == value_type)
}

/// Unwraps a VMK's `StretchKey` (0x0003) property (encryption method(4) +
/// salt(16)) plus its sibling AES-CCM encrypted key property -- shared by the
/// recovery-password and user-password cases below, which differ only in
/// how `initial_hash` was computed.
fn unwrap_via_stretch(
    properties: &[FveMetadataEntry],
    initial_hash: [u8; 32],
) -> Result<Vec<u8>, ForensicsError> {
    let stretch_entry = find_nested(properties, VALUE_TYPE_STRETCH_KEY)
        .ok_or_else(|| fmt_err("structure de clé étirée introuvable"))?;
    if stretch_entry.data.len() < 20 {
        return Err(fmt_err("clé étirée tronquée"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&stretch_entry.data[4..20]);
    // The entry to unwrap is the VMK's *own* AES-CCM property, a sibling of
    // the stretch key -- not the one nested inside the stretch key's own
    // data (a real Windows volume carries both; libbde's
    // `password_volume_master_key->aes_ccm_encrypted_key` is the sibling).
    let ccm_entry = find_nested(properties, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY)
        .ok_or_else(|| fmt_err("entrée AES-CCM introuvable"))?;
    let stretched = stretch_key(initial_hash, salt);
    ccm_unwrap(&stretched, &ccm_entry.data).and_then(|pt| unencrypted_data_key_bytes(&pt))
}

/// Given one VMK candidate's `protection_type` (`libbde`'s
/// "key_protection_types", offset 26 of the VMK entry's own data) and its
/// already-parsed `properties` (the nested entries after its 28-byte
/// header), tries to recover the VMK's 256-bit key material with
/// `secret` -- `None` the moment `protection_type` and `secret`'s own
/// kind don't structurally match (an unsupported protector like TPM
/// included), *before* touching `properties` at all.
///
/// This gate matters for more than correctness: the stretch loop
/// (`unwrap_via_stretch`, one password/recovery-key candidate) hashes
/// ~1,048,576 times by design (that's the whole point of key stretching)
/// -- worth a fraction of a second each in a release build, but real
/// seconds in an unoptimized debug one. Trying every stored secret
/// against every VMK regardless of protector type (this function's own
/// first version) turned a trousseau of a handful of secrets against a
/// real multi-protector Windows volume into a very real multi-minute
/// stall that looked exactly like a hang -- caught live (2026-09-23)
/// reloading a real BitLocker image. Checking `protection_type` first
/// means a secret only ever pays that cost against a protector it could
/// actually open.
fn unwrap_vmk_properties(
    protection_type: u16,
    properties: &[FveMetadataEntry],
    secret: &SecretKind,
) -> Option<Result<Vec<u8>, ForensicsError>> {
    match (protection_type, secret) {
        (PROTECTION_TYPE_CLEAR_KEY, SecretKind::ClearKey) => {
            // A suspended (or not yet activated) BitLocker: the VMK's "FVE
            // key" property (encryption_method(4) + a 256-bit key) is stored
            // in the clear, and *that* key opens the VMK's own AES-CCM
            // property, beside it -- the key itself is not the VMK (taken
            // for it, a real suspended volume's FVEK would not unwrap: caught
            // on a real Windows 11 disk, 2026-11-22).
            let key_entry = find_nested(properties, VALUE_TYPE_KEY)?;
            if key_entry.data.len() < 4 + 32 {
                return Some(Err(fmt_err("clé en clair tronquée")));
            }
            let mut clear = [0u8; 32];
            clear.copy_from_slice(&key_entry.data[4..36]);
            let ccm_entry = find_nested(properties, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY)?;
            Some(ccm_unwrap(&clear, &ccm_entry.data).and_then(|pt| unencrypted_data_key_bytes(&pt)))
        }
        (PROTECTION_TYPE_STARTUP_KEY, SecretKind::ExternalKey(bytes)) if bytes.len() == 32 => {
            // A BEK-file key is already full-entropy (unlike a human
            // password) -- no stretch step, straight to the AES-CCM entry.
            let mut ccm_key = [0u8; 32];
            ccm_key.copy_from_slice(bytes);
            let ccm_entry = find_nested(properties, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY)?;
            Some(
                ccm_unwrap(&ccm_key, &ccm_entry.data)
                    .and_then(|pt| unencrypted_data_key_bytes(&pt)),
            )
        }
        (PROTECTION_TYPE_RECOVERY_PASSWORD, SecretKind::RecoveryKey(digits)) => {
            let initial_hash = match recovery_password_initial_hash(digits) {
                Ok(h) => h,
                Err(e) => return Some(Err(e)),
            };
            Some(unwrap_via_stretch(properties, initial_hash))
        }
        (PROTECTION_TYPE_PASSWORD, SecretKind::Password(p)) => Some(unwrap_via_stretch(
            properties,
            user_password_initial_hash(p),
        )),
        // Mismatched kind/protector, or a protector this module doesn't
        // support unlocking from an image at all (TPM, TPM+PIN).
        _ => None,
    }
}

/// Tries every Volume Master Key structure in this FVE metadata block
/// against `secret`, returning the first one that unwraps successfully.
/// A block legitimately carries several VMKs (recovery password + a user
/// password, say) protecting the same underlying key differently -- only
/// one needs to match what the caller supplied.
pub fn unlock_vmk(metadata: &FveMetadataBlock, secret: &Secret) -> Result<Vec<u8>, ForensicsError> {
    let mut last_error = None;
    for entry in &metadata.entries {
        if entry.entry_type != ENTRY_TYPE_VMK || entry.value_type != VALUE_TYPE_VOLUME_MASTER_KEY {
            continue;
        }
        if entry.data.len() < 28 {
            continue;
        }
        let protection_type = u16::from_le_bytes(entry.data[26..28].try_into().unwrap());
        let properties = parse_metadata_entries(&entry.data[28..]);
        match unwrap_vmk_properties(protection_type, &properties, secret.kind()) {
            Some(Ok(vmk)) => return Ok(vmk),
            Some(Err(e)) => last_error = Some(e),
            None => {}
        }
    }
    Err(last_error.unwrap_or_else(|| {
        fmt_err(
            "aucune clé maîtresse de volume (VMK) ne correspond au secret fourni \
             (mot de passe/clé de récupération incorrect, ou protecteur non pris en \
             charge tel que le TPM)",
        )
    }))
}

pub struct FvekMaterial {
    pub encryption_method: u32,
    pub key_data: Vec<u8>,
}

/// Unwraps the FVEK (entry_type 0x0003, AES-CCM-encrypted directly with the
/// VMK -- no stretch step, the VMK is already full entropy) and pairs it
/// with the sector-cipher method from the metadata block header, since
/// `key_data`'s own length/split depends on it (see `cipher.rs`).
pub fn unwrap_fvek(
    vmk: &[u8],
    metadata: &FveMetadataBlock,
) -> Result<FvekMaterial, ForensicsError> {
    if vmk.len() != 32 {
        return Err(fmt_err("clé maîtresse de volume de taille inattendue"));
    }
    let mut vmk_key = [0u8; 32];
    vmk_key.copy_from_slice(vmk);

    let fvek_entry = metadata
        .entries
        .iter()
        .find(|e| {
            e.entry_type == ENTRY_TYPE_FVEK && e.value_type == VALUE_TYPE_AES_CCM_ENCRYPTED_KEY
        })
        .ok_or_else(|| fmt_err("entrée FVEK introuvable dans les métadonnées FVE"))?;

    let plaintext = ccm_unwrap(&vmk_key, &fvek_entry.data)?;
    let key_data = unencrypted_data_key_bytes(&plaintext)?;

    Ok(FvekMaterial {
        encryption_method: metadata.encryption_method,
        key_data,
    })
}

#[cfg(test)]
mod tests;
