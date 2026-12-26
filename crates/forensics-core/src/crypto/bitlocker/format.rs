//! FVE (Full Volume Encryption) on-disk format parsing — volume header,
//! metadata block header, metadata entries. Against `libyal/libbde`'s
//! "BitLocker Drive Encryption (BDE) format" documentation (the community
//! reference; Microsoft has never published this format) — the same
//! reference family already trusted in this project for
//! `libfsapfs`/`libfshfs`/`libvshadow`/`libvslvm`.
//!
//! No cryptography here, only byte layout — see `keys.rs` for key
//! derivation/unwrap and `cipher.rs` for sector decryption.
//!
//! Deliberately narrower than the full format (documented limits, not
//! oversights — see `TODO.md`):
//! - BitLocker Windows Vista (FVE metadata block header version 1, a
//!   different virtual-sector reconstruction) is rejected outright.
//! - The Encrypt-on-Write (`FVE-EOW`) structures "Used Disk Space Only"
//!   volumes use for their not-yet-encrypted regions are not parsed —
//!   such a volume is decrypted uniformly, like a fully-encrypted one.
//! - The `FVE metadata area descriptors` entry (value type `0x000f`) is not
//!   parsed either: the FVE metadata block header (version 2) carries its
//!   own `volume_header_offset`/`number_of_volume_header_sectors` fields
//!   (offsets 56/28) that give the exact same information more directly,
//!   without needing to walk the variable-length entry list for it.

use crate::error::ForensicsError;

fn fmt_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::BitLocker(msg.into())
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// BitLocker's own identifier, `4967d63b-2e29-4ad8-8399-f6a339e3d001`, as
/// stored (little-endian GUID) in a volume header -- at 160 for a Windows
/// 7+ volume, at 424 for a BitLocker To Go FAT one (`libbde`).
pub const BITLOCKER_IDENTIFIER: [u8; 16] = [
    0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01,
];

/// True as soon as the volume's own boot-sector-sized first bytes carry
/// a BitLocker signature — cheap enough to use as `DecryptionProvider::
/// detect`'s whole implementation, without committing to parsing the rest
/// (a Vista volume, rejected by [`parse_volume_header`], still matches
/// here: it's still a locked BitLocker volume, just one this module can't
/// unlock). `-FVE-FS-` is BitLocker's own; **`MSWIN4.1` is not**: it is
/// the OEM name of countless plain FAT volumes (Windows 98/ME, cameras...),
/// so a BitLocker To Go volume is recognized by the identifier GUID that
/// follows it -- otherwise every such FAT volume read as a locked
/// BitLocker one and was refused.
pub fn is_bitlocker_signature(sector: &[u8]) -> bool {
    match sector.get(3..11) {
        Some(b"-FVE-FS-") => true,
        Some(b"MSWIN4.1") => sector.get(424..440) == Some(&BITLOCKER_IDENTIFIER[..]),
        _ => false,
    }
}

#[derive(Debug)]
pub struct VolumeHeader {
    pub bytes_per_sector: u16,
    pub identifier: [u8; 16],
    pub metadata_block_offsets: [u64; 3],
}

/// Parses the 512-byte BitLocker volume header (boot sector). Both the
/// Windows 7+/"Used Disk Space Only" NTFS variant (signature `-FVE-FS-`,
/// identifier/offsets at 160/176) and the BitLocker To Go FAT variant
/// (signature `MSWIN4.1`, identifier/offsets at 424/440) share this single
/// parse: they differ only in where those fields sit, not in shape.
pub fn parse_volume_header(sector: &[u8]) -> Result<VolumeHeader, ForensicsError> {
    if sector.len() < 512 {
        return Err(fmt_err("en-tête de volume BitLocker tronqué"));
    }
    if &sector[0..3] == b"\xeb\x52\x90" && &sector[3..11] == b"-FVE-FS-" {
        return Err(fmt_err(
            "BitLocker Windows Vista n'est pas pris en charge (en-tête de volume et \
             reconstruction de secteur virtuel différentes)",
        ));
    }
    let (id_off, block_off) = match &sector[3..11] {
        b"-FVE-FS-" => (160usize, 176usize),
        b"MSWIN4.1" => (424usize, 440usize),
        _ => return Err(fmt_err("signature de volume BitLocker introuvable")),
    };
    let bytes_per_sector = read_u16(sector, 11);
    // Every sector is decrypted as whole AES blocks (CBC) / an XTS unit: a
    // size that isn't one of the real ones would panic on every read. 0 is
    // tolerated (the caller falls back to 512).
    if !matches!(bytes_per_sector, 0 | 512 | 1024 | 2048 | 4096) {
        return Err(fmt_err(format!(
            "taille de secteur BitLocker invalide ({bytes_per_sector} octets)"
        )));
    }
    let mut identifier = [0u8; 16];
    identifier.copy_from_slice(&sector[id_off..id_off + 16]);
    let metadata_block_offsets = [
        read_u64(sector, block_off),
        read_u64(sector, block_off + 8),
        read_u64(sector, block_off + 16),
    ];
    Ok(VolumeHeader {
        bytes_per_sector,
        identifier,
        metadata_block_offsets,
    })
}

/// One FVE metadata entry — `libbde`'s "FVE metadata entry": a small
/// tagged-union header (`entry_type`/`value_type`) followed by its own
/// variable-length `data`. Nested entries (a VMK's own properties, a
/// stretch key's embedded AES-CCM entry) are just more of these, parsed
/// with the same [`parse_metadata_entries`] over a sub-slice.
#[derive(Debug)]
pub struct FveMetadataEntry {
    pub entry_type: u16,
    pub value_type: u16,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub struct FveMetadataBlock {
    /// From the metadata *header* (not the block header) — the sector
    /// cipher used for this volume's data (see `cipher.rs`'s
    /// `SectorCipher`), `libbde`'s "Encryption methods" table.
    pub encryption_method: u32,
    pub number_of_volume_header_sectors: u32,
    /// Relative to the start of the volume — where the (still per-sector
    /// encrypted, keyed by *logical* offset) copy of the real volume
    /// header lives. See this module's own doc comment on why this is
    /// used instead of the `0x000f` metadata-area-descriptor entry.
    pub volume_header_offset: u64,
    /// The metadata header's own "Volume identifier" (a GUID, distinct
    /// from the volume header's separate "BitLocker identifier") --
    /// stable across the volume's whole encrypted lifetime, shown in the
    /// "Détails" tab for a BitLocker source regardless of whether it's
    /// currently unlockable with the case's own trousseau.
    pub volume_identifier: [u8; 16],
    /// A FILETIME -- when this volume was encrypted. `0` on a genuinely
    /// unset field (shown as "unknown" rather than the 1601 epoch).
    pub creation_time: u64,
    /// The *block header's* own version (always 2 here -- version 1/Vista
    /// is already rejected in [`parse_volume_header`] before this ever
    /// runs) -- shown as-is in the "Détails" tab rather than hardcoded
    /// there, so a future Vista/version-1 support doesn't need a second
    /// place to update.
    pub version: u16,
    pub entries: Vec<FveMetadataEntry>,
}

const BLOCK_HEADER_SIZE: usize = 64;
const METADATA_HEADER_SIZE: usize = 48;

/// Parses one FVE metadata block from an already-read buffer starting at
/// its own offset (the caller reads a generous, fixed-size chunk from the
/// underlying [`crate::datasource::DataSource`] — real blocks are a few KiB
/// at most). FVE metadata block header **version 2** only (Windows 7 and
/// later) — version 1 (Vista) is already rejected earlier, by
/// [`parse_volume_header`], so reaching a different version here means a
/// corrupt or genuinely unsupported block.
pub fn parse_fve_metadata_block(buf: &[u8]) -> Result<FveMetadataBlock, ForensicsError> {
    if buf.len() < BLOCK_HEADER_SIZE + METADATA_HEADER_SIZE {
        return Err(fmt_err("bloc de métadonnées FVE tronqué"));
    }
    if &buf[0..8] != b"-FVE-FS-" {
        return Err(fmt_err("signature de bloc de métadonnées FVE invalide"));
    }
    let version = read_u16(buf, 10);
    if version != 2 {
        return Err(fmt_err(format!(
            "version {version} d'en-tête de bloc de métadonnées FVE non prise en charge \
             (seule la version 2, Windows 7 et ultérieur, l'est)"
        )));
    }
    let number_of_volume_header_sectors = read_u32(buf, 28);
    let volume_header_offset = read_u64(buf, 56);

    let meta_header = &buf[BLOCK_HEADER_SIZE..];
    let metadata_size = read_u32(meta_header, 0) as usize;
    let mut volume_identifier = [0u8; 16];
    volume_identifier.copy_from_slice(&meta_header[16..32]);
    // Only the lower 16 bits are the actual method code -- `libbde`: "It is
    // currently unknown what the upper 16-bit is used for, the MSB has
    // been seen to be used". A real Windows-encrypted volume (verified
    // against `forensics-test-fixtures/BitLocker.E01`, AES-128-CBC) had
    // 0x80028002 here, not the documented 0x8002 -- masking is what makes
    // both this field's *display* and `cipher::SectorCipher::from_fvek`'s
    // dispatch (which reuses this same value) recognize it correctly.
    let encryption_method = read_u32(meta_header, 36) & 0xffff;
    let creation_time = read_u64(meta_header, 40);

    let entries_start = BLOCK_HEADER_SIZE + METADATA_HEADER_SIZE;
    let entries_end = buf.len().min(BLOCK_HEADER_SIZE + metadata_size);
    if entries_end < entries_start {
        return Err(fmt_err("taille de métadonnées FVE incohérente"));
    }
    let entries = parse_metadata_entries(&buf[entries_start..entries_end]);

    Ok(FveMetadataBlock {
        encryption_method,
        number_of_volume_header_sectors,
        volume_header_offset,
        volume_identifier,
        creation_time,
        version,
        entries,
    })
}

/// Walks a flat run of FVE metadata entries until a truncated/zero-size
/// header is hit — which is the documented, expected terminator: real
/// entries are always followed by zero-byte padding (`libbde`: "padding
/// (0-byte values), seen in Windows 8"), never an error condition, so this
/// never fails — a malformed entry just ends the list early, same
/// "a damaged record is skipped rather than failing the whole listing"
/// discipline already used throughout `filesystem/`.
pub fn parse_metadata_entries(mut buf: &[u8]) -> Vec<FveMetadataEntry> {
    let mut entries = Vec::new();
    while buf.len() >= 8 {
        let entry_size = read_u16(buf, 0) as usize;
        if entry_size < 8 || entry_size > buf.len() {
            break;
        }
        entries.push(FveMetadataEntry {
            entry_type: read_u16(buf, 2),
            value_type: read_u16(buf, 4),
            data: buf[8..entry_size].to_vec(),
        });
        buf = &buf[entry_size..];
    }
    entries
}

/// Parses a `{GUID}.BEK` startup-key file: a 48-byte header (same shape as
/// the FVE metadata header) followed by metadata entries, one of which
/// (value type `0x0009`, "FVE External Key") holds a nested `0x0001` "FVE
/// key" entry with the raw, unprotected 256-bit key data — `libbde`'s "BEK
/// file" / "FVE External Key" sections. Returns just the raw key bytes;
/// the caller tries them against every startup-key-protected VMK on the
/// volume (a mismatch fails AES-CCM tag verification cleanly, so matching
/// the file's own volume-identifier GUID up front isn't required for
/// correctness).
pub fn parse_bek_file(bytes: &[u8]) -> Result<Vec<u8>, ForensicsError> {
    if bytes.len() < METADATA_HEADER_SIZE {
        return Err(fmt_err("fichier .BEK tronqué"));
    }
    let metadata_size = read_u32(bytes, 0) as usize;
    let entries_end = bytes.len().min(metadata_size);
    if entries_end < METADATA_HEADER_SIZE {
        return Err(fmt_err("fichier .BEK : taille de métadonnées incohérente"));
    }
    let entries = parse_metadata_entries(&bytes[METADATA_HEADER_SIZE..entries_end]);
    let external_key = entries
        .iter()
        .find(|e| e.value_type == 0x0009)
        .ok_or_else(|| fmt_err("fichier .BEK : structure de clé externe introuvable"))?;
    // FVE External Key: identifier(16) + last_modification_time(8) +
    // properties (nested FVE metadata entries).
    if external_key.data.len() < 24 {
        return Err(fmt_err("fichier .BEK : structure de clé externe tronquée"));
    }
    let properties = parse_metadata_entries(&external_key.data[24..]);
    let key_entry = properties
        .iter()
        .find(|e| e.value_type == 0x0001)
        .ok_or_else(|| fmt_err("fichier .BEK : clé introuvable"))?;
    // FVE key: encryption_method(4) + key_data.
    if key_entry.data.len() < 4 {
        return Err(fmt_err("fichier .BEK : entrée de clé tronquée"));
    }
    Ok(key_entry.data[4..].to_vec())
}

#[cfg(test)]
mod tests;
