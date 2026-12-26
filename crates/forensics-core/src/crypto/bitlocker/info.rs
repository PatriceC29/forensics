//! Human-readable, secret-free facts about a BitLocker volume -- version,
//! encryption method, volume identifier -- for the "Détails" tab (§9),
//! shown for a BitLocker partition whether or not the case's own
//! trousseau (`crate::case::secrets`) can currently unlock it. Everything
//! here comes straight from the FVE metadata block header alone; no VMK/
//! FVEK unwrap involved.

use super::format::parse_volume_header;
use super::read_best_metadata_block;
use crate::datasource::DataSource;
use crate::dates::text_of_filetime;
use crate::error::ForensicsError;

fn fmt_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::BitLocker(msg.into())
}

/// A standard Windows/COM GUID: `data1`/`data2`/`data3` little-endian,
/// `data4`'s 8 bytes verbatim -- same layout (and, deliberately, the same
/// few duplicated lines rather than a cross-module dependency) as
/// `crate::vss::read_guid`.
fn format_guid(g: &[u8; 16]) -> String {
    let data1 = u32::from_le_bytes(g[0..4].try_into().unwrap());
    let data2 = u16::from_le_bytes(g[4..6].try_into().unwrap());
    let data3 = u16::from_le_bytes(g[6..8].try_into().unwrap());
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

/// `libbde`'s "Encryption methods" table -- the same codes
/// `cipher::SectorCipher::from_fvek` matches on, named here for display
/// rather than dispatch. The Elephant Diffuser variants are named even
/// though unlockable (`cipher.rs` rejects them) so the "Détails" tab can
/// still tell the user *why* a volume with those two codes won't open.
fn encryption_method_name(method: u32) -> String {
    match method {
        0x8000 => "AES-128-CBC + Elephant Diffuser".to_string(),
        0x8001 => "AES-256-CBC + Elephant Diffuser".to_string(),
        0x8002 => "AES-128-CBC".to_string(),
        0x8003 => "AES-256-CBC".to_string(),
        0x8004 => "AES-128-XTS".to_string(),
        0x8005 => "AES-256-XTS".to_string(),
        other => format!("Inconnue (0x{other:04x})"),
    }
}

// libbde's "FVE Volume Master Key" entry shape -- deliberately duplicated
// from `keys.rs`'s own copies (same rationale as `format_guid`/
// `format_filetime` above) rather than made `pub(crate)` there: this
// module only ever *reads* these entries for display, never unwraps one,
// so it has no reason to share `keys.rs`'s own unlock-path constants.
const ENTRY_TYPE_VMK: u16 = 0x0002;
const VALUE_TYPE_VOLUME_MASTER_KEY: u16 = 0x0008;

/// `libbde`'s "Key protection types" table -- every kind a VMK can carry,
/// including TPM/TPM+PIN (structurally unlockable from a read-only image
/// regardless, per this module's own top-level doc comment) so the
/// "Détails" tab can still tell the investigator *what* protects a volume
/// even when this app can't open it.
fn protection_type_name(protection_type: u16) -> String {
    match protection_type {
        0x0000 => "Clé en clair".to_string(),
        0x0100 => "TPM".to_string(),
        0x0200 => "Clé de démarrage (fichier .BEK)".to_string(),
        0x0500 => "TPM + code PIN".to_string(),
        0x0800 => "Clé de récupération".to_string(),
        0x2000 => "Mot de passe".to_string(),
        other => format!("Inconnu (0x{other:04x})"),
    }
}

/// One key protector (VMK) on the volume -- `libbde`'s "FVE Volume Master
/// Key" entry, X-Ways' own "Key identifier" / "Protection type" pair.
/// `last_modification_time` is this *protector's* own timestamp (when it
/// was set/changed -- e.g. when a password was configured), distinct from
/// the volume's overall `creation_time` above.
pub struct BitLockerKeyProtectorInfo {
    pub identifier: String,
    pub protection_type: String,
    pub last_modification_time: Option<String>,
}

fn key_protectors(entries: &[super::format::FveMetadataEntry]) -> Vec<BitLockerKeyProtectorInfo> {
    entries
        .iter()
        .filter(|e| e.entry_type == ENTRY_TYPE_VMK && e.value_type == VALUE_TYPE_VOLUME_MASTER_KEY)
        .filter_map(|e| {
            // identifier(16) + last_modification_time(8) + unknown(2) +
            // protection_type(2) + properties -- `libbde`'s own layout.
            if e.data.len() < 28 {
                return None;
            }
            let mut identifier = [0u8; 16];
            identifier.copy_from_slice(&e.data[0..16]);
            let last_modification_time = u64::from_le_bytes(e.data[16..24].try_into().unwrap());
            let protection_type = u16::from_le_bytes(e.data[26..28].try_into().unwrap());
            Some(BitLockerKeyProtectorInfo {
                identifier: format_guid(&identifier),
                protection_type: protection_type_name(protection_type),
                last_modification_time: text_of_filetime(last_modification_time),
            })
        })
        .collect()
}

pub struct BitLockerVolumeInfo {
    pub version: u16,
    pub volume_identifier: String,
    pub encryption_method: String,
    pub creation_time: Option<String>,
    pub bytes_per_sector: u16,
    pub sector_count: u64,
    pub key_protectors: Vec<BitLockerKeyProtectorInfo>,
}

/// Reads just enough of a BitLocker volume to describe it -- the volume
/// header plus whichever of the 3 FVE metadata block copies parses first
/// (same "first valid one is as good as any" choice `unlock` itself
/// makes) -- without touching any VMK/FVEK/secret at all. Works on a
/// still-locked volume exactly as well as an unlocked one. Matches the
/// shape of a real forensic tool's own BitLocker summary (verified
/// field-for-field against X-Ways' report on `forensics-test-fixtures/
/// BitLocker.E01`).
pub fn describe(source: &dyn DataSource) -> Result<BitLockerVolumeInfo, ForensicsError> {
    let mut sector = [0u8; 512];
    let n = source
        .read_at(0, &mut sector)
        .map_err(|e| fmt_err(format!("lecture impossible: {e}")))?;
    if n < sector.len() {
        return Err(fmt_err("volume BitLocker tronqué"));
    }
    let header = parse_volume_header(&sector)?;
    let metadata = read_best_metadata_block(source, &header)?;

    let bytes_per_sector = if header.bytes_per_sector == 0 {
        512
    } else {
        header.bytes_per_sector
    };

    Ok(BitLockerVolumeInfo {
        version: metadata.version,
        volume_identifier: format_guid(&metadata.volume_identifier),
        encryption_method: encryption_method_name(metadata.encryption_method),
        creation_time: text_of_filetime(metadata.creation_time),
        bytes_per_sector,
        sector_count: source.len() / bytes_per_sector as u64,
        key_protectors: key_protectors(&metadata.entries),
    })
}

#[cfg(test)]
mod tests;
