//! BitLocker (§15/§16) — hand-rolled against `libyal/libbde`'s "BitLocker
//! Drive Encryption (BDE) format" documentation, since no Rust crate for
//! it clears this project's maturity bar (the one that exists,
//! `bitlocker-core`, is a single-author, one-star, month-stale crate with
//! no docs.rs page — checked, not assumed). Same principle already applied
//! to `crate::vss`/`crate::lvm` when no mature crate existed for *their*
//! undocumented formats.
//!
//! `format` parses the on-disk structures, `keys` derives/unwraps the
//! VMK/FVEK, `cipher` decrypts sectors (all three built on vetted
//! RustCrypto primitives — never a hand-rolled AES/CCM/XTS, a
//! security-critical distinction from the format parsing itself), and
//! `source` exposes the result as an ordinary [`DataSource`].
//!
//! Deliberately out of scope for this first pass (see `TODO.md`):
//! BitLocker Windows Vista, Elephant Diffuser (`cipher`'s own doc comment),
//! TPM-protected volumes (inaccessible from a read-only image regardless),
//! and the Encrypt-on-Write structures "Used Disk Space Only" volumes use
//! for their not-yet-encrypted regions.

pub mod cipher;
pub mod format;
pub mod info;
pub mod keys;
pub mod source;

use std::sync::Arc;

use cipher::SectorCipher;
use format::{
    is_bitlocker_signature, parse_fve_metadata_block, parse_volume_header, FveMetadataBlock,
    VolumeHeader,
};
use keys::{unlock_vmk, unwrap_fvek};
use source::BitLockerSource;

use super::{DecryptionProvider, EncryptionKind, Secret};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Generous upper bound for a single FVE metadata block read — real blocks
/// (a handful of VMK/FVEK entries) are a few KiB at most; this leaves
/// enormous headroom without ever reading anything close to the whole
/// volume.
const METADATA_BLOCK_READ_CAP: usize = 256 * 1024;

pub struct BitLockerProvider;

impl DecryptionProvider for BitLockerProvider {
    fn detect(&self, source: &dyn DataSource) -> Option<EncryptionKind> {
        let mut sector = [0u8; 512];
        let n = source.read_at(0, &mut sector).ok()?;
        if n < 512 {
            return None;
        }
        is_bitlocker_signature(&sector).then_some(EncryptionKind::BitLocker)
    }

    fn unlock(
        &self,
        source: Arc<dyn DataSource>,
        secret: &Secret,
    ) -> Result<Arc<dyn DataSource>, ForensicsError> {
        let mut sector = [0u8; 512];
        read_exact_at(source.as_ref(), 0, &mut sector)?;
        let header = parse_volume_header(&sector)?;

        let metadata = read_best_metadata_block(source.as_ref(), &header)?;
        let vmk = unlock_vmk(&metadata, secret)?;
        let fvek = unwrap_fvek(&vmk, &metadata)?;
        let cipher = SectorCipher::from_fvek(&fvek)?;

        let sector_size = if header.bytes_per_sector == 0 {
            512
        } else {
            header.bytes_per_sector as u32
        };
        let header_region_size =
            metadata.number_of_volume_header_sectors as u64 * sector_size as u64;

        Ok(Arc::new(BitLockerSource::new(
            source,
            cipher,
            sector_size,
            header_region_size,
            metadata.volume_header_offset,
            "Volume BitLocker".to_string(),
        )))
    }
}

fn read_exact_at(
    source: &dyn DataSource,
    offset: u64,
    buf: &mut [u8],
) -> Result<(), ForensicsError> {
    let n = source
        .read_at(offset, buf)
        .map_err(|e| ForensicsError::BitLocker(format!("lecture impossible: {e}")))?;
    if n < buf.len() {
        return Err(ForensicsError::BitLocker(
            "volume BitLocker tronqué".to_string(),
        ));
    }
    Ok(())
}

/// Reads and parses all 3 FVE metadata block copies (redundant backups of
/// each other, per `libbde`), returning the first one that parses
/// successfully. `pub(crate)` for `info::describe`, which needs the same
/// "try all 3, first valid wins" read but never touches a VMK/secret at
/// all.
pub(crate) fn read_best_metadata_block(
    source: &dyn DataSource,
    header: &VolumeHeader,
) -> Result<FveMetadataBlock, ForensicsError> {
    let mut last_error = None;
    for &block_offset in &header.metadata_block_offsets {
        if block_offset == 0 {
            continue;
        }
        let mut buf = vec![0u8; METADATA_BLOCK_READ_CAP];
        let n = match source.read_at(block_offset, &mut buf) {
            Ok(n) => n,
            Err(e) => {
                last_error = Some(ForensicsError::BitLocker(format!(
                    "lecture impossible: {e}"
                )));
                continue;
            }
        };
        buf.truncate(n);
        match parse_fve_metadata_block(&buf) {
            Ok(block) => return Ok(block),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        ForensicsError::BitLocker("aucun bloc de métadonnées FVE valide trouvé".to_string())
    }))
}

#[cfg(test)]
mod tests;
