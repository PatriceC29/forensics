//! `BitLockerSource` — the unlocked volume as an ordinary [`DataSource`],
//! decrypting sector-by-sector on every read. Mirrors
//! [`crate::vss::VssSnapshotSource`]: once constructed, nothing downstream
//! (partition/filesystem code) needs to know decryption is involved at
//! all.

use std::io;
use std::sync::Arc;

use crate::datasource::{BackendKind, DataSource, SourceMetadata};

use super::cipher::SectorCipher;

/// A live BitLocker volume shows the first `header_region_size` bytes of
/// *its own logical address space* not by decrypting them in place, but
/// by substituting a relocated (still per-sector-encrypted, keyed by the
/// *physical* offset it is stored at -- verified against a real volume) copy stored at
/// `header_relocated_offset` — the real NTFS/FAT boot sector and the
/// handful of sectors after it, which BitLocker itself overwrote at their
/// live position with its own volume header. See `libbde`'s "Virtual
/// sector(s)" section and `format.rs`'s own doc comment on why this comes
/// from the FVE metadata block header's fields rather than the
/// metadata-area-descriptor entry.
pub struct BitLockerSource {
    parent: Arc<dyn DataSource>,
    cipher: SectorCipher,
    sector_size: u32,
    header_region_size: u64,
    header_relocated_offset: u64,
    metadata: SourceMetadata,
}

impl BitLockerSource {
    pub fn new(
        parent: Arc<dyn DataSource>,
        cipher: SectorCipher,
        sector_size: u32,
        header_region_size: u64,
        header_relocated_offset: u64,
        display_name: String,
    ) -> Self {
        let size = parent.len();
        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::BitLockerVolume,
            origin_path: None,
            size,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Self {
            parent,
            cipher,
            sector_size,
            header_region_size,
            header_relocated_offset,
            metadata,
        }
    }
}

impl DataSource for BitLockerSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.metadata.size.saturating_sub(offset);
        let capped_len = (buf.len() as u64).min(remaining) as usize;
        if capped_len == 0 {
            return Ok(0);
        }
        let sector_size = self.sector_size as u64;
        let mut sector_buf = vec![0u8; self.sector_size as usize];
        let mut done = 0usize;
        while done < capped_len {
            let pos = offset + done as u64;
            let sector_start = pos - pos % sector_size;
            let in_sector = (pos - sector_start) as usize;
            let want = (capped_len - done).min(self.sector_size as usize - in_sector);

            let phys_offset = if sector_start < self.header_region_size {
                self.header_relocated_offset + sector_start
            } else {
                sector_start
            };
            let n = self.parent.read_at(phys_offset, &mut sector_buf)?;
            if n < sector_buf.len() {
                // Past the parent's own end (a truncated image) -- treat
                // the tail as unreadable-but-present rather than failing
                // the whole read, same degrade-to-zero convention as
                // `VssSnapshotSource::read_at`.
                sector_buf[n..].fill(0);
            }
            self.cipher
                .decrypt_sector(phys_offset, self.sector_size as usize, &mut sector_buf);
            buf[done..done + want].copy_from_slice(&sector_buf[in_sector..in_sector + want]);
            done += want;
        }
        Ok(done)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn block_size_hint(&self) -> u32 {
        self.sector_size
    }

    fn missing_bytes(&self) -> u64 {
        self.parent.missing_bytes()
    }
}
