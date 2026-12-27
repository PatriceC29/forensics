//! On-disk cache of a volume's whole-volume scan result (NTFS: every MFT
//! record; ext: every inode) -- the deleted/orphaned entries a live tree
//! walk can't show. Derived data, never evidence: it lives beside the case
//! (`<case dir>/cache/...`), can be deleted at any time and is simply
//! rebuilt by the next scan, and a case is complete and openable without
//! it. Generic over filesystems: it stores [`UnreachableEntry`] lists, not
//! anything NTFS-specific.
//!
//! Valid only for the exact volume that produced it, checked by a
//! [`fingerprint`] over the filesystem's own first 64 KiB (boot sector /
//! superblock -- carries the volume serial), the volume length, the
//! filesystem type and this file's own format version; anything else,
//! including a truncated or corrupt file, reads as "no cache".

use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::datasource::DataSource;
use crate::filesystem::UnreachableEntry;
use crate::inventory::ScanStore;

/// Bumped whenever a scan's *content* or this file's layout changes, so an
/// older cache is ignored instead of served stale.
pub const CACHE_VERSION: u32 = 9;

const MAGIC: &[u8; 4] = b"FSCN";
const FINGERPRINT_BYTES: usize = 64 * 1024;

/// What a scan cache is valid for -- see the module doc comment.
pub fn fingerprint(source: &dyn DataSource, fs_type: &str, volume_state: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CACHE_VERSION.to_le_bytes());
    hasher.update(fs_type.as_bytes());
    // Something that moves when the volume's *content* does (the caller
    // passes its used/free figures): the head bytes alone stay identical on
    // a live device written between two sessions, which would otherwise
    // replay a stale orphan list.
    hasher.update((volume_state.len() as u64).to_le_bytes());
    hasher.update(volume_state.as_bytes());
    hasher.update(source.len().to_le_bytes());
    let mut head = vec![0u8; FINGERPRINT_BYTES.min(source.len() as usize)];
    let n = source.read_at(0, &mut head).unwrap_or(0);
    hasher.update(&head[..n]);
    hasher.finalize().into()
}

/// The folder of the scan cache of the source `row_id` of a case.
pub fn folder_of(case_file: &Path, row_id: i64) -> PathBuf {
    let caches = case_file.with_file_name("cache");
    caches.join(format!("source-{row_id}"))
}

pub struct DiskScanStore {
    path: PathBuf,
    fingerprint: [u8; 32],
}

impl DiskScanStore {
    /// `dir` is the volume's own cache directory; the file inside is fixed.
    pub fn new(dir: &Path, fingerprint: [u8; 32]) -> Self {
        Self {
            path: dir.join("scan.bin"),
            fingerprint,
        }
    }
}

impl ScanStore for DiskScanStore {
    fn load(&self) -> Option<Vec<UnreachableEntry>> {
        let bytes = std::fs::read(&self.path).ok()?;
        let body = bytes
            .strip_prefix(MAGIC.as_slice())?
            .strip_prefix(self.fingerprint.as_slice())?;
        postcard::from_bytes(body).ok()
    }

    fn store(&self, entries: &[UnreachableEntry]) {
        // Best effort: a cache that can't be written just means the next
        // open scans again.
        let Some(dir) = self.path.parent() else {
            return;
        };
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        let Ok(body) = postcard::to_stdvec(entries) else {
            return;
        };
        let tmp = self.path.with_extension("tmp");
        // Removed then created new: a leftover (or a link planted there) is
        // never opened and truncated.
        let _ = std::fs::remove_file(&tmp);
        let written = std::fs::File::create_new(&tmp).and_then(|mut f| {
            f.write_all(MAGIC)?;
            f.write_all(&self.fingerprint)?;
            f.write_all(&body)?;
            f.sync_all()
        });
        if written.is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    fn clear(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests;
