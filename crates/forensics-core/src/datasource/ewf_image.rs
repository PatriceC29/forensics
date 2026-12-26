//! Expert Witness Format images (cahier des charges §5.3, the other
//! priority image format alongside RAW/DD). Backed by the `ewf` crate
//! (pure Rust, no C/GPL dependency), matched on `OpenHint::Image` like
//! `raw_image.rs` — but only when the path's own extension says E01/EWF,
//! since "Ajouter une image disque…" is one menu entry covering both
//! formats rather than a separate one per format (§5.3 groups them under
//! the same "images disque" source type). `EwfProvider` is registered
//! ahead of `RawImageProvider` in the registry so it gets first refusal on
//! that extension; any other image extension falls through to RAW/DD
//! unchanged.
//!
//! `EwfReader::read_at(&self, ...)` is already positioned and thread-safe
//! (its own doc comment: "many threads may call this concurrently... the
//! cache is the only interior mutation on the read path", `Mutex`-guarded
//! internally) — no wrapper locking needed here, unlike a plain `Read +
//! Seek` stream would require.

use std::path::Path;
use std::sync::{Arc, Mutex};

use ewf::EwfReader;

use super::provider::{OpenHint, SourceProvider};
use super::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// The extensions `ewf::EwfReader::open` treats as a first segment file —
/// v1 (`.E01`/`.L01`) and v2 (`.Ex01`/`.Lx01`). Checked case-insensitively;
/// anything else (`.E02`, a mid-sequence segment picked by mistake, or a
/// non-EWF image) is left for `RawImageProvider` to claim instead, exactly
/// as if the user hadn't meant this to be EWF.
fn is_e01_first_segment(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    ext == "e01" || ext == "l01" || ext == "ex01" || ext == "lx01"
}

/// How much memory one open image may spend on decompressed chunks.
///
/// The `ewf` crate keeps an LRU of them, and every miss costs a
/// decompression rather than just a disk read -- so on anything that
/// revisits the image (a full MFT walk, hex viewing, a search) this is the
/// single biggest performance knob there is. Measured on a real 118 GB E01,
/// a complete `[orphans]` scan: 2.31 s with the crate's own 100-chunk
/// default (~3 MB), 1.53 s at 128 MB, 1.32 s at 256 MB, 0.94 s at 512 MB --
/// where the volume's whole 263 MB MFT finally fits. The right point
/// depends on the analyst's machine and on how many images a case holds at
/// once, which is why it's a user setting ("Réglages…") rather than a
/// constant, defaulting to the middle of that range.
///
/// Read when an image is opened, so a change applies to images opened
/// afterwards, not to ones already open.
static CACHE_BUDGET_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_CACHE_BUDGET_BYTES);

pub const DEFAULT_CACHE_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// Sets [`CACHE_BUDGET_BYTES`] -- the app calls this at startup and whenever
/// the setting changes.
pub fn set_cache_budget_bytes(bytes: usize) {
    CACHE_BUDGET_BYTES.store(bytes, std::sync::atomic::Ordering::Relaxed);
}

/// The current image cache budget -- shared by every image backend that
/// caches decoded data (EWF chunks here, DMG blocks in `dmg_image.rs`).
pub fn cache_budget_bytes() -> usize {
    CACHE_BUDGET_BYTES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Opens `path` with as many cached chunks as the budget affords.
///
/// The crate sizes its cache in chunks, not bytes, and a chunk's size is
/// only known once the image is open -- so this assumes the usual 32 KiB,
/// then reopens in the rare case the image says otherwise rather than
/// letting an unusual chunk size quietly multiply the memory budget.
fn open_reader(path: &Path) -> Result<EwfReader, ForensicsError> {
    const USUAL_CHUNK: usize = 32 * 1024;
    let budget = CACHE_BUDGET_BYTES.load(std::sync::atomic::Ordering::Relaxed);
    let chunks = |chunk_size: usize| (budget / chunk_size.max(1)).max(1);
    let reader = EwfReader::open_with_cache_size(path, chunks(USUAL_CHUNK))
        .map_err(|e| ForensicsError::Ewf(e.to_string()))?;
    let actual = reader.chunk_size() as usize;
    if actual == USUAL_CHUNK || actual == 0 {
        return Ok(reader);
    }
    // A chunk is read (and allocated) whole on the first read: one an image
    // declares far beyond any acquisition tool's (EWF2's device information
    // can say 2 TiB for a 512-byte image) is refused, never allocated.
    const MAX_CHUNK: usize = 64 << 20;
    if actual > MAX_CHUNK {
        return Err(ForensicsError::Ewf(format!(
            "chunk size {actual} out of range"
        )));
    }
    drop(reader);
    EwfReader::open_with_cache_size(path, chunks(actual))
        .map_err(|e| ForensicsError::Ewf(e.to_string()))
}

/// Slots of the small front cache in [`EwfDataSource`] (direct-mapped by
/// chunk id): 64 x 32 KiB = 2 MiB.
const FRONT_CACHE_SLOTS: usize = 64;

/// One decompressed chunk as the front cache holds it.
type FrontSlot = Option<(u64, Arc<Vec<u8>>)>;

pub struct EwfDataSource {
    reader: EwfReader,
    metadata: SourceMetadata,
    /// `EwfReader::read_at` hands back a *fresh copy of the whole decompressed
    /// chunk* (32 KiB) from its own cache for every call, however small the
    /// request -- a 1 KiB MFT record read cost 32 KiB of allocation and
    /// memmove, ~90% of a real NTFS orphan scan (profiled on a 270 000-record
    /// MFT). This keeps a few recent chunks behind an `Arc`, so a chunk is
    /// copied once and every nearby small read is served from it.
    front: Mutex<Vec<FrontSlot>>,
}

impl EwfDataSource {
    pub fn open(path: &Path) -> Result<Self, ForensicsError> {
        let reader = open_reader(path)?;
        let display_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());

        let front = Mutex::new(vec![None; FRONT_CACHE_SLOTS]);
        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::E01Image,
            origin_path: Some(path.to_path_buf()),
            size: reader.total_size(),
            // Acquisition timestamps live in the EWF header sections
            // (`EwfMetadata`, not surfaced here yet) rather than this
            // file's own filesystem metadata, which would just be whenever
            // this copy of the image was last touched -- not meaningful
            // provenance for an evidence file. Left `None` rather than
            // reporting something misleading.
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: std::collections::BTreeMap::new(),
        };

        Ok(Self {
            reader,
            metadata,
            front,
        })
    }
}

impl DataSource for EwfDataSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let chunk_size = self.reader.chunk_size();
        // A big request (streaming hash/copy) gains nothing from a chunk
        // cache and would only pay a second copy: straight through. So does
        // an implausible chunk size (real E01 chunks are 32 KiB; the header
        // value is untrusted and must not size an allocation).
        const MAX_CACHED_CHUNK: u64 = 1024 * 1024;
        if chunk_size == 0 || chunk_size > MAX_CACHED_CHUNK || buf.len() as u64 >= chunk_size * 2 {
            return self
                .reader
                .read_at(buf, offset)
                .map_err(std::io::Error::other);
        }
        let mut done = 0usize;
        let mut off = offset;
        while done < buf.len() {
            let id = off / chunk_size;
            let in_chunk = (off % chunk_size) as usize;
            let slot = (id % FRONT_CACHE_SLOTS as u64) as usize;
            let cached = {
                let front = self.front.lock().unwrap_or_else(|e| e.into_inner());
                match &front[slot] {
                    Some((cid, page)) if *cid == id => Some(Arc::clone(page)),
                    _ => None,
                }
            };
            let page = match cached {
                Some(page) => page,
                None => {
                    let mut data = vec![0u8; chunk_size as usize];
                    let n = self
                        .reader
                        .read_at(&mut data, id * chunk_size)
                        .map_err(std::io::Error::other)?;
                    data.truncate(n);
                    let page = Arc::new(data);
                    let mut front = self.front.lock().unwrap_or_else(|e| e.into_inner());
                    front[slot] = Some((id, Arc::clone(&page)));
                    page
                }
            };
            if in_chunk >= page.len() {
                break; // past the end of the image
            }
            let take = (page.len() - in_chunk).min(buf.len() - done);
            buf[done..done + take].copy_from_slice(&page[in_chunk..in_chunk + take]);
            done += take;
            off += take as u64;
        }
        Ok(done)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    /// EWF's chunk size (typically 32 KiB, vs. `DataSource`'s 4 KiB
    /// default) — reading on this boundary avoids splitting a request
    /// across two chunks (each independently decompressed) more than the
    /// request's own size already requires.
    fn block_size_hint(&self) -> u32 {
        self.reader.chunk_size() as u32
    }
}

pub struct EwfProvider;

impl SourceProvider for EwfProvider {
    fn can_handle(&self, hint: &OpenHint) -> bool {
        matches!(hint, OpenHint::Image(path) if is_e01_first_segment(path))
    }

    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let OpenHint::Image(path) = hint else {
            return Err(ForensicsError::Unsupported(
                "EwfProvider received a non-image hint".into(),
            ));
        };
        Ok(Box::new(EwfDataSource::open(path)?))
    }

    fn kind(&self) -> BackendKind {
        BackendKind::E01Image
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn only_claims_an_e01_extension_image_hint() {
        let provider = EwfProvider;
        assert!(provider.can_handle(&OpenHint::Image(Path::new("evidence.E01").to_path_buf())));
        assert!(provider.can_handle(&OpenHint::Image(Path::new("evidence.e01").to_path_buf())));
        assert!(provider.can_handle(&OpenHint::Image(Path::new("evidence.Ex01").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Image(Path::new("evidence.dd").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Image(Path::new("evidence.E02").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Path(Path::new("evidence.E01").to_path_buf())));
    }

    // No open()/read_at() round-trip test here: hand-assembling a valid EWF
    // file's section layout (header/volume/sectors/table/done, each with
    // its own CRC32) inline would risk more bugs in the test than in this
    // module's own code, which is a thin wrapper -- extension matching
    // (tested above), field mapping, and error mapping. `ewf` itself is
    // already exhaustively tested upstream (127 tests, cross-validated
    // against libewf/Sleuth Kit on 300+ GiB of real images). Verified live
    // instead, the same way this project verified RAW/DD and MBR/GPT
    // against the user's own real files rather than synthetic fixtures.

    /// `FORENSICS_DUMP_IMAGE` (an E01), `FORENSICS_DUMP_RANGES` (`offset:length,...`, decimal or `0x`),
    /// `FORENSICS_OUT` (a folder): each range of the image written to `<offset>.bin`.
    #[test]
    #[ignore]
    fn dump_ranges_of_an_image() {
        let (Ok(path), Ok(ranges), Ok(out)) = (
            std::env::var("FORENSICS_DUMP_IMAGE"),
            std::env::var("FORENSICS_DUMP_RANGES"),
            std::env::var("FORENSICS_OUT"),
        ) else {
            return;
        };
        let num = |s: &str| match s.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).unwrap(),
            None => s.parse().unwrap(),
        };
        let image = super::EwfDataSource::open(std::path::Path::new(&path)).unwrap();
        println!(
            "image length {}",
            crate::datasource::DataSource::len(&image)
        );
        for r in ranges.split(',') {
            let (off, len) = r.split_once(':').unwrap();
            let (off, len) = (num(off), num(len));
            let bytes = crate::datasource::DataSource::read_range(&image, off..off + len).unwrap();
            std::fs::write(std::path::Path::new(&out).join(format!("{off}.bin")), bytes).unwrap();
        }
    }
}
