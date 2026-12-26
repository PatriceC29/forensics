//! Apple Disk Image images (cahier des charges §5.3, read-only — image
//! *creation* stays limited to DD/RAW and E01, §19), in every variant the
//! `dmg-core` crate covers: classic UDIF (`.dmg`, koly trailer), growable
//! single-file sparse images (`.sparseimage`, `sprs` header), and the
//! directory-based sparse bundle (`.sparsebundle`, `Info.plist` + `bands/`).
//! Matched on `OpenHint::Image` like `ewf_image.rs`/`raw_image.rs` —
//! registered ahead of `RawImageProvider` so it gets first refusal on these
//! three extensions; any other image extension falls through to RAW/DD
//! unchanged.
//!
//! The three `dmg` reader types share no common trait beyond `Read + Seek`
//! (`SparseBundleReader` isn't even generic over its own file handles, since
//! it manages a whole directory of per-band files internally), so they're
//! boxed behind the local `ReadSeek` trait object rather than picking one
//! concrete field type. None of them exposes a positioned `read_at` (unlike
//! `ewf::EwfReader`), so the box is wrapped in a `Mutex` here: `DataSource`
//! callers see `read_at(&self, ...)` with no shared cursor of their own, but
//! there's only one real cursor underneath, and it has to be seeked and
//! read as one atomic step per call to stay correct under concurrent reads.
//!
//! `dmg-core` 0.1.5 keeps no decompression cache: every `read()` landing
//! in a compressed run (UDZO/UDBZ/ULFO/...) decompresses that whole run
//! (typically 1 MiB) to return however few bytes were asked for. Harmless
//! for big sequential reads (hashing, search), but a 4 KiB hex-view window
//! or a FAT cluster read over a volume inside the image would pay a full
//! run's decompression every time -- hence [`BlockCache`] for small reads.

use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

use dmg::{DmgReader, SparseBundleReader};

use super::file_source::open_readonly;
use super::provider::{OpenHint, SourceProvider};
use super::sparse_image::SparseImageReader;
use super::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

/// The three extensions `dmg-core` can open, matched case-insensitively.
/// Anything else is left for `RawImageProvider`, exactly as a non-EWF
/// extension is left for it by `ewf_image.rs`.
fn dmg_extension(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .filter(|ext| ext == "dmg" || ext == "sparseimage" || ext == "sparsebundle")
}

/// Cache granularity: one typical compressed run. Reads at least this
/// large bypass the cache entirely -- they already amortize a run's
/// decompression, and runs rarely align with these blocks (a partition
/// starting 20 KiB in shifts every run), so filling blocks for them would
/// decompress most runs twice instead of once.
const CACHE_BLOCK_BYTES: u64 = 1 << 20;
/// Floor of the block count (the old fixed 8 MiB). The real count follows
/// the same image cache budget as E01 (Réglages, `ewf_image::
/// cache_budget_bytes`): a fixed 8 MiB thrashed on a real APFS volume, whose
/// catalog leaves for one large folder are scattered across the container
/// -- a 14 348-entry listing spent ~90 % of its 2 s re-inflating the same
/// zlib runs, every time (APFS-TEST, 2026-09-30).
const MIN_CACHE_BLOCKS: usize = 8;

fn cache_blocks() -> usize {
    (super::ewf_image::cache_budget_bytes() / CACHE_BLOCK_BYTES as usize).max(MIN_CACHE_BLOCKS)
}

/// A small LRU of fixed-size, block-aligned slices of the image's virtual
/// disk, in front of a `Read + Seek` reader that has no cache of its own.
struct BlockCache {
    reader: Box<dyn ReadSeek>,
    len: u64,
    block_bytes: u64,
    capacity: usize,
    /// Least recently used at the front.
    blocks: VecDeque<(u64, Arc<[u8]>)>,
}

impl BlockCache {
    fn new(reader: Box<dyn ReadSeek>, len: u64, block_bytes: u64, capacity: usize) -> Self {
        Self {
            reader,
            len,
            block_bytes,
            capacity,
            blocks: VecDeque::with_capacity(capacity),
        }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.len() as u64 >= self.block_bytes {
            return self.read_direct(offset, buf);
        }
        let mut filled = 0;
        while filled < buf.len() {
            let pos = offset + filled as u64;
            if pos >= self.len {
                break;
            }
            let block = match self.block(pos / self.block_bytes) {
                Ok(block) => block,
                // Somewhere in this block is unreadable -- maybe not the
                // bytes asked for. Retry exactly the requested range so an
                // error still means *these* bytes are unreadable, never a
                // whole block's worth of neighbors (§21: an unreadable
                // region must be reported as such, and only as such).
                Err(_) => {
                    let n = self.read_direct(pos, &mut buf[filled..])?;
                    return Ok(filled + n);
                }
            };
            let within = (pos % self.block_bytes) as usize;
            if within >= block.len() {
                break;
            }
            let n = (block.len() - within).min(buf.len() - filled);
            buf[filled..filled + n].copy_from_slice(&block[within..within + n]);
            filled += n;
        }
        Ok(filled)
    }

    fn block(&mut self, index: u64) -> std::io::Result<Arc<[u8]>> {
        if let Some(pos) = self.blocks.iter().position(|(i, _)| *i == index) {
            let entry = self
                .blocks
                .remove(pos)
                .expect("position came from this deque");
            let data = Arc::clone(&entry.1);
            self.blocks.push_back(entry);
            return Ok(data);
        }
        let start = index * self.block_bytes;
        let mut data = vec![0u8; self.block_bytes.min(self.len - start) as usize];
        let n = self.read_direct(start, &mut data)?;
        data.truncate(n);
        let data: Arc<[u8]> = data.into();
        if self.blocks.len() >= self.capacity {
            self.blocks.pop_front();
        }
        self.blocks.push_back((index, Arc::clone(&data)));
        Ok(data)
    }

    /// `Read::read` can return a short read that isn't end-of-source (e.g.
    /// a compressed run boundary) -- loop until `buf` is full or a real
    /// `Ok(0)`, matching `DataSource::read_at`'s "short only at
    /// end-of-source" contract.
    fn read_direct(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader.seek(SeekFrom::Start(offset))?;
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(filled)
    }
}

pub struct DmgDataSource {
    cache: Mutex<BlockCache>,
    metadata: SourceMetadata,
}

impl DmgDataSource {
    pub fn open(path: &Path) -> Result<Self, ForensicsError> {
        let ext = dmg_extension(path).ok_or_else(|| {
            ForensicsError::Unsupported(format!("not a recognized DMG variant: {path:?}"))
        })?;

        let (reader, size): (Box<dyn ReadSeek>, u64) = if ext == "sparsebundle" {
            // A directory, not a single file -- `SparseBundleReader` opens
            // its own band files internally, so there's no single handle
            // for `open_readonly` to enforce read-only on here (same
            // situation as `ewf::EwfReader::open(path)` in `ewf_image.rs`,
            // which also takes a raw path rather than a pre-opened file).
            let r =
                SparseBundleReader::open(path).map_err(|e| ForensicsError::Dmg(e.to_string()))?;
            let size = r.virtual_disk_size();
            (Box::new(r), size)
        } else if ext == "sparseimage" {
            let file = open_readonly(path)?;
            // Our own reader: `dmg-core`'s stops at the first table node (about
            // 1 GiB), see `sparse_image`.
            let r = SparseImageReader::open(file)?;
            let size = r.virtual_disk_size();
            (Box::new(r), size)
        } else {
            let file = open_readonly(path)?;
            if starts_encrypted(&file)? {
                encrypted(path)?
            } else {
                refuse_oversized_plist(&file)?;
                let r = DmgReader::open(file).map_err(|e| ForensicsError::Dmg(e.to_string()))?;
                let size = r.virtual_disk_size();
                (Box::new(r), size)
            }
        };

        let display_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());

        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::DmgImage,
            origin_path: Some(path.to_path_buf()),
            size,
            // Same reasoning as `EwfDataSource`: this file's own filesystem
            // timestamps aren't meaningful evidence provenance, and none of
            // the three DMG variants carries acquisition-time metadata of
            // its own to surface instead.
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: std::collections::BTreeMap::new(),
        };

        Ok(Self {
            cache: Mutex::new(BlockCache::new(
                reader,
                size,
                CACHE_BLOCK_BYTES,
                cache_blocks(),
            )),
            metadata,
        })
    }
}

impl DataSource for DmgDataSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read_at(offset, buf)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

pub struct DmgProvider;

impl SourceProvider for DmgProvider {
    fn can_handle(&self, hint: &OpenHint) -> bool {
        matches!(hint, OpenHint::Image(path) if dmg_extension(path).is_some())
    }

    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let OpenHint::Image(path) = hint else {
            return Err(ForensicsError::Unsupported(
                "DmgProvider received a non-image hint".into(),
            ));
        };
        Ok(Box::new(DmgDataSource::open(path)?))
    }

    fn kind(&self) -> BackendKind {
        BackendKind::DmgImage
    }
}

/// Whether `file` is an encrypted DMG (`encrcdsa`).
fn starts_encrypted(file: &std::fs::File) -> Result<bool, ForensicsError> {
    let mut f = file;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic).map_err(ForensicsError::Io)?;
    f.seek(SeekFrom::Start(0)).map_err(ForensicsError::Io)?;
    Ok(n == 8 && &magic == super::encrypted_dmg::MAGIC)
}

/// An encrypted DMG opened with the case's passwords
/// ([`super::encrypted_dmg`]): what is behind its header, a UDIF image (its
/// `koly` trailer at the end) or a plain disk (`hdiutil create`'s read-write
/// format).
fn encrypted(path: &Path) -> Result<(Box<dyn ReadSeek>, u64), ForensicsError> {
    use crate::filesystem::archive::SourceReader;
    let raw: Arc<dyn DataSource> = Arc::new(super::file_source::FileDataSource::open(path)?);
    let plain: Arc<dyn DataSource> =
        Arc::new(super::encrypted_dmg::open(raw).map_err(ForensicsError::Dmg)?);
    let len = plain.len();
    let reader = |source: &Arc<dyn DataSource>| SourceReader {
        source: Arc::clone(source),
        pos: 0,
        end: len,
    };
    let tail = plain
        .read_range(len.saturating_sub(512)..len)
        .map_err(ForensicsError::Io)?;
    if !tail.starts_with(b"koly") {
        return Ok((Box::new(reader(&plain)), len));
    }
    let xml_len = u64::from_be_bytes(tail[0xE0..0xE8].try_into().unwrap_or([0; 8]));
    if xml_len > 256 << 20 {
        return Err(ForensicsError::Dmg(format!(
            "plist of {xml_len} bytes declared: out of range"
        )));
    }
    let r = DmgReader::open(reader(&plain)).map_err(|e| ForensicsError::Dmg(e.to_string()))?;
    let size = r.virtual_disk_size();
    Ok((Box::new(r), size))
}

/// The XML property list a UDIF image's trailer (`koly`, its last 512 bytes)
/// points at is read whole by `dmg-core`, sized by the trailer: one declared
/// far larger than any real image's (a few MiB) is refused before that
/// allocation. A file without a trailer is left to the reader to refuse.
fn refuse_oversized_plist(file: &std::fs::File) -> Result<(), ForensicsError> {
    use std::io::{Read, Seek, SeekFrom};
    const MAX_XML: u64 = 256 << 20;
    let mut f = file;
    let len = f.seek(SeekFrom::End(0)).map_err(ForensicsError::Io)?;
    if len < 512 {
        return Ok(());
    }
    let mut koly = [0u8; 512];
    f.seek(SeekFrom::Start(len - 512))
        .map_err(ForensicsError::Io)?;
    f.read_exact(&mut koly).map_err(ForensicsError::Io)?;
    f.seek(SeekFrom::Start(0)).map_err(ForensicsError::Io)?;
    if &koly[..4] != b"koly" {
        return Ok(());
    }
    let xml_len = u64::from_be_bytes(koly[0xE0..0xE8].try_into().unwrap_or([0; 8]));
    if xml_len > MAX_XML {
        return Err(ForensicsError::Dmg(format!(
            "plist of {xml_len} bytes declared: out of range"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Tiny 16-byte blocks, 2 of them cached: every boundary/eviction path
    /// gets exercised by a few dozen bytes of data.
    fn cache_over(data: Vec<u8>) -> BlockCache {
        let len = data.len() as u64;
        BlockCache::new(Box::new(std::io::Cursor::new(data)), len, 16, 2)
    }

    #[test]
    fn block_cache_returns_the_same_bytes_as_a_direct_read() {
        let data = pattern(100);
        let mut cache = cache_over(data.clone());
        // (offset, len): inside one block, straddling blocks, spanning 3+
        // blocks (forcing evictions with capacity 2), a large read that
        // bypasses the cache, and reads running past the end.
        for (offset, len) in [
            (0, 4),
            (14, 4),
            (5, 40),
            (3, 16),
            (0, 100),
            (90, 20),
            (100, 4),
        ] {
            let mut buf = vec![0u8; len];
            let n = cache.read_at(offset as u64, &mut buf).unwrap();
            let end = (offset + len).min(data.len());
            let expected = &data[offset.min(end)..end];
            assert_eq!(n, expected.len(), "short read at {offset}+{len}");
            assert_eq!(&buf[..n], expected, "content at {offset}+{len}");
        }
        assert!(cache.blocks.len() <= 2, "capacity must be respected");
    }

    /// A reader whose bytes 20..24 are unreadable.
    struct FlakyReader {
        inner: std::io::Cursor<Vec<u8>>,
    }

    impl Read for FlakyReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let pos = self.inner.position();
            if (20..24).contains(&pos) {
                return Err(std::io::Error::other("bad run"));
            }
            // Stop right before the bad range, like a real run boundary.
            let max = if pos < 20 {
                (20 - pos) as usize
            } else {
                buf.len()
            };
            let take = buf.len().min(max);
            self.inner.read(&mut buf[..take])
        }
    }

    impl Seek for FlakyReader {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn an_unreadable_run_only_fails_the_bytes_actually_requested() {
        let data = pattern(64);
        let flaky = FlakyReader {
            inner: std::io::Cursor::new(data.clone()),
        };
        let mut cache = BlockCache::new(Box::new(flaky), 64, 16, 2);
        // Bytes 16..20 share block 1 with the bad 20..24, but are readable
        // themselves -- they must come back, not an error for the block.
        let mut buf = [0u8; 4];
        assert_eq!(cache.read_at(16, &mut buf).unwrap(), 4);
        assert_eq!(&buf, &data[16..20]);
        // The bad bytes themselves still report as unreadable.
        assert!(cache.read_at(20, &mut buf).is_err());
    }

    #[test]
    fn only_claims_a_dmg_variant_image_hint() {
        let provider = DmgProvider;
        assert!(provider.can_handle(&OpenHint::Image(Path::new("app.dmg").to_path_buf())));
        assert!(provider.can_handle(&OpenHint::Image(Path::new("app.DMG").to_path_buf())));
        assert!(provider.can_handle(&OpenHint::Image(Path::new("vol.sparseimage").to_path_buf())));
        assert!(provider.can_handle(&OpenHint::Image(
            Path::new("vol.SparseBundle").to_path_buf()
        )));
        assert!(!provider.can_handle(&OpenHint::Image(Path::new("evidence.dd").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Image(Path::new("evidence.E01").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Path(Path::new("app.dmg").to_path_buf())));
    }

    // No hand-assembled-fixture round-trip test here, unlike
    // `raw_image.rs`'s: unlike a plain file, a *minimal but valid* UDIF
    // koly trailer + plist + blkx table is enough machinery that it isn't
    // obviously cheaper or safer than testing against a real one -- and
    // `hdiutil create`'s default output for a small image turns out to be
    // a bare flat file with no koly trailer at all (confirmed live: `file`/
    // `hdiutil imageinfo` reports "CRawDiskImage"/format UDRW with no
    // trailer for `hdiutil create -size 5m -fs APFS ...`), so it can't
    // even stand in as a fixture generator here the way it does for
    // `forensics-device-helper`'s own APFS-image tests (which only need a
    // mountable volume, never DMG's own on-disk trailer format). Verified
    // live instead, opt-in against a real app installer DMG, same pattern
    // as `apfs::tests::enumerates_volumes_of_a_real_image`.
    /// `FORENSICS_DMG_TEST_IMAGE=/path/to.dmg cargo test -p forensics-core datasource::dmg_image:: -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn opens_a_real_dmg_and_reads_its_bytes() {
        let Ok(path) = std::env::var("FORENSICS_DMG_TEST_IMAGE") else {
            eprintln!("skipping: set FORENSICS_DMG_TEST_IMAGE to a real .dmg path");
            return;
        };
        let path = Path::new(&path);
        if !path.exists() {
            eprintln!("skipping: {} does not exist", path.display());
            return;
        }

        let source = DmgDataSource::open(path).expect("open real DMG");
        assert_eq!(source.metadata().backend_kind, BackendKind::DmgImage);
        assert!(source.len() > 0);

        let mut buf = [0u8; 512];
        let n = source
            .read_at(0, &mut buf)
            .expect("read_at(0) should succeed");
        assert_eq!(n, 512);

        // A second, later, non-block-aligned offset -- exercises the seek
        // path and a real chunk boundary, not just the very first block.
        let offset = source.len() / 2 + 7;
        let n2 = source
            .read_at(offset, &mut buf)
            .expect("read_at at a mid-image offset should succeed");
        assert_eq!(n2, 512);
    }

    // Same shape, opt-in against a real .sparseimage/.sparsebundle instead
    // -- both created via `hdiutil convert -format UDSP`/`UDSB` from a real
    // .dmg, so no synthetic fixture risk here either.
    /// `FORENSICS_SPARSE_TEST_IMAGE=/path/to.sparseimage cargo test -p forensics-core datasource::dmg_image:: -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn opens_a_real_sparse_variant_and_reads_its_bytes() {
        let Ok(path) = std::env::var("FORENSICS_SPARSE_TEST_IMAGE") else {
            eprintln!(
                "skipping: set FORENSICS_SPARSE_TEST_IMAGE to a real .sparseimage/.sparsebundle path"
            );
            return;
        };
        let path = Path::new(&path);
        if !path.exists() {
            eprintln!("skipping: {} does not exist", path.display());
            return;
        }

        let source = DmgDataSource::open(path).expect("open real sparse image");
        assert_eq!(source.metadata().backend_kind, BackendKind::DmgImage);
        assert!(source.len() > 0);

        let mut buf = [0u8; 512];
        let n = source
            .read_at(0, &mut buf)
            .expect("read_at(0) should succeed");
        assert_eq!(n, 512);

        let offset = source.len() / 2 + 7;
        let n2 = source
            .read_at(offset, &mut buf)
            .expect("read_at at a mid-image offset should succeed");
        assert_eq!(n2, 512);
    }
}
