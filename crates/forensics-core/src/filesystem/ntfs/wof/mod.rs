//! Windows Overlay Filter ("WOF", CompactOS / `compact /exe`) file
//! compression, read decompressed -- NTFS's counterpart of APFS/HFS+
//! `decmpfs` (`filesystem/decmpfs.rs`).
//!
//! A WOF-compressed file carries a `$REPARSE_POINT` with tag
//! `IO_REPARSE_TAG_WOF` (`0x80000017`): `WOF_EXTERNAL_INFO {Version,
//! Provider}` then, for the *file* provider (`2`),
//! `FILE_PROVIDER_EXTERNAL_INFO_V1 {Version, Algorithm}`. Its unnamed
//! `$DATA` is sparse -- it reads as zeros, with the logical size -- and the
//! real content is in the `WofCompressedData` alternate stream: a chunk
//! table, then every chunk compressed independently (XPRESS Huffman in
//! 4/8/16 KiB chunks, or WIM-variant LZX in 32 KiB chunks). Layout per
//! ntfs-3g's `system_compression` plugin and wimlib, both independently
//! consistent; verified against volumes Windows itself compressed.
//!
//! The *WIM* provider (`1`, WIMBoot) keeps the content in an external WIM
//! file, outside the volume: not readable from the volume alone.

use crate::filesystem::lzx;

use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use crate::datasource::{BackendKind, DataSource, SourceMetadata};

pub(super) const REPARSE_TAG_WOF: u32 = 0x8000_0017;
const WOF_PROVIDER_FILE: u32 = 2;

/// The stream holding a WOF file's compressed content.
pub(super) const COMPRESSED_STREAM: &str = "WofCompressedData";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Algorithm {
    Xpress4K,
    Lzx,
    Xpress8K,
    Xpress16K,
}

impl Algorithm {
    fn chunk_size(self) -> u64 {
        match self {
            Algorithm::Xpress4K => 4096,
            Algorithm::Xpress8K => 8192,
            Algorithm::Xpress16K => 16384,
            Algorithm::Lzx => 32768,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Algorithm::Xpress4K => "XPRESS4K",
            Algorithm::Lzx => "LZX",
            Algorithm::Xpress8K => "XPRESS8K",
            Algorithm::Xpress16K => "XPRESS16K",
        }
    }
}

/// The algorithm of a WOF *file*-provider reparse point (`data`: the whole
/// `$REPARSE_POINT` value, tag first), `None` for anything else.
pub(super) fn parse_reparse(data: &[u8]) -> Option<Algorithm> {
    let u32_at = |o: usize| Some(u32::from_le_bytes(data.get(o..o + 4)?.try_into().ok()?));
    if u32_at(0)? != REPARSE_TAG_WOF {
        return None;
    }
    // After the 8-byte reparse header: WOF_EXTERNAL_INFO {Version, Provider}
    // then FILE_PROVIDER_EXTERNAL_INFO_V1 {Version, Algorithm}.
    if u32_at(12)? != WOF_PROVIDER_FILE {
        return None;
    }
    match u32_at(20)? {
        0 => Some(Algorithm::Xpress4K),
        1 => Some(Algorithm::Lzx),
        2 => Some(Algorithm::Xpress8K),
        3 => Some(Algorithm::Xpress16K),
        _ => None,
    }
}

/// How many decompressed chunks one opened file keeps (sequential reads
/// hit the last one; a hex view scrolling back hits a recent one).
const CHUNK_CACHE: usize = 8;

/// A WOF-compressed file's content, decompressed one chunk at a time on
/// demand (never the whole file in memory -- same shape as `decmpfs`'s
/// lazy source and NTFS's own LZNT1 units).
pub(super) struct WofSource {
    compressed: Box<dyn DataSource>,
    algorithm: Algorithm,
    metadata: SourceMetadata,
    /// Where each chunk starts in `compressed`, plus its end -- read once,
    /// on the first read.
    starts: OnceLock<Result<Vec<u64>, String>>,
    cache: Mutex<Vec<(u64, Arc<Vec<u8>>)>>,
}

impl WofSource {
    /// `compressed`: the `WofCompressedData` stream; `size`: the file's
    /// logical size (its unnamed `$DATA`'s).
    pub(super) fn new(
        compressed: Box<dyn DataSource>,
        algorithm: Algorithm,
        size: u64,
        display_name: String,
    ) -> Self {
        Self {
            compressed,
            algorithm,
            metadata: SourceMetadata {
                display_name,
                backend_kind: BackendKind::FsFile,
                origin_path: None,
                size,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            },
            starts: OnceLock::new(),
            cache: Mutex::new(Vec::new()),
        }
    }

    fn chunk_count(&self) -> u64 {
        self.metadata.size.div_ceil(self.algorithm.chunk_size())
    }

    /// The chunk table: `chunk_count - 1` offsets (4 bytes each, 8 for a
    /// file of 4 GiB or more), each the start of chunks 1.. relative to the
    /// end of the table; chunk 0 starts right after it, the last ends with
    /// the stream.
    fn read_starts(&self) -> Result<Vec<u64>, String> {
        let chunks = self.chunk_count();
        let entry = if self.metadata.size > u32::MAX as u64 {
            8
        } else {
            4
        };
        let table_len = (chunks.saturating_sub(1))
            .checked_mul(entry)
            .ok_or("WOF chunk table size overflows")?;
        let stream_len = self.compressed.len();
        // Bounded by the stream's own length before anything is allocated:
        // `chunks` comes from the on-disk size.
        if table_len > stream_len {
            return Err("WOF chunk table larger than its stream".into());
        }
        let table = self
            .compressed
            .read_range(0..table_len)
            .map_err(|e| e.to_string())?;
        if table.len() as u64 != table_len {
            return Err("WOF chunk table truncated".into());
        }
        let mut starts = Vec::with_capacity(chunks as usize + 1);
        starts.push(table_len);
        for raw in table.chunks_exact(entry as usize) {
            let rel = if entry == 8 {
                u64::from_le_bytes(raw.try_into().unwrap())
            } else {
                u32::from_le_bytes(raw.try_into().unwrap()) as u64
            };
            starts.push(
                table_len
                    .checked_add(rel)
                    .ok_or("WOF chunk offset overflows")?,
            );
        }
        starts.push(stream_len);
        if starts.windows(2).any(|w| w[0] > w[1]) {
            return Err("WOF chunk table is not in order".into());
        }
        Ok(starts)
    }

    fn chunk(&self, index: u64) -> io::Result<Arc<Vec<u8>>> {
        if let Some((_, c)) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|(i, _)| *i == index)
        {
            return Ok(Arc::clone(c));
        }
        let starts = self
            .starts
            .get_or_init(|| self.read_starts())
            .as_ref()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.clone()))?;
        let chunk_size = self.algorithm.chunk_size();
        let out_len = chunk_size.min(self.metadata.size - index * chunk_size) as usize;
        let (start, end) = (starts[index as usize], starts[index as usize + 1]);
        // A chunk is stored in at most its own decompressed size (larger, it
        // is kept uncompressed): a span the table makes larger is damage,
        // never read (and allocated) whole.
        if end - start > chunk_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WOF chunk larger than its decompressed size",
            ));
        }
        let input = self.compressed.read_range(start..end)?;
        if input.len() as u64 != end - start {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WOF chunk truncated",
            ));
        }
        let bytes = decompress_chunk(self.algorithm, &input, out_len)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let bytes = Arc::new(bytes);
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= CHUNK_CACHE {
            cache.remove(0);
        }
        cache.push((index, Arc::clone(&bytes)));
        Ok(bytes)
    }
}

/// See `decompress_chunk`'s XPRESS branch.
const XPRESS_PADDING: usize = 8;

/// One chunk, independently. A chunk stored at exactly its decompressed
/// size was left uncompressed (compression didn't shrink it). Untrusted
/// input: a decoder panic becomes an error, never a crash.
pub(super) fn decompress_chunk(
    algorithm: Algorithm,
    input: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, String> {
    if input.len() == out_len {
        return Ok(input.to_vec());
    }
    let decoded = std::panic::catch_unwind(|| match algorithm {
        Algorithm::Lzx => {
            let mut decoder = lzx::Lzxd::new(lzx::WindowSize::KB32);
            decoder
                .decompress_next(input, out_len)
                .map(<[u8]>::to_vec)
                .map_err(|e| format!("LZX: {e}"))
        }
        _ => {
            // `xpress-huffman` 0.1.3 stops once it has *read* all its input,
            // even when the last symbol is still in its bit buffer -- a chunk
            // ending that way came out one byte short (2 580 files of a real
            // Windows 11 volume). A few zero bytes of padding let it finish;
            // decoding stops at `out_len`, so they are never output.
            let mut padded = Vec::with_capacity(input.len() + XPRESS_PADDING);
            padded.extend_from_slice(input);
            padded.resize(input.len() + XPRESS_PADDING, 0);
            xpress_huffman::decompress(&padded, out_len).map_err(|e| format!("XPRESS: {e:?}"))
        }
    })
    .unwrap_or_else(|_| Err("WOF chunk decoder panicked".into()))?;
    if decoded.len() != out_len {
        return Err(format!(
            "WOF chunk decompressed to {} bytes, expected {out_len}",
            decoded.len()
        ));
    }
    Ok(decoded)
}

impl DataSource for WofSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let chunk_size = self.algorithm.chunk_size();
        let want = (buf.len() as u64).min(size - offset) as usize;
        let mut filled = 0;
        while filled < want {
            let pos = offset + filled as u64;
            let index = pos / chunk_size;
            let chunk = self.chunk(index)?;
            let within = (pos - index * chunk_size) as usize;
            let n = (chunk.len() - within).min(want - filled);
            buf[filled..filled + n].copy_from_slice(&chunk[within..within + n]);
            filled += n;
        }
        Ok(filled)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn extents(&self) -> Option<Vec<(u64, u64)>> {
        self.compressed.extents()
    }
}

#[cfg(test)]
mod tests;
