//! Apple's transparent file compression (`decmpfs`, "HFS+ compression" --
//! used identically on APFS): a compressed file keeps an **empty** data
//! fork, its real content in a `com.apple.decmpfs` extended attribute (a
//! 16-byte header, then the data itself for the small "inline" types) and,
//! for everything bigger, a `com.apple.ResourceFork` holding a table of
//! independently compressed 64 KiB chunks. Most of a Big Sur+ system
//! volume's binaries are stored this way.
//!
//! Filesystem-agnostic on purpose: the caller hands over the attribute's
//! bytes and, when needed, the resource fork as a plain [`DataSource`];
//! nothing here knows about APFS or HFS+.
//!
//! **Decompressed lazily, one chunk at a time** ([`DecmpfsSource`]) -- a
//! resource-fork file is never inflated whole into memory, the same stance
//! `ntfs`'s LZNT1 support takes. The codecs themselves are vetted crates,
//! not hand-rolled: zlib via `flate2`, LZFSE and LZVN via `lzfse_rust`
//! (MIT/Apache-2.0, already pulled in by `dmg-core` for UDIF's own LZFSE
//! blocks). A raw LZVN chunk has no framing of its own, so it's handed to
//! the LZFSE decoder wrapped in the standard `bvxn` block header LZFSE
//! containers use for LZVN payloads.
//!
//! Compression types follow `libyal/libfshfs`'s documentation and were
//! checked against a real macOS 12 system volume (see `TODO.md`); the
//! `LZBITMAP` types (13/14) and anything else unknown are refused with a
//! clear error rather than guessed at.

use std::io::{self, Read};
use std::sync::{Arc, Mutex};

use crate::datasource::{DataSource, SourceMetadata};

pub const DECMPFS_XATTR: &str = "com.apple.decmpfs";
pub const RESOURCE_FORK_XATTR: &str = "com.apple.ResourceFork";

const MAGIC: &[u8; 4] = b"fpmc";
/// The compression type of a file stored as nothing (see [`open`]).
const SPARSE_TYPE: u32 = 5;
const HEADER_SIZE: usize = 16;
/// Every resource-fork chunk decompresses to this, the last one excepted.
const CHUNK_SIZE: u64 = 64 * 1024;
/// Bound on an inline type's whole-file decompression: inline data is
/// small by construction (it has to fit an extended attribute), but its
/// claimed uncompressed size is an untrusted on-disk value.
const MAX_INLINE_SIZE: u64 = 64 << 20;
/// Bound on one chunk's *compressed* length read from a resource fork's
/// table (incompressible data can expand a little, never by this much).
const MAX_CHUNK_COMPRESSED: u64 = 2 * CHUNK_SIZE + 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    /// Type 1: the bytes as-is.
    Raw,
    /// Types 9/10: also uncompressed, but behind a `0xcc` marker byte --
    /// seen on a real macOS 12 system volume (2026-09-27), a Perl script
    /// stored as type 9 reading `0xcc` then `#!/usr/bin/perl`.
    Stored,
    Zlib,
    Lzvn,
    Lzfse,
}

/// `(codec, stored in the resource fork)` for a `compression_type`.
fn kind(compression_type: u32) -> Option<(Codec, bool)> {
    Some(match compression_type {
        1 => (Codec::Raw, false),
        9 => (Codec::Stored, false),
        3 => (Codec::Zlib, false),
        4 => (Codec::Zlib, true),
        7 => (Codec::Lzvn, false),
        8 => (Codec::Lzvn, true),
        10 => (Codec::Stored, true),
        11 => (Codec::Lzfse, false),
        12 => (Codec::Lzfse, true),
        _ => return None,
    })
}

/// The `com.apple.decmpfs` header: `magic "fpmc"`, `compression_type`
/// (u32 LE), `uncompressed_size` (u64 LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub compression_type: u32,
    pub uncompressed_size: u64,
}

pub fn parse_header(xattr: &[u8]) -> Option<Header> {
    if xattr.get(..4)? != MAGIC {
        return None;
    }
    Some(Header {
        compression_type: u32::from_le_bytes(xattr.get(4..8)?.try_into().ok()?),
        uncompressed_size: u64::from_le_bytes(xattr.get(8..16)?.try_into().ok()?),
    })
}

/// Whether this file's content lives in its resource fork (the caller then
/// has to supply one to [`open`]).
pub fn needs_resource_fork(xattr: &[u8]) -> bool {
    parse_header(xattr)
        .and_then(|h| kind(h.compression_type))
        .is_some_and(|(_, rsrc)| rsrc)
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Decompresses one chunk to (at most) `expected` bytes. Each codec has its
/// own "stored uncompressed" marker byte, which a genuinely compressed
/// stream can never start with (a zlib header's low nibble is always 8, an
/// LZFSE stream starts with `bvx`, and an LZVN stream starting with its own
/// end-of-stream opcode would decode to nothing).
fn decode_chunk(codec: Codec, src: &[u8], expected: usize) -> io::Result<Vec<u8>> {
    let stored = match codec {
        Codec::Raw => true,
        Codec::Stored => src.first() == Some(&0xcc),
        Codec::Zlib => src.first().is_some_and(|b| b & 0x0f == 0x0f),
        Codec::Lzvn => src.first() == Some(&0x06),
        Codec::Lzfse => src.first() == Some(&0xff),
    };
    if stored {
        let body = if codec == Codec::Raw { src } else { &src[1..] };
        return Ok(body[..body.len().min(expected)].to_vec());
    }
    let mut out = Vec::with_capacity(expected);
    match codec {
        Codec::Zlib => {
            flate2::read::ZlibDecoder::new(src)
                .take(expected as u64)
                .read_to_end(&mut out)?;
        }
        Codec::Lzvn | Codec::Lzfse => {
            let framed;
            let input = if codec == Codec::Lzvn {
                // A real chunk's recorded length runs past its stream's own
                // end: zero padding follows the end-of-stream opcode (`0x06`
                // + 7 zero bytes) -- seen on every LZVN chunk of a real
                // macOS 12 system volume (2026-09-27). The `bvxn` header
                // must state the exact payload length, so the stream is cut
                // at its real end: the last non-zero byte, that opcode.
                let payload = match src.iter().rposition(|&b| b != 0) {
                    Some(p) if src[p] == 0x06 => p + 8,
                    _ => src.len(),
                };
                let n_raw = u32::try_from(expected).map_err(|_| bad("LZVN chunk too large"))?;
                let n_payload = u32::try_from(payload).map_err(|_| bad("LZVN chunk too large"))?;
                let mut f = Vec::with_capacity(payload + 16);
                f.extend_from_slice(b"bvxn");
                f.extend_from_slice(&n_raw.to_le_bytes());
                f.extend_from_slice(&n_payload.to_le_bytes());
                f.extend_from_slice(&src[..payload.min(src.len())]);
                f.resize(12 + payload, 0);
                f.extend_from_slice(b"bvx$");
                framed = f;
                &framed[..]
            } else {
                src
            };
            // A third-party decoder fed untrusted bytes: a panic in it must
            // surface as an unreadable region, not take the caller down.
            // Read through a reader taking only the chunk's own size: a
            // stream declaring far more is never decoded into memory first
            // (`decode_bytes` grows its vector to whatever the blocks say).
            let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                use std::io::Read;
                let mut decoder = lzfse_rust::LzfseRingDecoder::default();
                decoder
                    .reader_bytes(input)
                    .take(expected as u64)
                    .read_to_end(&mut out)
            }));
            match decoded {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(bad(format!("{codec:?} chunk: {e}"))),
                Err(_) => return Err(bad(format!("{codec:?} chunk: decoder panicked"))),
            }
        }
        Codec::Raw => unreachable!("handled above"),
        Codec::Stored => return Err(bad("stored decmpfs data without its 0xcc marker")),
    }
    out.truncate(expected);
    Ok(out)
}

enum Body {
    /// Type 5: nothing is stored, the file reads as zeros of its declared size.
    Sparse,
    Inline(Vec<u8>),
    Chunked {
        codec: Codec,
        rsrc: Arc<dyn DataSource>,
        /// `(offset, length)` of each compressed chunk in `rsrc`.
        chunks: Vec<(u64, u64)>,
        /// The last chunk decoded -- sequential reads (hashing, search)
        /// touch each chunk many times in a row.
        cache: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
    },
}

/// A compressed file's decompressed content, as a read-only [`DataSource`].
pub struct DecmpfsSource {
    body: Body,
    metadata: SourceMetadata,
}

/// Opens a compressed file's content. `xattr` is its whole
/// `com.apple.decmpfs` value; `rsrc` its resource fork, required when
/// [`needs_resource_fork`]. `metadata` describes the file (its `size` is
/// replaced by the real uncompressed size).
pub fn open(
    xattr: &[u8],
    rsrc: Option<Arc<dyn DataSource>>,
    mut metadata: SourceMetadata,
) -> io::Result<DecmpfsSource> {
    let header = parse_header(xattr).ok_or_else(|| bad("not a decmpfs attribute"))?;
    // Type 5: seen on the version store of a real macOS 26 volume
    // (`.DocumentRevisions-V100`), an empty data fork and a 28-byte attribute: the
    // header, then three words (1, a number, 0). Keramics' format notes call it sparse
    // data, all zero bytes; no other source says. Read as that -- the declared size of
    // zeros -- which is **not verified**: whatever the volume held is not in the file.
    if header.compression_type == SPARSE_TYPE {
        metadata.size = header.uncompressed_size;
        return Ok(DecmpfsSource {
            body: Body::Sparse,
            metadata,
        });
    }
    let (codec, in_rsrc) = kind(header.compression_type).ok_or_else(|| {
        bad(format!(
            "unsupported decmpfs compression type {}",
            header.compression_type
        ))
    })?;
    let size = header.uncompressed_size;
    metadata.size = size;
    let body = if in_rsrc {
        let rsrc = rsrc.ok_or_else(|| bad("compressed file has no resource fork"))?;
        let chunks = chunk_table(codec, rsrc.as_ref(), size)?;
        Body::Chunked {
            codec,
            rsrc,
            chunks,
            cache: Mutex::new(None),
        }
    } else {
        if size > MAX_INLINE_SIZE {
            return Err(bad(format!("implausible inline decmpfs size {size}")));
        }
        let data = decode_chunk(codec, &xattr[HEADER_SIZE..], size as usize)?;
        if (data.len() as u64) < size {
            return Err(bad("inline decmpfs data shorter than its declared size"));
        }
        Body::Inline(data)
    };
    Ok(DecmpfsSource { body, metadata })
}

fn read_u32(src: &dyn DataSource, at: u64, big_endian: bool) -> io::Result<u32> {
    let b = src.read_range(at..at + 4)?;
    let b: [u8; 4] = b
        .try_into()
        .map_err(|_| bad("resource fork too short for its chunk table"))?;
    Ok(if big_endian {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
}

/// The resource fork's chunk table, validated against `size` (exactly one
/// chunk per started 64 KiB) and the fork's own length.
///
/// - zlib (type 4): a classic resource fork -- big-endian header whose
///   first field is the data offset; at that offset a big-endian data
///   length, then the `cmpf` resource: a little-endian chunk count and that
///   many `{offset, length}` pairs, offsets relative to the count itself.
/// - LZVN/LZFSE/stored (8/12/10): a bare little-endian offset array of
///   `count + 1` entries starting at 0, the first equal to the array's own
///   byte size; chunk `i` spans `offsets[i]..offsets[i + 1]`.
fn chunk_table(codec: Codec, rsrc: &dyn DataSource, size: u64) -> io::Result<Vec<(u64, u64)>> {
    let expected = size.div_ceil(CHUNK_SIZE);
    let rsrc_len = rsrc.len();
    let mut chunks = Vec::new();
    if codec == Codec::Zlib {
        let base = u64::from(read_u32(rsrc, 0, true)?) + 4;
        let count = u64::from(read_u32(rsrc, base, false)?);
        if count != expected {
            return Err(bad(format!(
                "zlib resource fork has {count} chunks, {expected} expected"
            )));
        }
        let table = rsrc.read_range(base + 4..base + 4 + count * 8)?;
        if table.len() as u64 != count * 8 {
            return Err(bad("truncated zlib chunk table"));
        }
        for e in table.chunks_exact(8) {
            let off = u64::from(u32::from_le_bytes(e[0..4].try_into().unwrap()));
            let len = u64::from(u32::from_le_bytes(e[4..8].try_into().unwrap()));
            chunks.push((base + off, len));
        }
    } else {
        let first = u64::from(read_u32(rsrc, 0, false)?);
        if first % 4 != 0 || first / 4 != expected + 1 {
            return Err(bad(format!(
                "chunk table of {first} bytes, {} expected",
                (expected + 1) * 4
            )));
        }
        let table = rsrc.read_range(0..first)?;
        if table.len() as u64 != first {
            return Err(bad("truncated chunk table"));
        }
        let offs: Vec<u64> = table
            .chunks_exact(4)
            .map(|e| u64::from(u32::from_le_bytes(e.try_into().unwrap())))
            .collect();
        for w in offs.windows(2) {
            let len = w[1]
                .checked_sub(w[0])
                .ok_or_else(|| bad("chunk offsets out of order"))?;
            chunks.push((w[0], len));
        }
    }
    for &(off, len) in &chunks {
        if len > MAX_CHUNK_COMPRESSED || off.saturating_add(len) > rsrc_len {
            return Err(bad("chunk out of the resource fork's bounds"));
        }
    }
    Ok(chunks)
}

impl DecmpfsSource {
    fn chunk(&self, idx: u64) -> io::Result<Arc<Vec<u8>>> {
        let Body::Chunked {
            codec,
            rsrc,
            chunks,
            cache,
        } = &self.body
        else {
            unreachable!("only called for a chunked body");
        };
        if let Some((i, data)) = &*cache.lock().unwrap_or_else(|p| p.into_inner()) {
            if *i == idx {
                return Ok(Arc::clone(data));
            }
        }
        let &(off, len) = chunks
            .get(idx as usize)
            .ok_or_else(|| bad("read past the last chunk"))?;
        let src = rsrc.read_range(off..off + len)?;
        let expected = (self.metadata.size - idx * CHUNK_SIZE).min(CHUNK_SIZE) as usize;
        let data = Arc::new(decode_chunk(*codec, &src, expected)?);
        if data.len() < expected {
            return Err(bad(format!("chunk {idx} decompressed short")));
        }
        *cache.lock().unwrap_or_else(|p| p.into_inner()) = Some((idx, Arc::clone(&data)));
        Ok(data)
    }
}

impl DataSource for DecmpfsSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.metadata.size || buf.is_empty() {
            return Ok(0);
        }
        let (data, within) = match &self.body {
            Body::Sparse => {
                let n = (self.metadata.size - offset).min(buf.len() as u64) as usize;
                buf[..n].fill(0);
                return Ok(n);
            }
            Body::Inline(d) => return Ok(copy_out(d, offset as usize, buf)),
            Body::Chunked { .. } => {
                let idx = offset / CHUNK_SIZE;
                (self.chunk(idx)?, (offset - idx * CHUNK_SIZE) as usize)
            }
        };
        Ok(copy_out(&data, within, buf))
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn extents(&self) -> Option<Vec<(u64, u64)>> {
        match &self.body {
            Body::Inline(_) | Body::Sparse => None,
            Body::Chunked { rsrc, .. } => rsrc.extents(),
        }
    }
}

fn copy_out(data: &[u8], from: usize, buf: &mut [u8]) -> usize {
    let n = buf.len().min(data.len().saturating_sub(from));
    buf[..n].copy_from_slice(&data[from..from + n]);
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::BackendKind;
    use std::io::Write;

    fn meta() -> SourceMetadata {
        SourceMetadata {
            display_name: "f".into(),
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        }
    }

    fn header(ty: u32, size: u64) -> Vec<u8> {
        let mut h = MAGIC.to_vec();
        h.extend(ty.to_le_bytes());
        h.extend(size.to_le_bytes());
        h
    }

    struct Bytes(Vec<u8>, SourceMetadata);
    impl DataSource for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            Ok(copy_out(&self.0, (offset as usize).min(self.0.len()), buf))
        }
        fn metadata(&self) -> &SourceMetadata {
            &self.1
        }
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn read_all(s: &DecmpfsSource) -> Vec<u8> {
        s.read_range(0..s.len()).unwrap()
    }

    /// Content spanning several chunks, compressible but not trivially so.
    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + i / 300) % 251) as u8).collect()
    }

    #[test]
    fn inline_zlib_and_its_stored_marker() {
        let data = b"hello decmpfs, hello decmpfs, hello".to_vec();
        let mut x = header(3, data.len() as u64);
        x.extend(zlib(&data));
        assert_eq!(read_all(&open(&x, None, meta()).unwrap()), data);

        let mut x = header(3, data.len() as u64);
        x.push(0xff); // low nibble 0xf: stored as-is
        x.extend(&data);
        assert_eq!(read_all(&open(&x, None, meta()).unwrap()), data);
    }

    #[test]
    fn stored_types_drop_their_marker_byte() {
        let data = b"#!/usr/bin/perl\nprint 1;\n".to_vec();
        let mut x = header(9, data.len() as u64);
        x.push(0xcc);
        x.extend(&data);
        assert_eq!(read_all(&open(&x, None, meta()).unwrap()), data);
    }

    #[test]
    fn inline_lzvn_stored_marker_and_lzfse() {
        let data = sample(3000);
        let mut x = header(7, data.len() as u64);
        x.push(0x06);
        x.extend(&data);
        assert_eq!(read_all(&open(&x, None, meta()).unwrap()), data);

        let mut enc = Vec::new();
        lzfse_rust::encode_bytes(&data, &mut enc).unwrap();
        let mut x = header(11, data.len() as u64);
        x.extend(enc);
        assert_eq!(read_all(&open(&x, None, meta()).unwrap()), data);
    }

    #[test]
    fn zlib_resource_fork_across_several_chunks() {
        let data = sample(3 * CHUNK_SIZE as usize + 1234);
        let blocks: Vec<Vec<u8>> = data.chunks(CHUNK_SIZE as usize).map(zlib).collect();
        // Classic resource fork: data offset 0x100 (BE), then at 0x100 the
        // BE data length, then the cmpf resource (count + table, LE).
        let mut rsrc = vec![0u8; 0x100];
        rsrc[0..4].copy_from_slice(&0x100u32.to_be_bytes());
        rsrc.extend(0u32.to_be_bytes());
        let table_len = 4 + blocks.len() * 8;
        rsrc.extend((blocks.len() as u32).to_le_bytes());
        let mut off = table_len;
        for b in &blocks {
            rsrc.extend((off as u32).to_le_bytes());
            rsrc.extend((b.len() as u32).to_le_bytes());
            off += b.len();
        }
        for b in &blocks {
            rsrc.extend(b);
        }
        let src = open(
            &header(4, data.len() as u64),
            Some(Arc::new(Bytes(rsrc, meta()))),
            meta(),
        )
        .unwrap();
        assert_eq!(read_all(&src), data);
        // A read straddling a chunk boundary.
        let at = CHUNK_SIZE - 10;
        assert_eq!(
            src.read_range(at..at + 20).unwrap(),
            data[at as usize..at as usize + 20]
        );
    }

    #[test]
    fn lzfse_resource_fork_with_a_stored_chunk() {
        let data = sample(2 * CHUNK_SIZE as usize + 99);
        let mut blocks = Vec::new();
        for (i, c) in data.chunks(CHUNK_SIZE as usize).enumerate() {
            if i == 1 {
                let mut s = vec![0xff];
                s.extend(c);
                blocks.push(s);
            } else {
                let mut e = Vec::new();
                lzfse_rust::encode_bytes(c, &mut e).unwrap();
                blocks.push(e);
            }
        }
        let mut offs = vec![((blocks.len() + 1) * 4) as u32];
        for b in &blocks {
            offs.push(offs.last().unwrap() + b.len() as u32);
        }
        let mut rsrc: Vec<u8> = offs.iter().flat_map(|o| o.to_le_bytes()).collect();
        for b in &blocks {
            rsrc.extend(b);
        }
        let src = open(
            &header(12, data.len() as u64),
            Some(Arc::new(Bytes(rsrc, meta()))),
            meta(),
        )
        .unwrap();
        assert_eq!(read_all(&src), data);
    }

    #[test]
    fn a_malformed_table_or_unknown_type_is_refused() {
        let rsrc = Arc::new(Bytes(vec![0xff; 64], meta())) as Arc<dyn DataSource>;
        assert!(open(&header(8, 1_000_000), Some(rsrc), meta()).is_err());
        assert!(open(&header(13, 10), None, meta()).is_err());
        assert!(
            open(&header(8, 10), None, meta()).is_err(),
            "no resource fork"
        );
        assert!(parse_header(b"nope").is_none());
    }

    #[test]
    fn type_5_reads_as_zeros_of_its_declared_size() {
        // The header, then the three words seen on a real volume: 1, a number, 0.
        let mut x = header(5, 20_000);
        x.extend([1, 0, 0, 0, 0xfc, 0x21, 0, 0, 0, 0, 0, 0]);
        let s = open(&x, None, meta()).unwrap();
        assert_eq!(s.len(), 20_000);
        let all = s.read_range(0..20_000).unwrap();
        assert_eq!(all.len(), 20_000);
        assert!(all.iter().all(|&b| b == 0));
        // A read past the end gives what is left, then nothing.
        let mut buf = [1u8; 64];
        assert_eq!(s.read_at(19_990, &mut buf).unwrap(), 10);
        assert_eq!(s.read_at(20_000, &mut buf).unwrap(), 0);
        // Another unknown type is still refused by name.
        assert!(open(&header(6, 10), None, meta())
            .err()
            .unwrap()
            .to_string()
            .contains("unsupported decmpfs compression type 6"));
    }
}
