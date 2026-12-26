//! Compressed single files -- gzip, bzip2, xz, lzma, lzip, zstd, lz4, Unix
//! `compress` (`.Z`), Apple's pbzx (chunked xz: macOS packages' `Payload`)
//! -- as a
//! one-item archive whose item is the decompressed content. A `.tar.gz` is
//! then a `.tar` inside a `.gz` (and `tar::open` takes it from there).
//!
//! Each format is recognized by its own magic number; decoders are pure
//! Rust (`flate2`, `bzip2-rs`, `lzma-rust2`, `ruzstd`). The decompressed
//! size isn't recorded reliably by any of them (gzip's trailer keeps it
//! modulo 4 GiB), so entering one costs a counting pass, capped at
//! [`MAX_COUNTED`] -- the decompressed item is then exactly known, a
//! damaged stream reads up to where it breaks, flagged `damaged`.

use std::io::{self, Read};
use std::sync::Arc;

use super::{le32, le64, unix_utc, ArchiveFs, Content, Item, SourceReader, StreamSource};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

/// Past this much decompressed data the count stops (a compression bomb
/// would otherwise keep a thread busy for hours) and the item is cut there,
/// flagged `truncated`.
const MAX_COUNTED: u64 = 64 * 1024 * 1024 * 1024;
/// Decoder memory limit for xz/lzma/lzip (their dictionary is sized from
/// untrusted headers).
const LZMA_MEM_LIMIT_KB: u32 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Lzip,
    Zstd,
    Lz4,
    Compress,
    Pbzx,
}

impl Format {
    fn detect(head: &[u8]) -> Option<Self> {
        match head {
            [0x1f, 0x8b, 0x08, ..] => Some(Self::Gzip),
            [b'B', b'Z', b'h', b'1'..=b'9', rest @ ..]
                if rest.starts_with(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59])
                    || rest.starts_with(&[0x17, 0x72, 0x45, 0x38, 0x50, 0x90]) =>
            {
                Some(Self::Bzip2)
            }
            [0xfd, b'7', b'z', b'X', b'Z', 0x00, ..] => Some(Self::Xz),
            [b'L', b'Z', b'I', b'P', ..] => Some(Self::Lzip),
            [0x28, 0xb5, 0x2f, 0xfd, ..] => Some(Self::Zstd),
            // A skippable frame (0x184D2A5?) followed by a zstd frame.
            [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..] => {
                let skip = le32(head, 4)? as usize + 8;
                (head.get(skip..skip + 4) == Some(&[0x28, 0xb5, 0x2f, 0xfd])).then_some(Self::Zstd)
            }
            [0x04, 0x22, 0x4d, 0x18, ..] => Some(Self::Lz4),
            [b'p', b'b', b'z', b'x', ..] => Some(Self::Pbzx),
            [0x1f, 0x9d, b, ..] if (9..=16).contains(&(b & 0x1f)) => Some(Self::Compress),
            // `.lzma` (LZMA-alone) has no magic: a valid properties byte
            // (lc/lp/pb < 9*5*5), a dictionary size the encoders write (2^n
            // or 2^n + 2^(n-1)) and an unknown-or-sane length.
            [props, ..] if *props < 225 => {
                let dict = le32(head, 1)?;
                let size = le64(head, 5)?;
                let shaped =
                    dict.is_power_of_two() || (dict / 3).is_power_of_two() && dict % 3 == 0;
                (shaped && (4096..=1 << 30).contains(&dict) && (size == u64::MAX || size < 1 << 48))
                    .then_some(Self::Lzma)
            }
            _ => None,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Gzip => "gz",
            Self::Bzip2 => "bz2",
            Self::Xz => "xz",
            Self::Lzma => "lzma",
            Self::Lzip => "lz",
            Self::Zstd => "zst",
            Self::Lz4 => "lz4",
            Self::Compress => "Z",
            Self::Pbzx => "pbzx",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Xz => "xz",
            Self::Lzma => "LZMA",
            Self::Lzip => "lzip",
            Self::Zstd => "Zstandard",
            Self::Lz4 => "LZ4",
            Self::Compress => "Unix compress (LZW)",
            Self::Pbzx => "pbzx (chunked xz)",
        }
    }

    /// A fresh decoder over the whole compressed `source`.
    fn decoder(self, source: Arc<dyn DataSource>) -> io::Result<Box<dyn Read + Send>> {
        let input = io::BufReader::new(SourceReader::whole(source));
        Ok(match self {
            Self::Gzip => Box::new(flate2::read::MultiGzDecoder::new(input)),
            Self::Bzip2 => Box::new(bzip2_rs::DecoderReader::new(input)),
            Self::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
                input,
                true,
                LZMA_MEM_LIMIT_KB,
            )),
            Self::Lzip => Box::new(lzma_rust2::LzipReader::new(input)),
            Self::Lzma => Box::new(
                lzma_rust2::LzmaReader::new_mem_limit(input, LZMA_MEM_LIMIT_KB, None)
                    .map_err(io::Error::other)?,
            ),
            Self::Zstd => Box::new(ZstdFrames::new(input)?),
            Self::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(input)),
            Self::Compress => Box::new(super::lzw::ZReader::new(input)?),
            Self::Pbzx => Box::new(PbzxReader::new(input)?),
        })
    }
}

/// `source` as a compressed single file, or `None` when it isn't one.
pub fn open(
    source: Arc<dyn DataSource>,
    outer_name: Option<&str>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let head = source.read_range(0..32).map_err(ForensicsError::Io)?;
    let Some(format) = Format::detect(&head) else {
        return Ok(None);
    };
    let mut decoder = match format.decoder(Arc::clone(&source)) {
        Ok(d) => d,
        Err(_) => return Ok(None),
    };
    // Exact decompressed size, by reading it through once.
    let (mut size, mut damaged, mut truncated) = (0u64, false, false);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                size += n as u64;
                if size >= MAX_COUNTED {
                    truncated = true;
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                damaged = true;
                break;
            }
        }
    }
    // A stream that breaks before yielding anything isn't one after all.
    if damaged && size == 0 {
        return Ok(None);
    }

    let stored = source.len();
    let mut metadata = vec![MetadataField::new("Compression", format.label())];
    let mut modified = None;
    let mut name = inner_name(outer_name.unwrap_or(&source.metadata().display_name));
    if format == Format::Gzip {
        let (gz_name, mtime, os) = gzip_header(source.as_ref());
        if let Some(n) = gz_name {
            metadata.push(MetadataField::new("Original name (gzip)", n.clone()));
            name = n;
        }
        if let Some(t) = mtime {
            modified = Some(t.clone());
            metadata.push(MetadataField::timestamp("Modified (gzip)", t));
        }
        if let Some(os) = os {
            metadata.push(MetadataField::new("Created on (gzip)", os));
        }
    }
    // A TAR inside always gets its `.tar` (and so its archive hint), even
    // when the outer name said nothing (entered by address alone).
    if !name.to_ascii_lowercase().ends_with(".tar") && starts_with_tar(format, &source) {
        name = format!("{}.tar", name.trim_end_matches(".out"));
    }
    let mut attributes = vec!["compressed"];
    if damaged {
        attributes.push("damaged");
    }
    if truncated {
        attributes.push("truncated");
    }
    let content = {
        let (source, name) = (Arc::clone(&source), name.clone());
        Content::Lazy(Box::new(move || {
            let source = Arc::clone(&source);
            Ok(Box::new(StreamSource::new(
                move || format.decoder(Arc::clone(&source)),
                size,
                name.clone(),
            )))
        }))
    };
    let item = Item {
        path: name,
        is_dir: false,
        size,
        stored_size: stored,
        created: None,
        modified,
        accessed: None,
        time_basis: TimeBasis::Utc,
        attributes,
        metadata,
        content,
        raw: Some((
            format!("Compressed data ({})", format.label()),
            Content::Range(Arc::clone(&source), 0, stored),
        )),
    };
    Ok(Some(Box::new(ArchiveFs::new(format.prefix(), vec![item]))))
}

/// Whether the decompressed content begins with a TAR header.
fn starts_with_tar(format: Format, source: &Arc<dyn DataSource>) -> bool {
    let Ok(mut d) = format.decoder(Arc::clone(source)) else {
        return false;
    };
    let mut head = vec![0u8; super::tar::BLOCK as usize];
    d.read_exact(&mut head).is_ok() && super::tar::is_header(&head)
}

/// Zstandard, every frame in turn (a file may hold several, and
/// skippable frames between them).
struct ZstdFrames<R: io::BufRead> {
    current: Option<ruzstd::decoding::StreamingDecoder<R, ruzstd::decoding::FrameDecoder>>,
}

impl<R: io::BufRead> ZstdFrames<R> {
    fn new(input: R) -> io::Result<Self> {
        Ok(Self {
            current: Self::next_frame(input)?,
        })
    }

    /// The decoder of the next real frame, skippable ones passed over.
    fn next_frame(
        mut input: R,
    ) -> io::Result<Option<ruzstd::decoding::StreamingDecoder<R, ruzstd::decoding::FrameDecoder>>>
    {
        loop {
            let head = input.fill_buf()?;
            if head.is_empty() {
                return Ok(None);
            }
            if head.len() >= 8
                && (0x50..=0x5f).contains(&head[0])
                && head[1..4] == [0x2a, 0x4d, 0x18]
            {
                let skip = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as u64 + 8;
                io::copy(&mut (&mut input).take(skip), &mut io::sink())?;
                continue;
            }
            return ruzstd::decoding::StreamingDecoder::new(input)
                .map(Some)
                .map_err(io::Error::other);
        }
    }
}

impl<R: io::BufRead> Read for ZstdFrames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while let Some(d) = &mut self.current {
            let n = d.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let d = self.current.take().expect("checked");
            self.current = Self::next_frame(d.into_inner())?;
        }
        Ok(0)
    }
}

/// Apple's pbzx: `pbzx`, a 64-bit flags word, then chunks of
/// (uncompressed size, compressed size, data) -- big-endian -- each an xz
/// stream, or stored when both sizes are equal.
struct PbzxReader<R: Read> {
    input: R,
    chunk: Option<Box<dyn Read + Send>>,
}

impl<R: Read + Send + 'static> PbzxReader<R> {
    fn new(mut input: R) -> io::Result<Self> {
        let mut h = [0u8; 12];
        input.read_exact(&mut h)?;
        if &h[..4] != b"pbzx" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not pbzx"));
        }
        Ok(Self { input, chunk: None })
    }
}

impl<R: Read + Send + 'static> Read for PbzxReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(c) = &mut self.chunk {
                let n = c.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                self.chunk = None;
            }
            let mut h = [0u8; 16];
            match self.input.read_exact(&mut h) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            let unc = u64::from_be_bytes(h[..8].try_into().unwrap_or_default());
            let len = u64::from_be_bytes(h[8..].try_into().unwrap_or_default());
            // Real chunks are 16 MiB; the size is untrusted.
            if len > 256 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pbzx chunk too large",
                ));
            }
            let mut data = Vec::new();
            (&mut self.input).take(len).read_to_end(&mut data)?;
            self.chunk = Some(if len == unc {
                Box::new(io::Cursor::new(data))
            } else {
                Box::new(lzma_rust2::XzReader::new_mem_limit(
                    io::Cursor::new(data),
                    true,
                    LZMA_MEM_LIMIT_KB,
                ))
            });
        }
    }
}

/// The decompressed file's name from the compressed one's: `x.gz` → `x`,
/// `x.tgz` → `x.tar`.
fn inner_name(outer: &str) -> String {
    let base = outer.rsplit(['/', '\\']).next().unwrap_or(outer);
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return format!("{base}.out");
    };
    match ext.to_ascii_lowercase().as_str() {
        "gz" | "bz2" | "xz" | "lzma" | "lz" | "zst" | "z" | "lz4" => stem.to_string(),
        "tgz" | "tbz" | "tbz2" | "txz" | "tlz" | "tzst" | "taz" => format!("{stem}.tar"),
        _ if !stem.is_empty() => format!("{base}.out"),
        _ => "data".to_string(),
    }
}

/// gzip's own header: original name, modification time (UTC), creating OS.
fn gzip_header(source: &dyn DataSource) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(h) = source.read_range(0..1024) else {
        return (None, None, None);
    };
    if h.len() < 10 {
        return (None, None, None);
    }
    let flags = h[3];
    let mtime = le32(&h, 4)
        .filter(|&t| t != 0)
        .and_then(|t| unix_utc(t as i64));
    let os = Some(
        match h[9] {
            0 => "FAT (MS-DOS, Windows)",
            3 => "Unix",
            7 => "Macintosh",
            11 => "NTFS",
            255 => "unknown",
            _ => "other",
        }
        .to_string(),
    );
    let mut at = 10usize;
    if flags & 0x04 != 0 {
        let xlen = h
            .get(at..at + 2)
            .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize);
        at += 2 + xlen;
    }
    let name = (flags & 0x08 != 0)
        .then(|| h.get(at..))
        .flatten()
        .and_then(|rest| {
            let end = rest.iter().position(|&b| b == 0)?;
            // ISO 8859-1, per RFC 1952.
            let n: String = rest[..end].iter().map(|&b| b as char).collect();
            let n = n.rsplit(['/', '\\']).next().unwrap_or("").to_string();
            (!n.is_empty()).then_some(n)
        });
    (name, mtime, os)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::archive::zip::tests::source;

    fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
        let s = fs.open_file(path).unwrap();
        s.read_range(0..s.len()).unwrap()
    }

    /// The same text compressed by each format's own reference tool (see
    /// `testdata/README.md`) reads back identical.
    #[test]
    fn every_format_decompresses_to_the_same_content() {
        let expected: &[u8] = include_bytes!("../../../testdata/compressed/sample.txt");
        for (file, inner) in [
            ("sample.txt.gz", "sample.txt"),
            ("sample.txt.bz2", "sample.txt"),
            ("sample.txt.xz", "sample.txt"),
            ("sample.txt.lzma", "sample.txt"),
            ("sample.txt.zst", "sample.txt"),
            ("sample.txt.lz4", "sample.txt"),
            ("sample.txt.Z", "sample.txt"),
        ] {
            let bytes = std::fs::read(format!(
                "{}/testdata/compressed/{file}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let fs = open(source(bytes, file), None)
                .unwrap()
                .unwrap_or_else(|| panic!("{file}"));
            let listing = fs.read_dir("/").unwrap();
            assert_eq!(listing.len(), 1, "{file}");
            assert_eq!(listing[0].name, inner, "{file}");
            assert_eq!(listing[0].logical_size, expected.len() as u64, "{file}");
            assert_eq!(
                read_all(fs.as_ref(), &format!("/{inner}")),
                expected,
                "{file}"
            );
            // Random access: a read near the end, then one near the start.
            let s = fs.open_file(&format!("/{inner}")).unwrap();
            let mut tail = [0u8; 16];
            s.read_at(s.len() - 16, &mut tail).unwrap();
            assert_eq!(&tail, &expected[expected.len() - 16..]);
            let mut head = [0u8; 16];
            s.read_at(0, &mut head).unwrap();
            assert_eq!(&head, &expected[..16]);
        }
    }

    #[test]
    fn names_follow_the_outer_name_or_gzip_header() {
        assert_eq!(inner_name("a.tar.gz"), "a.tar");
        assert_eq!(inner_name("a.tgz"), "a.tar");
        assert_eq!(inner_name("notes.txt.bz2"), "notes.txt");
        assert_eq!(inner_name("blob"), "blob.out");
    }

    #[test]
    fn plain_data_is_not_mistaken_for_a_compressed_file() {
        for data in [
            &b"hello world, just text"[..],
            &[0u8; 64][..],
            &[0x5d; 64][..],
        ] {
            assert!(open(source(data.to_vec(), "x.gz"), None).unwrap().is_none());
        }
    }
}
