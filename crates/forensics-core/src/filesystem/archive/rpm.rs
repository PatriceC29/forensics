//! RPM packages -- hand-written from the RPM file format (LSB): a 96-byte
//! lead, a signature header (padded to 8 bytes), the main header, then the
//! payload -- a CPIO archive, compressed as the header's
//! `PAYLOADCOMPRESSOR` tag says. The package is shown as a one-item archive:
//! `payload.cpio.<gz|bz2|xz|zst|lzma>`, which then opens through the
//! compressed-file and CPIO readers. The package's identity (name, version,
//! release, architecture, summary, build time and host) is the item's
//! metadata.

use std::sync::Arc;

use super::{unix_utc, ArchiveFs, Content, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const LEAD_MAGIC: &[u8] = &[0xed, 0xab, 0xee, 0xdb];
const HEADER_MAGIC: &[u8] = &[0x8e, 0xad, 0xe8, 0x01];
/// A header index or store bigger than this is not one.
const MAX_HEADER: u64 = 64 * 1024 * 1024;

/// A header structure at `at`: its tags as `(tag, type, offset, count)` and
/// its data store, plus where it ends.
struct Header {
    index: Vec<(u32, u32, u32, u32)>,
    store: Vec<u8>,
    end: u64,
}

fn read_header(source: &dyn DataSource, at: u64) -> Result<Option<Header>, ForensicsError> {
    let h = source.read_range(at..at + 16).map_err(ForensicsError::Io)?;
    // A header cut by the end of the file is no header.
    if h.len() < 16 || h.get(0..4) != Some(HEADER_MAGIC) {
        return Ok(None);
    }
    let be = |o: usize| u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    let (n, size) = (be(8) as u64, be(12) as u64);
    if n * 16 > MAX_HEADER || size > MAX_HEADER {
        return Ok(None);
    }
    let raw = source
        .read_range(at + 16..at + 16 + n * 16)
        .map_err(ForensicsError::Io)?;
    let index = raw
        .chunks_exact(16)
        .map(|c| {
            let v = |o: usize| u32::from_be_bytes([c[o], c[o + 1], c[o + 2], c[o + 3]]);
            (v(0), v(4), v(8), v(12))
        })
        .collect();
    let store_at = at + 16 + n * 16;
    let store = source
        .read_range(store_at..store_at + size)
        .map_err(ForensicsError::Io)?;
    Ok(Some(Header {
        index,
        store,
        end: store_at + size,
    }))
}

impl Header {
    /// A string tag (types 6 STRING, 8 STRING_ARRAY's first, 9 I18NSTRING).
    fn string(&self, tag: u32) -> Option<String> {
        let &(_, ty, off, _) = self.index.iter().find(|e| e.0 == tag)?;
        if !matches!(ty, 6 | 8 | 9) {
            return None;
        }
        let rest = self.store.get(off as usize..)?;
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    /// An INT32 tag (type 4).
    fn int32(&self, tag: u32) -> Option<u32> {
        let &(_, ty, off, _) = self.index.iter().find(|e| e.0 == tag)?;
        if ty != 4 {
            return None;
        }
        let b = self.store.get(off as usize..off as usize + 4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// `source` as an RPM package, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    if source.read_range(0..4).map_err(ForensicsError::Io)? != LEAD_MAGIC {
        return Ok(None);
    }
    let Some(sig) = read_header(source.as_ref(), 96)? else {
        return Ok(None);
    };
    let main_at = sig.end.div_ceil(8) * 8;
    let Some(main) = read_header(source.as_ref(), main_at)? else {
        return Ok(None);
    };
    let payload = main.end;
    let len = source.len();
    let ext = match main.string(1125).as_deref() {
        Some("gzip") | None => "gz",
        Some("bzip2") => "bz2",
        Some("xz") => "xz",
        Some("lzma") => "lzma",
        Some("zstd") => "zst",
        Some(_) => "bin",
    };
    let mut metadata = Vec::new();
    for (tag, label) in [
        (1000, "Package name"),
        (1001, "Version"),
        (1002, "Release"),
        (1022, "Architecture"),
        (1004, "Summary"),
        (1007, "Build host"),
        (1014, "License"),
        (1015, "Packager"),
        (1011, "Vendor"),
        (1124, "Payload format"),
        (1125, "Payload compressor"),
    ] {
        if let Some(v) = main.string(tag) {
            metadata.push(MetadataField::new(label, v));
        }
    }
    let built = main.int32(1006).and_then(|t| unix_utc(t as i64));
    if let Some(b) = &built {
        metadata.push(MetadataField::timestamp("Build time", b.clone()));
    }
    let size = len.saturating_sub(payload);
    let item = Item {
        metadata,
        modified: built,
        time_basis: TimeBasis::Utc,
        attributes: vec!["compressed"],
        ..Item::new(
            format!("payload.cpio.{ext}"),
            false,
            size,
            Content::Range(Arc::clone(&source), payload, size),
        )
    };
    Ok(Some(Box::new(ArchiveFs::new("rpm", vec![item]))))
}
