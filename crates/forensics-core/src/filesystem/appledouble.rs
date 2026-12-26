//! AppleDouble `._name` files (RFC 1740, `libyal`'s community documentation
//! corroborates the same layout) -- how the classic Mac Finder and macOS
//! itself carry a file's resource fork and Finder info on a filesystem with
//! no such native concept of its own (FAT/exFAT/NTFS/ext, and any network
//! share mounted from one of those). A real one on a real evidence volume is
//! a genuine Mac-usage artifact even when the file it once accompanied is
//! long gone (TODO-elements-enfants.md, étape 7) -- so it is entered as a
//! container exactly like a real resource fork, not just displayed.
//!
//! **Detected by signature, not by name** -- [`open`] checks the header's
//! magic/version before anything else, so a renamed AppleDouble file (or a
//! `._`-named file that just happens to hold something else) is never
//! misread either way. The `._` prefix is used only as a cheap *hint* at
//! listing time ([`container::ContainerFs::read_dir`]): checking every
//! file's first bytes against this signature would cost one extra read per
//! entry of a volume inventory, for a format that in practice only ever
//! shows up under that name.
//!
//! Same conventions as [`super::resource_fork`]: hand-rolled, every offset
//! and count bounds-checked against the source's own (already-clamped)
//! length -- `._` files are exactly the kind of untrusted, possibly
//! truncated-or-crafted bytes the rest of this crate already assumes.

use std::sync::Arc;

use super::container::{StaticContainer, StaticEntry, RESOURCE_FORK_CONTENT};
use super::{FileSystem, RunFileSource};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const MAGIC: u32 = 0x0005_1607;
const VERSION_1: u32 = 0x0001_0000;
const VERSION_2: u32 = 0x0002_0000;
/// magic(4) + version(4) + home filesystem / filler(16) + entry count(2).
const HEADER_LEN: u64 = 26;
const ENTRY_LEN: u64 = 12;
/// A real file carries a handful of entries (data/resource fork, a few Mac
/// info records); this is a generous cap against a crafted count, not a
/// real-world limit -- `read_range` already clamps the resulting byte count
/// to the source's own length regardless.
const MAX_ENTRIES: u16 = 64;

const ENTRY_RESOURCE_FORK: u32 = 2;
const ENTRY_FINDER_INFO: u32 = 9;

fn u32be(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_be_bytes(s.try_into().unwrap()))
}

fn u16be(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_be_bytes(s.try_into().unwrap()))
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

/// `true` for bytes that open with an AppleDouble header.
fn is_appledouble(header: &[u8]) -> bool {
    u32be(header, 0) == Some(MAGIC) && matches!(u32be(header, 4), Some(VERSION_1 | VERSION_2))
}

struct Entry {
    id: u32,
    offset: u64,
    length: u64,
}

fn read_entries(source: &dyn DataSource) -> Result<Vec<Entry>, ForensicsError> {
    let header = source
        .read_range(0..HEADER_LEN)
        .map_err(|e| fs_err(e.to_string()))?;
    if header.len() < HEADER_LEN as usize || !is_appledouble(&header) {
        return Ok(Vec::new());
    }
    let count = u16be(&header, 24).unwrap_or(0).min(MAX_ENTRIES);
    let table_len = u64::from(count) * ENTRY_LEN;
    let table = source
        .read_range(HEADER_LEN..HEADER_LEN + table_len)
        .map_err(|e| fs_err(e.to_string()))?;
    Ok(table
        .chunks_exact(ENTRY_LEN as usize)
        .filter_map(|c| {
            Some(Entry {
                id: u32be(c, 0)?,
                offset: u64::from(u32be(c, 4)?),
                length: u64::from(u32be(c, 8)?),
            })
        })
        .filter(|e| e.length > 0)
        .collect())
}

/// Opens a file's bytes as an AppleDouble container -- `None` when they
/// don't start with the signature, or the signature is there but nothing
/// inside is worth exposing (e.g. only a data-fork entry, meaningless in
/// AppleDouble where the real data fork is the companion file itself).
/// [`container::ContainerOpener`]'s shape.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let entries = read_entries(source.as_ref())?;
    let len = source.len();
    let mut out = Vec::new();
    for e in entries {
        // Never trust an on-disk offset/length pair blindly -- clamp to the
        // source's own end, same discipline as every other run/extent this
        // crate resolves from disk data.
        let start = e.offset.min(len);
        let size = e.length.min(len - start);
        if size == 0 {
            continue;
        }
        let (name, address, nested) = match e.id {
            ENTRY_RESOURCE_FORK => (
                "Resource fork".to_string(),
                "rsrc".to_string(),
                Some(RESOURCE_FORK_CONTENT),
            ),
            ENTRY_FINDER_INFO => ("Finder info".to_string(), "finfo".to_string(), None),
            _ => continue,
        };
        let element: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
            Arc::clone(&source),
            vec![(start, size)],
            size,
            name.clone(),
            None,
            None,
            None,
        ));
        out.push(StaticEntry {
            name,
            address,
            attributes: vec!["apple double"],
            source: element,
            raw: Vec::new(),
            nested,
        });
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(Box::new(StaticContainer::new(out))))
}

/// [`open`], given only a file's own address (no path) -- what
/// [`container::ContainerFs::open_container`] needs, since an AppleDouble
/// file can live on any wrapped filesystem and none of them special-case
/// this format itself. Every module tries `address` before `path` in its
/// own `open_entry` (the trait's own documented contract), so any non-root
/// path resolves purely through `address` here.
pub fn open_by_address(
    fs: &dyn FileSystem,
    address: &str,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Ok(source) = fs.open_entry("/appledouble-probe", Some(address)) else {
        return Ok(None);
    };
    open(Arc::from(source))
}

/// Whether `name` is the cheap, name-based hint checked at listing time
/// (`container::ContainerFs::read_dir`) -- real content is only confirmed
/// on entry, by [`open`]'s own signature check.
pub fn looks_like_appledouble(name: &str) -> bool {
    name.starts_with("._") && name.len() > 2
}

/// Builds a real AppleDouble v2 byte layout with the given entries (id,
/// content), header + table first, content packed right after -- shared
/// with `container.rs`'s own tests.
#[cfg(test)]
pub(crate) fn sample_bytes(entries: &[(u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(MAGIC.to_be_bytes());
    out.extend(VERSION_2.to_be_bytes());
    out.extend([0u8; 16]);
    out.extend((entries.len() as u16).to_be_bytes());
    let mut content_offset = HEADER_LEN as u32 + entries.len() as u32 * ENTRY_LEN as u32;
    let mut table = Vec::new();
    let mut content: Vec<u8> = Vec::new();
    for (id, bytes) in entries {
        table.extend(id.to_be_bytes());
        table.extend(content_offset.to_be_bytes());
        table.extend((bytes.len() as u32).to_be_bytes());
        content.extend(*bytes);
        content_offset += bytes.len() as u32;
    }
    out.extend(table);
    out.extend(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::{BackendKind, SourceMetadata};

    struct Bytes(Vec<u8>, SourceMetadata);

    impl Bytes {
        fn new(data: Vec<u8>) -> Self {
            let metadata = SourceMetadata {
                display_name: "._probe".to_string(),
                backend_kind: BackendKind::FsFile,
                origin_path: None,
                size: data.len() as u64,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            };
            Self(data, metadata)
        }
    }

    impl DataSource for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = offset.min(self.0.len() as u64) as usize;
            let n = buf.len().min(self.0.len() - start);
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }

        fn metadata(&self) -> &SourceMetadata {
            &self.1
        }
    }

    use super::sample_bytes as build;

    #[test]
    fn bytes_without_the_magic_are_not_appledouble() {
        let source = Arc::new(Bytes::new(b"not an appledouble file at all".to_vec()));
        assert!(open(source).unwrap().is_none());
    }

    #[test]
    fn a_truncated_header_is_not_appledouble_not_a_panic() {
        let source = Arc::new(Bytes::new(vec![0x00, 0x05, 0x16, 0x07]));
        assert!(open(source).unwrap().is_none());
    }

    #[test]
    fn a_data_fork_only_entry_exposes_nothing() {
        // AppleDouble's own data-fork entry (id 1) is meaningless here -- the
        // real data fork is the companion file, not this one.
        let bytes = build(&[(1, b"ignored data fork bytes")]);
        let source = Arc::new(Bytes::new(bytes));
        assert!(open(source).unwrap().is_none());
    }

    #[test]
    fn finder_info_is_exposed_as_a_plain_element() {
        let finfo = [0x42u8; 32];
        let bytes = build(&[(9, &finfo)]);
        let source: Arc<dyn DataSource> = Arc::new(Bytes::new(bytes));
        let fs = open(Arc::clone(&source)).unwrap().unwrap();
        let listing = fs.read_dir("/").unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].name, "Finder info");
        assert!(listing[0].children.is_none());
        let opened = fs.open_entry("/Finder info", None).unwrap();
        assert_eq!(opened.read_range(0..32).unwrap(), finfo);
    }

    #[test]
    fn resource_fork_is_exposed_as_a_nested_container() {
        let rsrc = super::super::resource_fork::tests::sample();
        let bytes = build(&[(2, &rsrc)]);
        let source: Arc<dyn DataSource> = Arc::new(Bytes::new(bytes));
        let fs = open(Arc::clone(&source)).unwrap().unwrap();
        let listing = fs.read_dir("/").unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].name, "Resource fork");
        assert!(listing[0].children.is_some());
        let container = fs.open_container(&listing[0].address).unwrap();
        assert!(
            container.is_some(),
            "a real resource fork must be enterable"
        );
    }

    #[test]
    fn both_finder_info_and_resource_fork_are_listed() {
        let bytes = build(&[
            (9, &[0u8; 32]),
            (2, &super::super::resource_fork::tests::sample()),
        ]);
        let source: Arc<dyn DataSource> = Arc::new(Bytes::new(bytes));
        let fs = open(source).unwrap().unwrap();
        let mut names: Vec<_> = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        assert_eq!(names, vec!["Finder info", "Resource fork"]);
    }

    #[test]
    fn an_absurd_entry_count_does_not_blow_up_the_table_read() {
        // A crafted header claiming far more entries than the file could
        // possibly hold: `read_range` clamps to the source's real length, so
        // this must come back empty, never panic or over-allocate.
        let mut bytes = Vec::new();
        bytes.extend(MAGIC.to_be_bytes());
        bytes.extend(VERSION_2.to_be_bytes());
        bytes.extend([0u8; 16]);
        bytes.extend(u16::MAX.to_be_bytes());
        let source = Arc::new(Bytes::new(bytes));
        assert!(open(source).unwrap().is_none());
    }

    #[test]
    fn looks_like_appledouble_matches_the_real_finder_convention() {
        assert!(looks_like_appledouble("._Document.doc"));
        assert!(!looks_like_appledouble("Document.doc"));
        assert!(!looks_like_appledouble("._"));
    }
}
