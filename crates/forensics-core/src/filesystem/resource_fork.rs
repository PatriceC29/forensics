//! A classic Mac OS **resource fork**, decoded (Inside Macintosh: More
//! Macintosh Toolbox, "Resource File Format"): a header, a data area of
//! length-prefixed resources and a map -- type list, per-type reference
//! lists, name list -- that says which is which. Each resource becomes an
//! element `TYPE #id name` of a container, so it opens, hashes and searches
//! like any file (`icns` icons, `STR ` strings, `vers`, `alis` aliases...).
//!
//! Works on any source, so the same code serves an HFS+ fork, an APFS one
//! and, later, an AppleDouble `._` file's resource entry. Everything here is
//! read from **untrusted** bytes: every offset is checked against the fork's
//! own size before use, every count is capped, nothing panics -- a fork that
//! doesn't hold together is just "not a resource fork" (`Ok(None)`).

use std::sync::Arc;

use super::container::{StaticContainer, StaticEntry};
use super::{FileSystem, RunFileSource};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// The header, and the fixed part of the map before its two list offsets.
const HEADER: u64 = 16;
const MAP_FIXED: usize = 28;
/// Caps on what an untrusted map may claim -- far above any real fork
/// (a big application's has a few thousand resources).
const MAX_MAP_BYTES: u64 = 16 << 20;
const MAX_RESOURCES: usize = 100_000;

/// The high half (0x80-0xFF) of Mac OS Roman, the encoding of type codes and
/// resource names (there is no such thing as a UTF-8 name in this format).
const MAC_ROMAN_HIGH: &str = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»… ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{F8FF}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";

pub(super) fn mac_roman(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                MAC_ROMAN_HIGH.chars().nth(b as usize - 0x80).unwrap_or('?')
            }
        })
        .collect()
}

/// One resource: where its bytes sit in the fork and what the map calls it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub kind: String,
    pub id: i16,
    pub name: Option<String>,
    /// `resSysHeap`... as their Resource Manager names.
    pub attributes: Vec<&'static str>,
    /// Offset of the resource's *data* (past its 4-byte length) in the fork.
    pub offset: u64,
    pub len: u64,
}

const ATTRIBUTE_NAMES: &[(u8, &str)] = &[
    (0x40, "system heap"),
    (0x20, "purgeable"),
    (0x10, "locked"),
    (0x08, "protected"),
    (0x04, "preload"),
    (0x02, "changed"),
    (0x01, "compressed"),
];

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The resources of the fork `source`, or `None` when it isn't a
/// well-formed resource fork (or holds none).
pub fn parse(source: &dyn DataSource) -> Option<Vec<Resource>> {
    let size = source.len();
    let header = source
        .read_range(0..HEADER)
        .ok()
        .filter(|h| h.len() == HEADER as usize)?;
    let data_off = u64::from(be32(&header, 0)?);
    let map_off = u64::from(be32(&header, 4)?);
    let data_len = u64::from(be32(&header, 8)?);
    let map_len = u64::from(be32(&header, 12)?);
    if map_len < MAP_FIXED as u64
        || map_len > MAX_MAP_BYTES
        || map_off < HEADER
        || data_off < HEADER
        || map_off.checked_add(map_len)? > size
        || data_off.checked_add(data_len)? > size
    {
        return None;
    }
    let map = source.read_range(map_off..map_off + map_len).ok()?;
    if map.len() as u64 != map_len {
        return None;
    }
    let type_list = usize::from(be16(&map, 24)?);
    let name_list = usize::from(be16(&map, 26)?);
    // 0xFFFF types-minus-one is how "no types" is written.
    let n_types = usize::from(be16(&map, type_list)?).wrapping_add(1) & 0xFFFF;

    let mut out = Vec::new();
    for t in 0..n_types {
        let entry = type_list + 2 + t * 8;
        let kind = mac_roman(map.get(entry..entry + 4)?);
        let count = usize::from(be16(&map, entry + 4)?) + 1;
        // Relative to the start of the type list, like the entry itself.
        let refs = type_list + usize::from(be16(&map, entry + 6)?);
        for r in 0..count {
            if out.len() >= MAX_RESOURCES {
                return None;
            }
            let at = refs + r * 12;
            let id = be16(&map, at)? as i16;
            let name_at = be16(&map, at + 2)?;
            let packed = be32(&map, at + 4)?;
            let (attrs, rel) = ((packed >> 24) as u8, u64::from(packed & 0x00FF_FFFF));
            let len_at = data_off.checked_add(rel)?;
            let prefix = source.read_range(len_at..len_at.checked_add(4)?).ok()?;
            let len = u64::from(be32(&prefix, 0)?);
            let offset = len_at + 4;
            if offset.checked_add(len)? > data_off + data_len {
                return None;
            }
            let name = (name_at != 0xFFFF)
                .then(|| {
                    let p = name_list + usize::from(name_at);
                    let n = usize::from(*map.get(p)?);
                    map.get(p + 1..p + 1 + n).map(mac_roman)
                })
                .flatten()
                .filter(|n| !n.is_empty());
            out.push(Resource {
                kind: kind.clone(),
                id,
                name,
                attributes: ATTRIBUTE_NAMES
                    .iter()
                    .filter(|&&(bit, _)| attrs & bit != 0)
                    .map(|&(_, n)| n)
                    .collect(),
                offset,
                len,
            });
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The display name of a resource -- `TYPE #id name`. A `/` in a name would
/// read as a path separator, so it is replaced.
fn element_name(r: &Resource) -> String {
    let mut s = format!("{} #{}", r.kind.trim_end(), r.id);
    if let Some(n) = &r.name {
        s.push(' ');
        s.push_str(&n.replace('/', "_"));
    }
    s
}

/// The fork as a container of its resources, or `None` if it isn't a
/// resource fork (the `open` of `ChildKind::Resources`).
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Some(resources) = parse(source.as_ref()) else {
        return Ok(None);
    };
    let entries = resources
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let name = element_name(r);
            let element: Arc<dyn DataSource> = Arc::new(RunFileSource::new(
                Arc::clone(&source),
                vec![(r.offset, r.len)],
                r.len,
                name.clone(),
                None,
                None,
                None,
            ));
            let mut attributes = vec!["resource"];
            attributes.extend(&r.attributes);
            StaticEntry {
                name,
                address: format!("res:{i}"),
                attributes,
                source: element,
                raw: Vec::new(),
                nested: None,
            }
        })
        .collect();
    Ok(Some(Box::new(StaticContainer::new(entries))))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::datasource::{BackendKind, SourceMetadata};

    struct Bytes(Vec<u8>, SourceMetadata);

    impl Bytes {
        fn new(b: Vec<u8>) -> Self {
            let meta = SourceMetadata {
                display_name: "fork".into(),
                backend_kind: BackendKind::FsFile,
                origin_path: None,
                size: b.len() as u64,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            };
            Self(b, meta)
        }
    }

    impl DataSource for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = (offset as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - start);
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
        fn metadata(&self) -> &SourceMetadata {
            &self.1
        }
    }

    /// A fork with `STR ` #128 ("Greeting", "hello") and `icns` #-16455 (no
    /// name, 3 bytes, locked): header, data area, map.
    pub(crate) fn sample() -> Vec<u8> {
        let mut data = Vec::new();
        let mut put = |bytes: &[u8]| {
            let at = data.len() as u32;
            data.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            data.extend_from_slice(bytes);
            at
        };
        let hello = put(b"hello");
        let icon = put(&[1, 2, 3]);

        let mut map = vec![0u8; 24];
        map.extend_from_slice(&28u16.to_be_bytes()); // type list right after the fixed part
        map.extend_from_slice(&0u16.to_be_bytes()); // name list offset, patched below
                                                    // Type list: 2 types (count - 1 = 1).
        let type_list = map.len();
        map.extend_from_slice(&1u16.to_be_bytes());
        let refs_at = 2 + 2 * 8; // after the count and both entries
        map.extend_from_slice(b"STR ");
        map.extend_from_slice(&0u16.to_be_bytes());
        map.extend_from_slice(&(refs_at as u16).to_be_bytes());
        map.extend_from_slice(b"icns");
        map.extend_from_slice(&0u16.to_be_bytes());
        map.extend_from_slice(&((refs_at + 12) as u16).to_be_bytes());
        // Reference lists.
        map.extend_from_slice(&128i16.to_be_bytes());
        map.extend_from_slice(&0u16.to_be_bytes()); // name at 0
        map.extend_from_slice(&hello.to_be_bytes()); // attrs 0
        map.extend_from_slice(&0u32.to_be_bytes());
        map.extend_from_slice(&(-16455i16).to_be_bytes());
        map.extend_from_slice(&0xFFFFu16.to_be_bytes()); // no name
        map.extend_from_slice(&(icon | 0x1000_0000).to_be_bytes()); // locked
        map.extend_from_slice(&0u32.to_be_bytes());
        // Name list: "Greeting" (Pascal).
        let names = map.len();
        map[26..28].copy_from_slice(&((names) as u16).to_be_bytes());
        map.push(8);
        map.extend_from_slice(b"Greeting");
        let _ = type_list;

        let mut fork = Vec::new();
        fork.extend_from_slice(&16u32.to_be_bytes());
        fork.extend_from_slice(&(16 + data.len() as u32).to_be_bytes());
        fork.extend_from_slice(&(data.len() as u32).to_be_bytes());
        fork.extend_from_slice(&(map.len() as u32).to_be_bytes());
        fork.extend_from_slice(&data);
        fork.extend_from_slice(&map);
        fork
    }

    #[test]
    fn a_resource_fork_is_decoded_into_its_resources() {
        let fork = Bytes::new(sample());
        let resources = parse(&fork).expect("a valid fork");
        assert_eq!(resources.len(), 2);
        assert_eq!(
            (
                resources[0].kind.as_str(),
                resources[0].id,
                resources[0].name.as_deref()
            ),
            ("STR ", 128, Some("Greeting"))
        );
        assert_eq!(resources[0].len, 5);
        assert_eq!(
            (resources[1].kind.as_str(), resources[1].id),
            ("icns", -16455)
        );
        assert_eq!(resources[1].name, None);
        assert_eq!(resources[1].attributes, ["locked"]);
        assert_eq!(element_name(&resources[0]), "STR #128 Greeting");
        assert_eq!(element_name(&resources[1]), "icns #-16455");
    }

    #[test]
    fn each_resource_opens_as_its_own_element() {
        let fs = open(Arc::new(Bytes::new(sample()))).unwrap().unwrap();
        let listing = fs.read_dir("/").unwrap();
        let names: Vec<_> = listing.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["STR #128 Greeting", "icns #-16455"]);
        assert_eq!(listing[1].logical_size, 3);
        let text = fs.open_file("/STR #128 Greeting").unwrap();
        assert_eq!(text.read_range(0..5).unwrap(), b"hello");
        let icon = fs.open_entry("/", Some(&listing[1].address)).unwrap();
        assert_eq!(icon.read_range(0..3).unwrap(), [1, 2, 3]);
    }

    #[test]
    fn mac_roman_names_decode() {
        assert_eq!(mac_roman(&[0x43, 0x61, 0x66, 0x8e]), "Café");
        assert_eq!(mac_roman(&[0xa9, 0xaa]), "©™");
    }

    /// Nothing an untrusted fork claims may panic or allocate without bound:
    /// truncations, a header pointing past the end, and arbitrary bytes are
    /// all simply "not a resource fork".
    #[test]
    fn a_malformed_fork_is_not_a_resource_fork() {
        let good = sample();
        for cut in 0..good.len() {
            let _ = parse(&Bytes::new(good[..cut].to_vec()));
        }
        assert!(parse(&Bytes::new(Vec::new())).is_none());
        let mut past = good.clone();
        past[4..8].copy_from_slice(&u32::MAX.to_be_bytes()); // map offset beyond the fork
        assert!(parse(&Bytes::new(past)).is_none());
        let mut huge = good.clone();
        huge[12..16].copy_from_slice(&u32::MAX.to_be_bytes()); // absurd map length
        assert!(parse(&Bytes::new(huge)).is_none());
        // Every single-byte corruption: still no panic.
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xff;
            let _ = parse(&Bytes::new(bad));
        }
        // Plain text is not one either.
        assert!(parse(&Bytes::new(
            b"just some text, definitely not a fork".to_vec()
        ))
        .is_none());
    }
}
