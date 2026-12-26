//! XAR archives -- macOS installer packages (`.pkg`, `.mpkg`), Safari
//! extensions, older software updates. Hand-written: a 28-byte header, a
//! zlib-compressed XML table of contents (parsed with `quick-xml`), then a
//! heap holding each file's data at the offset the TOC gives, encoded as
//! the TOC says: stored, zlib (`application/x-gzip`, which in XAR means a
//! zlib stream), bzip2, xz, LZMA. A package's `Payload` (a gzip/pbzx'd
//! CPIO) then opens as an archive of its own.

use std::io::{self, Read};
use std::sync::Arc;

use quick_xml::events::Event;

use super::{fs_err, ArchiveFs, Content, Item, SourceReader, StreamSource};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const MAGIC: &[u8] = b"xar!";
/// A TOC bigger than this (compressed or not) is not one.
const MAX_TOC: u64 = 256 * 1024 * 1024;
const MAX_ITEMS: usize = 1_000_000;
const MAX_DEPTH: usize = 256;

/// One `<file>` element as the TOC describes it.
#[derive(Default)]
struct Entry {
    name: String,
    kind: String,
    offset: Option<u64>,
    length: Option<u64>,
    size: Option<u64>,
    encoding: String,
    mode: Option<String>,
    uid: Option<String>,
    gid: Option<String>,
    user: Option<String>,
    group: Option<String>,
    mtime: Option<String>,
    atime: Option<String>,
    ctime: Option<String>,
    link: Option<String>,
    checksum: Option<(String, String)>,
}

/// `source` as a XAR archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let h = source.read_range(0..28).map_err(ForensicsError::Io)?;
    if h.get(0..4) != Some(MAGIC) || h.len() < 28 {
        return Ok(None);
    }
    let header = u16::from_be_bytes([h[4], h[5]]) as u64;
    let toc_len = u64::from_be_bytes(h[8..16].try_into().unwrap_or_default());
    let toc_size = u64::from_be_bytes(h[16..24].try_into().unwrap_or_default());
    if toc_len > MAX_TOC || toc_size > MAX_TOC {
        return Err(fs_err("XAR table of contents too large"));
    }
    let compressed = source
        .read_range(header..header + toc_len)
        .map_err(ForensicsError::Io)?;
    let mut toc = Vec::with_capacity(toc_size as usize);
    flate2::read::ZlibDecoder::new(&compressed[..])
        .take(MAX_TOC)
        .read_to_end(&mut toc)
        .map_err(|e| fs_err(format!("XAR table of contents: {e}")))?;
    let heap = header + toc_len;
    let entries = parse_toc(&toc)?;
    let items = entries
        .into_iter()
        .map(|(path, e)| item(&source, heap, path, e))
        .collect();
    Ok(Some(Box::new(ArchiveFs::new("xar", items))))
}

/// The TOC's `<file>` elements, nested ones with their full path.
fn parse_toc(toc: &[u8]) -> Result<Vec<(String, Entry)>, ForensicsError> {
    let mut reader = quick_xml::Reader::from_reader(toc);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    // Open <file> elements (their entry so far), and the element path.
    let mut files: Vec<Entry> = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|e| fs_err(format!("XAR table of contents: {e}")))?;
        match event {
            Event::Start(e) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if tag == "file" {
                    if files.len() >= MAX_DEPTH || out.len() >= MAX_ITEMS {
                        return Err(fs_err("XAR table of contents too deep or too large"));
                    }
                    files.push(Entry::default());
                }
                // Attributes the reader needs: `encoding style`, a
                // checksum's `style`.
                if let Some(f) = files.last_mut() {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == b"style" {
                            let v = String::from_utf8_lossy(&a.value).into_owned();
                            match tag.as_str() {
                                "encoding" => f.encoding = v,
                                "extracted-checksum" => f.checksum = Some((v, String::new())),
                                _ => {}
                            }
                        }
                    }
                }
                path.push(tag);
                text.clear();
            }
            Event::Empty(e) => {
                let tag = e.local_name();
                if tag.as_ref() == b"encoding" {
                    if let Some(f) = files.last_mut() {
                        for a in e.attributes().flatten() {
                            if a.key.local_name().as_ref() == b"style" {
                                f.encoding = String::from_utf8_lossy(&a.value).into_owned();
                            }
                        }
                    }
                }
            }
            Event::Text(t) => text.push_str(&t.decode().unwrap_or_default()),
            // `&amp;` and the like (a name holding `&`).
            Event::GeneralRef(r) => text.push_str(&crate::viewer::xml::resolve_ref(&r)),
            Event::CData(t) => text.push_str(&String::from_utf8_lossy(&t)),
            Event::End(_) => {
                let tag = path.pop().unwrap_or_default();
                let parent = path.last().map(String::as_str).unwrap_or("");
                if tag == "file" {
                    if let Some(f) = files.pop() {
                        let names: Vec<&str> = files.iter().map(|p| p.name.as_str()).collect();
                        let full = names
                            .into_iter()
                            .chain(std::iter::once(f.name.as_str()))
                            .collect::<Vec<_>>()
                            .join("/");
                        out.push((full, f));
                    }
                } else if let Some(f) = files.last_mut() {
                    let v = text.trim().to_string();
                    match (parent, tag.as_str()) {
                        ("file", "name") => f.name = v,
                        ("file", "type") => f.kind = v,
                        ("file", "mode") => f.mode = Some(v),
                        ("file", "uid") => f.uid = Some(v),
                        ("file", "gid") => f.gid = Some(v),
                        ("file", "user") => f.user = Some(v),
                        ("file", "group") => f.group = Some(v),
                        ("file", "mtime") => f.mtime = Some(v),
                        ("file", "atime") => f.atime = Some(v),
                        ("file", "ctime") => f.ctime = Some(v),
                        ("file", "link") => f.link = Some(v),
                        ("data", "offset") => f.offset = v.parse().ok(),
                        ("data", "length") => f.length = v.parse().ok(),
                        ("data", "size") => f.size = v.parse().ok(),
                        ("data", "extracted-checksum") => {
                            if let Some((_, value)) = &mut f.checksum {
                                *value = v;
                            }
                        }
                        _ => {}
                    }
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// An ISO 8601 TOC time (`2010-05-13T12:34:56Z`) as the naive UTC string.
fn toc_time(v: &Option<String>) -> Option<String> {
    crate::dates::secs_of(v.as_deref()?).and_then(crate::dates::text)
}

fn item(source: &Arc<dyn DataSource>, heap: u64, path: String, e: Entry) -> Item {
    let is_dir = e.kind == "directory";
    let mut attributes = Vec::new();
    let mut metadata = Vec::new();
    for (label, v) in [
        ("Permissions", &e.mode),
        ("Owner UID", &e.uid),
        ("Group GID", &e.gid),
        ("Owner", &e.user),
        ("Group", &e.group),
    ] {
        if let Some(v) = v {
            metadata.push(MetadataField::new(label, v.clone()));
        }
    }
    match e.kind.as_str() {
        "symlink" => {
            attributes.push("symlink");
            if let Some(l) = &e.link {
                metadata.push(MetadataField::new("Link target", l.clone()));
            }
        }
        "hardlink" => attributes.push("hard link"),
        _ => {}
    }
    if let Some((alg, v)) = &e.checksum {
        metadata.push(MetadataField::new(format!("Checksum ({alg})"), v.clone()));
    }
    let (size, stored) = (e.size.unwrap_or(0), e.length.unwrap_or(0));
    let content = match (e.offset, is_dir) {
        (_, true) => Content::Refused("a folder".into()),
        (None, false) => Content::Range(Arc::clone(source), 0, 0),
        (Some(off), false) => {
            let start = heap.saturating_add(off);
            let enc = e.encoding.to_ascii_lowercase();
            if enc.is_empty() || enc.ends_with("octet-stream") {
                Content::Range(Arc::clone(source), start, stored)
            } else {
                attributes.push("compressed");
                metadata.push(MetadataField::new("Encoding", e.encoding.clone()));
                let (source, name) = (Arc::clone(source), path.clone());
                Content::Lazy(Box::new(move || {
                    let (source, enc) = (Arc::clone(&source), enc.clone());
                    Ok(Box::new(StreamSource::new(
                        move || decoder(&enc, Arc::clone(&source), start, stored),
                        size,
                        name.clone(),
                    )))
                }))
            }
        }
    };
    Item {
        path,
        is_dir,
        size: if is_dir { 0 } else { size },
        stored_size: stored,
        created: toc_time(&e.ctime),
        modified: toc_time(&e.mtime),
        accessed: toc_time(&e.atime),
        time_basis: TimeBasis::Utc,
        attributes,
        metadata,
        content,
        raw: None,
    }
}

fn decoder(
    enc: &str,
    source: Arc<dyn DataSource>,
    start: u64,
    len: u64,
) -> io::Result<Box<dyn Read + Send>> {
    let input = io::BufReader::new(SourceReader {
        source,
        pos: start,
        end: start + len,
    });
    Ok(match enc {
        e if e.contains("gzip") || e.contains("zlib") => {
            Box::new(flate2::read::ZlibDecoder::new(input))
        }
        e if e.contains("bzip2") => Box::new(bzip2_rs::DecoderReader::new(input)),
        e if e.contains("xz") => Box::new(lzma_rust2::XzReader::new_mem_limit(
            input,
            true,
            1024 * 1024,
        )),
        e if e.contains("lzma") => Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(input, 1024 * 1024, None)
                .map_err(io::Error::other)?,
        ),
        _ => {
            return Err(io::Error::other(format!(
                "XAR encoding {enc} is not supported"
            )))
        }
    })
}

#[cfg(test)]
mod entity_tests {
    /// A name holding `&` is written `&amp;` in the TOC: kept whole.
    #[test]
    fn a_name_with_an_entity_keeps_it() {
        let toc = br#"<?xml version="1.0"?><xar><toc><file id="1"><name>a &amp; b.txt</name><type>file</type></file></toc></xar>"#;
        let files = super::parse_toc(toc).unwrap();
        assert_eq!(files[0].0, "a & b.txt");
    }
}
