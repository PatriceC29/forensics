//! A response of Chromium's cache that a messenger's media points at, kept in
//! the clear in a "simple" cache entry ([`crate::simple_cache`]): WhatsApp
//! Desktop's media cache (`Service Worker/CacheStorage`, key
//! `lru-media-array-buffer-cache_<id>`) holds the decrypted file as the body
//! of the response. Shown as a container of one element, the body: the entry
//! is the file the examiner sees, its body is the media.
//!
//! Which entries are one is the case's (`crypto::attachment_keys`, an entry
//! with no key) -- and every response of a site's **Cache Storage** (a
//! service worker's, `Service Worker/CacheStorage/<origin>/<cache>/<16 hex>_0`):
//! its stream 0 is a `CacheMetadata` protobuf, its body the response as the
//! site received it, decoded ([`storage_items`]). No other cache entry
//! becomes a container (the HTTP cache's bodies may be compressed).

use std::sync::Arc;

use super::super::archive::{Content, Item};
use super::{element, field};
use crate::crypto::attachment_keys::{self, Entry};
use crate::datasource::partition_view::PartitionViewSource;
use crate::datasource::DataSource;
use crate::simple_cache;

const ORIGIN: &str = "Chromium cache entry";

/// An extension from the first bytes of a file (the application gives none).
fn extension(head: &[u8]) -> &'static str {
    if head.starts_with(&[0xff, 0xd8, 0xff]) {
        ".jpg"
    } else if head.starts_with(b"\x89PNG") {
        ".png"
    } else if head.get(4..8) == Some(b"ftyp") {
        ".mp4"
    } else if head.starts_with(b"%PDF") {
        ".pdf"
    } else if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        ".webp"
    } else if head.starts_with(b"OggS") {
        ".ogg"
    } else {
        ""
    }
}

/// The name the body is listed under: the application's, else the entry's
/// own name with the extension its content says.
fn shown_name(entry: &Entry, name: &str, head: &[u8]) -> String {
    entry
        .title
        .as_deref()
        .map(|t| t.replace(['/', '\\'], "_"))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}{}",
                name.strip_suffix("_0").unwrap_or(name),
                extension(head)
            )
        })
}

/// The body inside `source`, if `name` is an entry the case says holds a media.
pub(super) fn items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name?;
    let entry = attachment_keys::get(name).filter(|e| e.key.is_empty())?;
    let cached = simple_cache::parse(source.as_ref())?;
    let size = cached.body.end - cached.body.start;
    let head = source
        .read_range(cached.body.start..cached.body.start + size.min(16))
        .unwrap_or_default();
    let shown = shown_name(&entry, name, &head);
    let (src, label, range) = (Arc::clone(source), shown.clone(), cached.body);
    let content = Content::Lazy(Box::new(move || {
        Ok(Box::new(PartitionViewSource::new(
            src.clone(),
            range.start,
            range.end - range.start,
            label.clone(),
        )) as Box<dyn DataSource>)
    }));
    Some(vec![element(
        shown,
        size,
        content,
        vec![field("Embedded in", ORIGIN)],
    )])
}

/// The element as the file table lists it under its entry (read through the
/// container, [`items`]).
pub fn listed_items(name: &str, entry: &Entry) -> Vec<Item> {
    vec![element(
        shown_name(entry, name, &[]),
        entry.size,
        Content::Refused("read through its cache entry".into()),
        vec![field("Embedded in", ORIGIN)],
    )]
}

/// Whether the file `name` starting with `head` may be a response of a site's
/// Cache Storage (`<16 hex>_0`, a simple cache entry): [`storage_items`] tells.
pub fn storage_candidate(name: &str, head: &[u8]) -> bool {
    name.len() == 18
        && name.ends_with("_0")
        && name[..16].bytes().all(|c| c.is_ascii_hexdigit())
        && simple_cache::is_entry_head(head)
}

/// The name a response's body is listed under: the last part of its URL's
/// path, else the entry's own name, with the extension its content says when
/// it has none.
fn storage_name(url: &str, name: &str, head: &[u8], content_type: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path
        .rsplit('/')
        .next()
        .filter(|l| !l.is_empty() && !path.ends_with("//"))
        .map(|l| l.chars().take(120).collect::<String>())
        .unwrap_or_else(|| name.strip_suffix("_0").unwrap_or(name).to_string());
    // An extension of its own: a short word after the last dot.
    if last.rsplit_once('.').is_some_and(|(stem, x)| {
        !stem.is_empty()
            && (1..=5).contains(&x.len())
            && x.bytes().all(|c| c.is_ascii_alphanumeric())
    }) {
        return last;
    }
    let ext = match extension(head) {
        "" => type_extension(content_type),
        e => e,
    };
    format!("{last}{ext}")
}

/// An extension from a response's `Content-Type`.
fn type_extension(content_type: &str) -> &'static str {
    let t = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match t.as_str() {
        "text/html" => ".html",
        "text/css" => ".css",
        "text/plain" => ".txt",
        "application/json" | "application/manifest+json" => ".json",
        "text/javascript" | "application/javascript" | "application/x-javascript" => ".js",
        "image/svg+xml" => ".svg",
        "image/gif" => ".gif",
        "image/x-icon" | "image/vnd.microsoft.icon" => ".ico",
        "image/avif" => ".avif",
        "font/woff2" => ".woff2",
        "font/woff" => ".woff",
        "font/ttf" => ".ttf",
        "application/wasm" => ".wasm",
        "audio/mpeg" => ".mp3",
        "video/webm" | "audio/webm" => ".webm",
        "application/xml" | "text/xml" => ".xml",
        _ => "",
    }
}

/// Bytes of a compressed body decoded at most.
const MAX_DECODED: u64 = 512 << 20;

/// A response's body (`range` of `source`) as an element named by its URL:
/// read in place, or decoded when its `Content-Encoding` is gzip, deflate,
/// Brotli or zstd (`dcb`/`dcz`: plain already, unless signed as compressed --
/// `http_cache::decoded_body`).
#[allow(clippy::too_many_arguments)]
fn body_element(
    source: &Arc<dyn DataSource>,
    range: std::ops::Range<u64>,
    url: String,
    name: &str,
    content_type: &str,
    encoding: Option<&str>,
    origin: &str,
) -> Item {
    let encoding = encoding
        .map(str::trim)
        .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity"));
    let mut fields = vec![field("Embedded in", origin), field("URL", url.clone())];
    let (size, head, content) = match encoding {
        None => {
            let head = source
                .read_range(range.start..range.end.min(range.start + 16))
                .unwrap_or_default();
            let (src, label, r) = (Arc::clone(source), url.clone(), range.clone());
            let content = Content::Lazy(Box::new(move || {
                Ok(Box::new(PartitionViewSource::new(
                    src.clone(),
                    r.start,
                    r.end - r.start,
                    label.clone(),
                )) as Box<dyn DataSource>)
            }));
            (range.end - range.start, head, content)
        }
        Some(enc) => {
            fields.push(field("Content-Encoding", enc));
            let decoded = (range.end - range.start <= MAX_DECODED)
                .then(|| source.read_range(range.clone()).ok())
                .flatten()
                .and_then(|b| crate::http_cache::decoded_body(b, Some(enc), MAX_DECODED));
            match decoded {
                Some(plain) => {
                    let head = plain[..plain.len().min(16)].to_vec();
                    let size = plain.len() as u64;
                    let plain = Arc::new(plain);
                    let content = Content::Lazy(Box::new(move || {
                        Ok(Box::new(crate::datasource::memory::BytesSource::new(
                            plain.as_ref().clone(),
                        )) as Box<dyn DataSource>)
                    }));
                    (size, head, content)
                }
                None => (
                    range.end - range.start,
                    Vec::new(),
                    Content::Refused(format!("compressed with {enc}: not decoded")),
                ),
            }
        }
    };
    let shown = storage_name(&url, name, &head, content_type);
    element(shown, size, content, fields)
}

/// The body of a simple cache entry that is a response, an element named by
/// its URL: a Cache Storage response (its stream 0 a `CacheMetadata`
/// protobuf, the body decoded already) or an HTTP cache response (an
/// `HttpResponseInfo`: the body as received, decoded here when it can be).
pub(super) fn storage_items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name?;
    if name.len() != 18 || !name.ends_with("_0") {
        return None;
    }
    let cached = simple_cache::parse(source.as_ref())?;
    let size = (cached.headers.end - cached.headers.start).min(crate::http_cache::MAX_INFO);
    let meta = source
        .read_range(cached.headers.start..cached.headers.start + size)
        .ok()?;
    let url = cached
        .key
        .rsplit(' ')
        .next()
        .unwrap_or(&cached.key)
        .to_string();
    if let Some(response) = simple_cache::cache_storage_response(&meta) {
        let content_type =
            simple_cache::cache_storage_header(&response, "content-type").unwrap_or_default();
        return Some(vec![body_element(
            source,
            cached.body,
            url,
            name,
            &content_type,
            None,
            STORAGE_ORIGIN,
        )]);
    }
    let http = crate::http_cache::chromium_response(&meta)?.response;
    Some(vec![body_element(
        source,
        cached.body,
        url,
        name,
        http.header("content-type").unwrap_or(""),
        http.header("content-encoding"),
        HTTP_ORIGIN,
    )])
}

const HTTP_ORIGIN: &str = "HTTP cache response";

/// Whether `name` may be an entry of Firefox's HTTP cache (`cache2/entries/<SHA-1>`,
/// 40 hexadecimal digits): [`firefox_items`] tells, by the metadata at its end.
pub fn firefox_candidate(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The body of a Firefox `cache2` entry: the file's first bytes, before its
/// metadata.
pub(super) fn firefox_items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name.filter(|n| firefox_candidate(n))?;
    let entry = crate::http_cache::firefox_entry(source.as_ref())?;
    if entry.body_len == 0 {
        return None;
    }
    let response = entry.response.clone().unwrap_or_default();
    Some(vec![body_element(
        source,
        0..entry.body_len,
        entry.url().to_string(),
        name,
        response.header("content-type").unwrap_or(""),
        response.header("content-encoding"),
        HTTP_ORIGIN,
    )])
}

const STORAGE_ORIGIN: &str = "Cache Storage response";

/// Snappy's framing format, as Firefox writes a Cache Storage body
/// (`cache/morgue/<n>/<id>.final`).
const SNAPPY_STREAM: &[u8] = b"\xff\x06\x00\x00sNaPpY";

/// Whether `name` starting with `head` is a body of Firefox's Cache Storage.
pub fn morgue_candidate(name: &str, head: &[u8]) -> bool {
    name.ends_with(".final") && head.starts_with(SNAPPY_STREAM)
}

/// A body of Firefox's Cache Storage, decompressed (in memory, up to 512 MiB):
/// its one element.
pub(super) fn morgue_items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name.filter(|n| n.ends_with(".final"))?;
    // Read whole: a compressed body is no bigger than what it inflates to.
    let max = crate::indexeddb::structured_clone::MAX_INFLATED as u64;
    if source.len() > max {
        return None;
    }
    let bytes = source.read_range(0..source.len()).ok()?;
    if !bytes.starts_with(SNAPPY_STREAM) {
        return None;
    }
    let plain = crate::indexeddb::structured_clone::unsnappy(&bytes)?;
    let stem = name.trim_end_matches(".final").trim_matches(['{', '}']);
    let shown = format!("{stem}{}", extension(&plain));
    let size = plain.len() as u64;
    let plain = Arc::new(plain);
    let content = Content::Lazy(Box::new(move || {
        Ok(Box::new(crate::datasource::memory::BytesSource::new(
            plain.as_ref().clone(),
        )) as Box<dyn DataSource>)
    }));
    Some(vec![element(
        shown,
        size,
        content,
        vec![
            field("Embedded in", STORAGE_ORIGIN),
            field("Stored as", "Snappy"),
        ],
    )])
}
