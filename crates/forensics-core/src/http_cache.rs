//! What the browsers keep of the pages they fetched (their HTTP cache), the
//! parts the other cache readers leave out:
//!
//! - **Chromium**: a response's stream 0 (in `blockfile_cache` and
//!   `simple_cache` alike) is its `HttpResponseInfo`, a `Pickle`: a 32-bit
//!   payload size, 32-bit flags, the request's and the response's times
//!   (64-bit, Chromium's microseconds since 1601), then the headers as one
//!   string, the status line and each header ended by a 0 ([`chromium_response`]).
//! - **Firefox** (`cache2/entries/<SHA-1 of the key>`): the body, then the
//!   metadata, whose offset is the file's last four bytes (big-endian): a
//!   hash of the metadata and one 16-bit hash a 256 KiB chunk of the body,
//!   then version, fetch count, last fetched, last modified, frecency,
//!   expiration, key size (and, from version 2, flags), the key and a 0, then
//!   the elements, `name\0value\0` each -- `response-head` holds the status
//!   line and the headers ([`firefox_entry`]).
//!
//! Formats: Chromium's `net/http/http_response_info.cc`, Mozilla's
//! `netwerk/cache2/CacheFileMetadata.cpp` (described, not copied). The bytes
//! are untrusted: every size is checked against what was read.

use crate::datasource::DataSource;

/// A response as its headers describe it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// `HTTP/1.1 200 OK`.
    pub status_line: String,
    pub headers: Vec<(String, String)>,
}

impl Response {
    /// The status code of the status line.
    pub fn status(&self) -> Option<u16> {
        self.status_line.split_whitespace().nth(1)?.parse().ok()
    }

    /// The value of header `name` (the first one).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Headers as lines (`\0`, or `\r\n` for Firefox): the status line first.
fn parse_headers(text: &str, separator: &str) -> Option<Response> {
    let mut lines = text.split(separator).take(512);
    let status_line = lines.next()?.trim().to_string();
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let headers = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| {
            let (n, v) = l.split_once(':')?;
            Some((n.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    Some(Response {
        status_line,
        headers,
    })
}

/// Headers kept as text (`HTTP/1.1 200 OK\r\nContent-Type: ...\r\n`, as
/// Internet Explorer's WebCache keeps them in `ResponseHeaders`), wherever the
/// status line starts in `bytes`.
pub fn text_response(bytes: &[u8]) -> Option<Response> {
    let start = bytes.windows(5).position(|w| w == b"HTTP/")?;
    let text = String::from_utf8_lossy(&bytes[start..]);
    parse_headers(text.trim_end_matches('\0'), "\r\n")
}

/// A Chromium `HttpResponseInfo`: the response's headers and its request's
/// and response's times (Chromium's microseconds since 1601).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromiumResponse {
    pub response: Response,
    pub request_time: Option<i64>,
    pub response_time: Option<i64>,
}

/// Bytes of a stream 0 read at most.
pub const MAX_INFO: u64 = 256 << 10;

/// The response a Chromium cache entry's stream 0 describes; none when it is
/// not an `HttpResponseInfo` (Cache Storage's protobuf, the code cache's).
pub fn chromium_response(info: &[u8]) -> Option<ChromiumResponse> {
    let u32_at = |at: usize| Some(u32::from_le_bytes(info.get(at..at + 4)?.try_into().ok()?));
    let i64_at = |at: usize| Some(i64::from_le_bytes(info.get(at..at + 8)?.try_into().ok()?));
    let payload = usize::try_from(u32_at(0)?).ok()?;
    if payload.checked_add(4)? > info.len() {
        return None;
    }
    // The headers string: a 32-bit length, then the text with its 0s. Found by
    // its status line (versions add fields before it: extra flags, times).
    let start = info.windows(5).position(|w| w == b"HTTP/")?;
    let len = usize::try_from(u32_at(start.checked_sub(4)?)?).ok()?;
    let text = info.get(start..start.checked_add(len)?)?;
    let response = parse_headers(&String::from_utf8_lossy(text), "\0")?;
    // The two times after the flags (one word more with extra flags): a
    // plausible time is after 1990 and before 2200.
    let time =
        |t: Option<i64>| t.filter(|t| (12_000_000_000_000_000..19_000_000_000_000_000).contains(t));
    let (request_time, response_time) = match (time(i64_at(8)), time(i64_at(16))) {
        (Some(a), Some(b)) => (Some(a), Some(b)),
        _ => (time(i64_at(12)), time(i64_at(20))),
    };
    Some(ChromiumResponse {
        response,
        request_time,
        response_time,
    })
}

/// A Firefox `cache2` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirefoxEntry {
    /// The key: `a,:https://...`, with tags before the URL.
    pub key: String,
    /// The body: the file's first `body_len` bytes.
    pub body_len: u64,
    pub fetch_count: u32,
    /// Unix seconds.
    pub last_fetched: u32,
    pub last_modified: u32,
    pub expiration: u32,
    pub response: Option<Response>,
    /// `request-method`, `net-response-time-onstart`... as stored.
    pub elements: Vec<(String, String)>,
}

impl FirefoxEntry {
    /// The URL of the key: what follows its tags (`a,`, `O^partitionKey=...,`,
    /// and with isolation the first party `:https://site,`) -- after the last
    /// `,:`, else after the first `:`.
    pub fn url(&self) -> &str {
        if let Some(at) = self.key.rfind(",:") {
            return &self.key[at + 2..];
        }
        self.key.split_once(':').map_or(&self.key, |(_, u)| u)
    }
}

/// Bytes of a `cache2` entry's metadata read at most.
const MAX_METADATA: u64 = 1 << 20;
const CHUNK: u64 = 256 << 10;

/// The entry a `cache2` file holds; none when its end is not metadata.
pub fn firefox_entry(src: &dyn DataSource) -> Option<FirefoxEntry> {
    let len = src.len();
    if len < 4 {
        return None;
    }
    let tail = src.read_range(len - 4..len).ok()?;
    let offset = u64::from(u32::from_be_bytes(tail.try_into().ok()?));
    if offset >= len - 4 || len - 4 - offset > MAX_METADATA {
        return None;
    }
    let meta = src.read_range(offset..len - 4).ok()?;
    let chunks = offset.div_ceil(CHUNK);
    let mut at = usize::try_from(4 + 2 * chunks).ok()?;
    let word = |at: &mut usize| -> Option<u32> {
        let w = u32::from_be_bytes(meta.get(*at..*at + 4)?.try_into().ok()?);
        *at += 4;
        Some(w)
    };
    let version = word(&mut at)?;
    if version == 0 || version > 16 {
        return None;
    }
    let fetch_count = word(&mut at)?;
    let last_fetched = word(&mut at)?;
    let last_modified = word(&mut at)?;
    let _frecency = word(&mut at)?;
    let expiration = word(&mut at)?;
    let key_size = usize::try_from(word(&mut at)?).ok()?;
    if version >= 2 {
        word(&mut at)?;
    }
    let key = meta.get(at..at.checked_add(key_size)?)?;
    if meta.get(at + key_size) != Some(&0) || key.contains(&0) {
        return None;
    }
    at += key_size + 1;
    let mut elements = Vec::new();
    let mut parts = meta.get(at..)?.split(|&b| b == 0);
    while let (Some(n), Some(v)) = (parts.next(), parts.next()) {
        if n.is_empty() || elements.len() >= 256 {
            break;
        }
        elements.push((
            String::from_utf8_lossy(n).into_owned(),
            String::from_utf8_lossy(v).into_owned(),
        ));
    }
    let response = elements
        .iter()
        .find(|(n, _)| n == "response-head")
        .and_then(|(_, v)| parse_headers(v, "\r\n"));
    Some(FirefoxEntry {
        key: String::from_utf8_lossy(key).into_owned(),
        body_len: offset,
        fetch_count,
        last_fetched,
        last_modified,
        expiration,
        response,
        elements,
    })
}

/// A body as the page received it, its `Content-Encoding` undone (gzip,
/// deflate, Brotli, zstd; at most `max` bytes): none for an encoding this does
/// not decode.
///
/// `dcb` and `dcz` (compressed against a shared dictionary): Chromium decodes
/// them before its cache keeps the body (the header stays) -- a body that does
/// not start with their signature (`FF 44 43 42`; `5E 2A 4D 18`, a skippable
/// zstd frame) is plain already. One that does would need its dictionary.
pub fn decoded_body(body: Vec<u8>, encoding: Option<&str>, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    // An empty body (a redirect, a 204, a cut response): nothing to decode.
    if body.is_empty() {
        return Some(body);
    }
    let encoding = encoding.unwrap_or("").trim().to_ascii_lowercase();
    let mut out = Vec::new();
    match encoding.as_str() {
        "" | "identity" | "none" => return Some(body),
        "gzip" | "x-gzip" => {
            flate2::read::MultiGzDecoder::new(&body[..])
                .take(max)
                .read_to_end(&mut out)
                .ok()?;
        }
        "deflate" => {
            // Most servers send zlib; some raw deflate.
            if flate2::read::ZlibDecoder::new(&body[..])
                .take(max)
                .read_to_end(&mut out)
                .is_err()
            {
                out.clear();
                flate2::read::DeflateDecoder::new(&body[..])
                    .take(max)
                    .read_to_end(&mut out)
                    .ok()?;
            }
        }
        "dcb" if !body.starts_with(b"\xffDCB") => return Some(body),
        "dcz" if !body.starts_with(&[0x5e, 0x2a, 0x4d, 0x18]) => return Some(body),
        "br" => {
            brotli_decompressor::Decompressor::new(&body[..], 4096)
                .take(max)
                .read_to_end(&mut out)
                .ok()?;
        }
        "zstd" => {
            ruzstd::decoding::StreamingDecoder::new(&body[..])
                .ok()?
                .take(max)
                .read_to_end(&mut out)
                .ok()?;
        }
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests;
