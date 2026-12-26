//! Chromium's "simple" cache entries (`<16 hex digits>_0` files of a
//! `Cache_Data`, a `Service Worker/CacheStorage` or a `Code Cache` folder): one
//! file per cached response, laid out as
//!
//! ```text
//! header (24: magic, version, key length, key hash) | key | body (stream 1)
//!   | end record of the body (24) | response headers (stream 0)
//!   | [SHA-256 of the key (32)] | end record of the headers (24)
//! ```
//!
//! An end record is `magic (8) | flags (4) | CRC-32 (4) | stream size (4) |
//! padding (4)`. Format: Chromium's `net/disk_cache/simple/simple_entry_format.h`
//! (described, not copied).
//!
//! The bytes are untrusted: the sizes the records give are checked against the
//! file before they are believed.

use std::ops::Range;

use crate::datasource::DataSource;

const HEADER: u64 = 24;
const EOF_RECORD: u64 = 24;
const MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
const EOF_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
const FLAG_HAS_KEY_SHA256: u32 = 2;
const MAX_KEY: u64 = 64 << 10;

/// What an entry holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The key: the URL (with the isolation prefix `1/0/_dk_…` when it has one).
    pub key: String,
    /// Where the body is in the file.
    pub body: Range<u64>,
    /// Where the response's headers (stream 0) are: HTTP headers in the HTTP
    /// cache, the `CacheMetadata` protobuf in a Cache Storage entry.
    pub headers: Range<u64>,
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The entry in `src`, when it is a simple cache entry whose records agree.
pub fn parse(src: &dyn DataSource) -> Option<Entry> {
    let len = src.len();
    let head = src.read_range(0..HEADER.min(len)).ok()?;
    if u64_at(&head, 0)? != MAGIC {
        return None;
    }
    let key_len = u64::from(u32_at(&head, 12)?);
    if key_len == 0 || key_len > MAX_KEY || HEADER + key_len + 2 * EOF_RECORD > len {
        return None;
    }
    let key = src.read_range(HEADER..HEADER + key_len).ok()?;
    // The end record of the headers closes the file.
    let tail = src.read_range(len - EOF_RECORD..len).ok()?;
    if u64_at(&tail, 0)? != EOF_MAGIC {
        return None;
    }
    let headers = u64::from(u32_at(&tail, 16)?);
    let sha = if u32_at(&tail, 8)? & FLAG_HAS_KEY_SHA256 != 0 {
        32
    } else {
        0
    };
    // The end record of the body is before the headers.
    let eof_body = len
        .checked_sub(EOF_RECORD)?
        .checked_sub(sha)?
        .checked_sub(headers)?
        .checked_sub(EOF_RECORD)?;
    let record = src.read_range(eof_body..eof_body + EOF_RECORD).ok()?;
    if u64_at(&record, 0)? != EOF_MAGIC {
        return None;
    }
    // The size in this record is only kept for the headers' stream: the body
    // ends where its end record starts.
    u64_at(&record, 0).filter(|m| *m == EOF_MAGIC)?;
    let start = HEADER + key_len;
    let headers_at = eof_body + EOF_RECORD;
    (start <= eof_body).then(|| Entry {
        key: String::from_utf8_lossy(&key).into_owned(),
        body: start..eof_body,
        headers: headers_at..headers_at + headers,
    })
}

/// Whether `head` starts like an entry.
pub fn is_entry_head(head: &[u8]) -> bool {
    u64_at(head, 0) == Some(MAGIC)
}

/// The response a Cache Storage entry's stream 0 describes (the
/// `CacheMetadata` protobuf: the request, field 1; the response, field 2, its
/// status its field 1), as its fields; none for another cache's entry (the
/// HTTP cache keeps its headers there, the code cache a few numbers).
pub(crate) fn cache_storage_response(meta: &[u8]) -> Option<Vec<(u64, crate::protobuf::Wire<'_>)>> {
    use crate::protobuf::{bytes_of, int_of, wire};
    let fields = wire(meta)?;
    bytes_of(&fields, 1)?;
    let response = wire(bytes_of(&fields, 2)?)?;
    int_of(&response, 1)?;
    Some(response)
}

/// A response's header `name` (its `CacheMetadata` response's fields, field 4:
/// name 1, value 2).
pub(crate) fn cache_storage_header(
    response: &[(u64, crate::protobuf::Wire<'_>)],
    name: &str,
) -> Option<String> {
    use crate::protobuf::{bytes_of, wire, Wire};
    response.iter().find_map(|(f, v)| {
        let (4, Wire::Bytes(h)) = (f, v) else {
            return None;
        };
        let h = wire(h)?;
        let n = bytes_of(&h, 1)?;
        n.eq_ignore_ascii_case(name.as_bytes())
            .then(|| String::from_utf8_lossy(bytes_of(&h, 2).unwrap_or_default()).into_owned())
    })
}

/// The id of a WhatsApp media-cache entry (`…/lru-media-array-buffer-cache_<id>`,
/// the id percent-encoded base64 of a SHA-256) from its key.
pub fn whatsapp_media_id(key: &str) -> Option<String> {
    let encoded = key.rsplit_once("lru-media-array-buffer-cache_")?.1;
    let mut out = Vec::with_capacity(encoded.len());
    let b = encoded.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok().filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests;
