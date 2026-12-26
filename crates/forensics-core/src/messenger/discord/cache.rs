//! Chromium's "blockfile" HTTP cache (`data_0`..`data_N`, `f_<n>`), read only
//! as far as Discord's media need: which entry is an attachment of which
//! channel, and where its body is. Nothing is sized by an on-disk value
//! beyond what the file really holds: an entry's key is at most 4 096 bytes,
//! a header stream at most 64 KiB, and every read is clamped to its file.
//!
//! - an entry (`EntryStore`, 256 bytes in `data_1`): `state` (0 normal, 1
//!   evicted, 2 doomed), `key_len` and `key` (inline up to 160 bytes, going on
//!   in the blocks that follow the entry up to 928, else at `long_key`),
//!   `data_size[4]` and `data_addr[4]` -- stream 0 the response's headers,
//!   stream 1 its body;
//! - an address (32 bits): bit 31 set, bits 28-30 the kind (0 an external
//!   file `f_<hex>`, 2/3/4 a block of 256 / 1 024 / 4 096 bytes in
//!   `data_<file>`), and for a block the file (bits 16-23), the first block
//!   (bits 0-15) and how many contiguous ones (bits 24-25, plus one).
//!
//! A body is a standalone file when its address is external: `f_<hex>` holds
//! exactly that stream. A body in a block file is inside `data_N`.

use std::collections::HashMap;

/// An attachment of a channel the cache holds a response for.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Cached {
    pub channel: String,
    pub attachment: String,
    /// The file's name as the address gives it (`IMG_0001.png`).
    pub name: Option<String>,
    /// The body's size in bytes.
    pub size: u64,
    pub content_type: Option<String>,
    /// The external file (`f_<hex>`) holding the body, when it is one.
    pub file: Option<u32>,
    /// The body's address when it is in the block files instead.
    pub block: Option<u32>,
    /// The entry is live (not evicted or doomed).
    pub live: bool,
}

const HEADER: usize = 8192;
const MAX_KEY: usize = 4096;
const MAX_HEADERS: usize = 64 * 1024;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The external file number of an address, if it is one.
fn external(addr: u32) -> Option<u32> {
    (addr >> 31 == 1 && (addr >> 28) & 7 == 0).then_some(addr & 0x0FFF_FFFF)
}

/// `size` bytes at a block address, from the block files by number.
pub(super) fn block(files: &HashMap<u32, Vec<u8>>, addr: u32, size: usize) -> Option<&[u8]> {
    if addr >> 31 != 1 {
        return None;
    }
    let block_size = match (addr >> 28) & 7 {
        2 => 256,
        3 => 1024,
        4 => 4096,
        _ => return None,
    };
    let file = files.get(&((addr >> 16) & 0xFF))?;
    let start = HEADER.checked_add((addr & 0xFFFF) as usize * block_size)?;
    file.get(start..start.checked_add(size)?)
}

/// What `<key>` is, if it is an attachment: `(channel, attachment, name)` of
/// `.../attachments/<channel>/<attachment>/<name>?...`.
pub(super) fn attachment_of(key: &[u8]) -> Option<(String, String, Option<String>)> {
    let at = memchr::memmem::find(key, b"/attachments/")? + "/attachments/".len();
    let mut parts = key[at..].splitn(3, |b| *b == b'/');
    let (channel, attachment) = (parts.next()?, parts.next()?);
    let number = |p: &[u8]| !p.is_empty() && p.len() <= 20 && p.iter().all(u8::is_ascii_digit);
    let name = parts.next().map(|n| {
        let end = n.iter().position(|b| *b == b'?').unwrap_or(n.len());
        String::from_utf8_lossy(&n[..end]).into_owned()
    });
    (number(channel) && number(attachment)).then(|| {
        (
            String::from_utf8_lossy(channel).into_owned(),
            String::from_utf8_lossy(attachment).into_owned(),
            name.filter(|n| !n.is_empty()),
        )
    })
}

/// The `Content-Type` of a response's header stream.
fn content_type(headers: &[u8]) -> Option<String> {
    let lower = headers.to_ascii_lowercase();
    let at = memchr::memmem::find(&lower, b"content-type:")? + "content-type:".len();
    let end = lower[at..]
        .iter()
        .position(|b| *b == 0 || *b == b'\r' || *b == b'\n')?;
    let v = String::from_utf8_lossy(&headers[at..at + end]);
    let v = v.split(';').next()?.trim();
    (!v.is_empty() && v.len() < 100).then(|| v.to_string())
}

/// The attachments' entries of the cache whose block files are `files` (by
/// number: `data_1` holds the entries).
pub(super) fn attachments(files: &HashMap<u32, Vec<u8>>) -> Vec<Cached> {
    let Some(entries) = files.get(&1) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut at = HEADER;
    while at + 256 <= entries.len() {
        let e = &entries[at..at + 256];
        at += 256;
        let (Some(state), Some(key_len)) = (i32_at(e, 20), i32_at(e, 32)) else {
            continue;
        };
        if !(0..=2).contains(&state) || !(1..=MAX_KEY as i32).contains(&key_len) {
            continue;
        }
        let key_len = key_len as usize;
        // A key past the entry's own 160 bytes goes on in the blocks that follow
        // the entry (an entry takes up to four), or -- an address in `long_key`
        // -- is stored apart.
        let key: Option<&[u8]> = if key_len <= 160 {
            e.get(96..96 + key_len)
        } else {
            match u32_at(e, 36).filter(|a| a >> 31 == 1) {
                Some(a) => block(files, a, key_len),
                None => entries.get(at - 256 + 96..at - 256 + 96 + key_len),
            }
        };
        let Some((channel, attachment, name)) = key.and_then(attachment_of) else {
            continue;
        };
        let (Some(size), Some(body), Some(head_size), Some(head)) =
            (i32_at(e, 44), u32_at(e, 60), i32_at(e, 40), u32_at(e, 56))
        else {
            continue;
        };
        if size <= 0 {
            continue;
        }
        let headers = usize::try_from(head_size)
            .ok()
            .filter(|n| *n > 0 && *n <= MAX_HEADERS)
            .and_then(|n| block(files, head, n));
        out.push(Cached {
            channel,
            attachment,
            name,
            size: size as u64,
            content_type: headers.and_then(content_type),
            file: external(body),
            block: (external(body).is_none() && body >> 31 == 1).then_some(body),
            live: state == 0,
        });
    }
    out
}

#[cfg(test)]
mod tests;
