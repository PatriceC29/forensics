//! The bodies a messenger's media are kept in inside a block file of
//! Chromium's cache (`data_2`, `data_3`: a response of up to 16 KiB is not a
//! file of its own, `blockfile_cache`). Shown as the block file's elements,
//! one per body the case's messages point at: plain (Discord), or decrypted
//! when read (a WhatsApp media, its 80-byte keys).
//!
//! Which bodies are the file's is the case's (`crypto::attachment_keys`,
//! entries with a [`Block`]): every cache has a `data_3`, so a body is this
//! file's only when the bytes at its place hash to its digest. Listed in the
//! order of their place, the same whether the treatment lists them (from the
//! case alone, [`listed_items`]) or the file is opened ([`items`]).
//!
//! The responses of a browser's own cache ("Navigateurs web",
//! [`attachment_keys::HTTP_CACHE`]) are listed the same way -- their
//! `Content-Encoding` undone -- in a file where no messenger's body is: a
//! file's elements are one population or the other (their ranks are their
//! addresses), and a messenger's cache is never a browser's.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::super::archive::{Content, Item};
use super::{element, field};
use crate::crypto::attachment_keys::{self, Block, Entry};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::messenger::whatsapp_desktop::media as whatsapp;

const ORIGIN: &str = "Chromium cache block file";

/// Whether `name` is a block file's (`data_<n>`).
fn is_block_file(name: &str) -> bool {
    name.strip_prefix("data_")
        .is_some_and(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The name an element is listed under: the application's, else its place.
fn shown_name(entry: &Entry, block: &Block) -> String {
    entry
        .title
        .as_deref()
        .map(|t| t.replace(['/', '\\'], "_"))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| format!("body-{}", block.start))
}

/// Whether `entry` is a response of a browser's own cache.
fn is_http(entry: &Entry) -> bool {
    entry.app == Some(attachment_keys::HTTP_CACHE)
}

/// The names of `entries`' bodies, in order, a second one of a name marked
/// ` (2)` (the tree keeps one element a name).
fn unique_names<'a>(entries: impl Iterator<Item = &'a Entry>) -> Vec<String> {
    let mut seen = std::collections::HashMap::<String, usize>::new();
    entries
        .map(|e| {
            let name = e
                .block
                .as_ref()
                .map_or_else(String::new, |b| shown_name(e, b));
            let n = seen.entry(name.to_lowercase()).or_insert(0);
            *n += 1;
            if *n == 1 {
                return name;
            }
            match name.rsplit_once('.') {
                Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
                _ => format!("{name} ({n})"),
            }
        })
        .collect()
}

/// The bytes of `entry`'s body in `source`, when they are its (the digest).
fn own_bytes(source: &dyn DataSource, block: &Block) -> Option<Vec<u8>> {
    // A body takes four blocks of 4 KiB at most: never a large read.
    if block.len > 16 * 1024 {
        return None;
    }
    let bytes = source
        .read_range(block.start..block.start.checked_add(block.len)?)
        .ok()?;
    (bytes.len() as u64 == block.len && Sha256::digest(&bytes)[..] == block.digest).then_some(bytes)
}

/// The plain media of a body: itself, decoded (a response of a browser's
/// cache), or decrypted with its keys.
fn plain(entry: &Entry, bytes: Vec<u8>) -> Option<Vec<u8>> {
    match entry.key.len() {
        0 if entry.encoding.is_some() => {
            crate::http_cache::decoded_body(bytes, entry.encoding.as_deref(), 64 << 20)
        }
        0 => Some(bytes),
        whatsapp::KEYS_LEN => whatsapp::decrypt(&bytes, &entry.key),
        _ => None,
    }
}

/// The bodies inside `source`, if `name` is a block file the case's messages
/// point into and some are its own.
pub(super) fn items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name.filter(|n| is_block_file(n))?;
    // This file's own bodies, by population: a messenger's, else a browser's.
    let own: Vec<(String, Entry, Vec<u8>)> = attachment_keys::in_block_file(name)
        .into_iter()
        .filter_map(|(n, entry)| {
            let bytes = own_bytes(source.as_ref(), entry.block.as_ref()?)?;
            Some((n, entry, bytes))
        })
        .collect();
    let messengers = own.iter().any(|(_, e, _)| !is_http(e));
    let own: Vec<(String, Entry, Vec<u8>)> = own
        .into_iter()
        .filter(|(_, e, _)| is_http(e) != messengers)
        .collect();
    let names = unique_names(own.iter().map(|(_, e, _)| e));
    let items: Vec<Item> = own
        .into_iter()
        .zip(names)
        .filter_map(|((_, entry, bytes), shown)| {
            entry.block.as_ref()?;
            let content = match plain(&entry, bytes) {
                Some(p) => {
                    let label = shown.clone();
                    Content::Lazy(Box::new(move || {
                        Ok(Box::new(BytesSource::named(p.clone(), label.clone()))
                            as Box<dyn DataSource>)
                    }))
                }
                None if is_http(&entry) => Content::Refused(format!(
                    "compressed with {}: not decoded",
                    entry.encoding.as_deref().unwrap_or("?")
                )),
                None => Content::Refused("the key does not open this body".into()),
            };
            Some(element(
                shown,
                entry.size,
                content,
                vec![field("Embedded in", ORIGIN)],
            ))
        })
        .collect();
    (!items.is_empty()).then_some(items)
}

/// The elements as the file table lists them under the block file, from the
/// case's entries of this file alone (read through the container, [`items`]),
/// in the same order.
pub fn listed_items(entries: &[(String, Entry)]) -> Vec<Item> {
    let mut sorted: Vec<&(String, Entry)> =
        entries.iter().filter(|(_, e)| e.block.is_some()).collect();
    sorted.sort_by_key(|(n, e)| (e.block.as_ref().map(|b| b.start), n.clone()));
    let names = unique_names(sorted.iter().map(|(_, e)| e));
    sorted
        .into_iter()
        .zip(names)
        .filter_map(|((_, entry), shown)| {
            entry.block.as_ref()?;
            Some(element(
                shown,
                entry.size,
                Content::Refused("read through its block file".into()),
                vec![field("Embedded in", ORIGIN)],
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::attachment_keys::{block_name, set_all, test_lock, HTTP_CACHE};

    fn entry(
        bytes: &[u8],
        start: u64,
        title: &str,
        app: Option<&'static str>,
        encoding: Option<&str>,
    ) -> (String, Entry) {
        let block = Block {
            start,
            len: bytes.len() as u64,
            digest: Sha256::digest(bytes).into(),
        };
        (
            block_name("data_3", &block),
            Entry {
                key: Vec::new(),
                size: bytes.len() as u64,
                title: Some(title.into()),
                block: Some(block),
                app,
                encoding: encoding.map(String::from),
            },
        )
    }

    /// A browser's responses in a block file are its elements, named after
    /// their URL (a second name marked), decoded; listed from the case in the
    /// same order; a messenger's bodies in a file take it over.
    #[test]
    fn a_block_files_responses_are_its_elements() {
        use std::io::Write;
        let _lock = test_lock();
        let plain = b"\x89PNG first".to_vec();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"second, decoded").unwrap();
        let gz = gz.finish().unwrap();
        let mut file = vec![0u8; 8192];
        file.extend(&plain);
        file.resize(8192 + 4096, 0);
        file.extend(&gz);
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(file));
        let http = vec![
            entry(&plain, 8192, "a.png", Some(HTTP_CACHE), None),
            entry(&gz, 8192 + 4096, "a.png", Some(HTTP_CACHE), Some("gzip")),
            // Another cache's `data_3`: not this file's bytes.
            entry(b"elsewhere", 0, "x.js", Some(HTTP_CACHE), None),
        ];
        set_all(http.clone());
        let found = items(&source, Some("data_3")).unwrap();
        let names: Vec<&str> = found.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(names, ["a.png", "a (2).png"]);
        let listed: Vec<String> = listed_items(&http[..2])
            .into_iter()
            .map(|i| i.path)
            .collect();
        assert_eq!(listed, ["a.png", "a (2).png"]);
        let Content::Lazy(open) = &found[1].content else {
            panic!("the second body is read");
        };
        let decoded = open().unwrap();
        assert_eq!(
            decoded.read_range(0..decoded.len()).unwrap(),
            b"second, decoded"
        );
        // A messenger's body in the same file: the file is the messenger's.
        let mut all = http;
        all.push(entry(&plain, 8192, "media.png", None, None));
        set_all(all);
        let names: Vec<String> = items(&source, Some("data_3"))
            .unwrap()
            .into_iter()
            .map(|i| i.path)
            .collect();
        assert_eq!(names, ["media.png"]);
        crate::crypto::attachment_keys::clear();
    }
}
