//! `browsers.http_cache`, "Cache des pages": what the browser kept of the
//! pages and files it fetched, one row a response -- the URL, the status, the
//! type and encoding of the content, its size, when it was cached, where the
//! body is.
//!
//! - **Chromium, block files** (Windows: `<profile>/Cache/Cache_Data/data_1`
//!   with `data_0`..`data_3` and `f_<n>` beside it, [`crate::blockfile_cache`]):
//!   read by `data_1`, the entries' table; a response's headers (stream 0) are
//!   in a block file or a file of their own. An evicted or doomed entry is
//!   listed, its state saying so.
//! - **Chromium, simple cache** (macOS, Linux, Android: `<16 hex>_0` files in
//!   `Cache_Data` or `Cache`, [`crate::simple_cache`]): one entry a file.
//! - **Firefox** (`<profile>/cache2/entries/<SHA-1>`): one entry a file
//!   ([`crate::http_cache::firefox_entry`]).
//!
//! The headers are read by [`crate::http_cache`]. A body is the entry's
//! element when it can be (`filesystem::embedded::cached`).

use super::{put, small_row, webkit, Input, NewArtifact, Value, MAX_SMALL};
use crate::blockfile_cache::{self, Body};
use crate::http_cache::{self, Response};

const KIND: &str = "browsers.http_cache";

/// The URL of a Chromium key: the last word (after the isolation prefix
/// `1/0/_dk_<site> <site> `).
fn url_of(key: &str) -> &str {
    key.rsplit(' ').next().unwrap_or(key)
}

fn row(b: &str, p: &str, url: &str, response: Option<&Response>) -> NewArtifact {
    let mut r = small_row(KIND, b, p);
    r.title = Some(url.to_string());
    put(&mut r, "url", Some(url.to_string()));
    if let Some(resp) = response {
        put(&mut r, "status", resp.status().map(|s| s.to_string()));
        put(
            &mut r,
            "content_type",
            resp.header("content-type").map(String::from),
        );
        put(
            &mut r,
            "content_encoding",
            resp.header("content-encoding").map(String::from),
        );
    }
    r
}

fn time(us: Option<i64>) -> Option<String> {
    webkit(Some(&Value::Int(us?)))
}

fn unix(secs: u32) -> Option<String> {
    crate::util::unix_seconds_text(i64::from(secs))
}

/// Chromium's block-file cache, by its `data_1`.
pub(super) fn chromium_blocks(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let dir = input.path.rsplit_once('/').map_or("", |(d, _)| d);
    let mut rows = Vec::new();
    // The block files, opened once each.
    type Opened = Option<std::sync::Arc<dyn crate::datasource::DataSource>>;
    let mut block_files = std::collections::HashMap::<u32, Opened>::new();
    let mut block_file = |f: u32| -> Opened {
        block_files
            .entry(f)
            .or_insert_with(|| (input.sibling)(&format!("data_{f}")))
            .clone()
    };
    for e in blockfile_cache::entries(input.source.as_ref()) {
        // The headers: a file of their own, or bytes of a block file.
        let size = e.headers_size.min(http_cache::MAX_INFO);
        let info = match e.headers {
            Body::External(n) => (input.sibling)(&format!("f_{n:06x}"))
                .and_then(|s| s.read_range(0..size.min(s.len())).ok()),
            Body::Blocks(addr) => blockfile_cache::block_range(addr, size)
                .and_then(|(f, range)| block_file(f).and_then(|s| s.read_range(range).ok())),
            Body::None => None,
        };
        let parsed = info.as_deref().and_then(http_cache::chromium_response);
        let url = url_of(&e.key);
        let mut r = row(b, p, url, parsed.as_ref().map(|c| &c.response));
        put(&mut r, "size", Some(e.body_size.to_string()));
        put(&mut r, "date_added", time(Some(e.created)));
        put(
            &mut r,
            "response_time",
            time(parsed.as_ref().and_then(|c| c.response_time)),
        );
        put(
            &mut r,
            "state",
            Some(
                match e.state {
                    0 => "in use",
                    1 => "evicted",
                    _ => "doomed",
                }
                .into(),
            ),
        );
        let body = match e.body {
            Body::External(n) => Some(format!("{dir}/f_{n:06x}")),
            Body::Blocks(addr) => {
                blockfile_cache::block_range(addr, e.body_size).map(|(f, range)| {
                    // The body's SHA-256: what tells it in a `data_<n>` (every cache
                    // has one) when it is listed as the block file's element.
                    let digest = block_file(f)
                        .and_then(|s| s.read_range(range.clone()).ok())
                        .filter(|b| b.len() as u64 == e.body_size)
                        .map(|b| {
                            use sha2::Digest;
                            sha2::Sha256::digest(&b)
                                .iter()
                                .map(|c| format!("{c:02x}"))
                                .collect::<String>()
                        });
                    put(&mut r, "body_sha256", digest);
                    format!("{dir}/data_{f} @ {}", range.start)
                })
            }
            Body::None => None,
        };
        put(&mut r, "body_file", body);
        r.occurred = r
            .data
            .get("date_added")
            .and_then(|v| v.as_str())
            .map(String::from);
        rows.push(r);
        if rows.len() >= MAX_SMALL {
            break;
        }
    }
    Ok(rows)
}

/// An entry of Chromium's simple cache (`<16 hex>_0`) that is an HTTP response.
pub(super) fn chromium_simple(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(entry) = crate::simple_cache::parse(input.source.as_ref()) else {
        return Ok(Vec::new());
    };
    let size = (entry.headers.end - entry.headers.start).min(http_cache::MAX_INFO);
    let Some(parsed) = input
        .source
        .read_range(entry.headers.start..entry.headers.start + size)
        .ok()
        .and_then(|i| http_cache::chromium_response(&i))
    else {
        return Ok(Vec::new());
    };
    let mut r = row(b, p, url_of(&entry.key), Some(&parsed.response));
    put(
        &mut r,
        "size",
        Some((entry.body.end - entry.body.start).to_string()),
    );
    put(&mut r, "response_time", time(parsed.response_time));
    put(&mut r, "date_added", time(parsed.request_time));
    r.occurred = r
        .data
        .get("response_time")
        .or_else(|| r.data.get("date_added"))
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(vec![r])
}

/// A Firefox `cache2` entry.
pub(super) fn firefox(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(e) = http_cache::firefox_entry(input.source.as_ref()) else {
        return Ok(Vec::new());
    };
    let mut r = row(b, p, e.url(), e.response.as_ref());
    put(&mut r, "size", Some(e.body_len.to_string()));
    put(&mut r, "last_fetched", unix(e.last_fetched));
    put(&mut r, "last_modified", unix(e.last_modified));
    put(&mut r, "fetch_count", Some(e.fetch_count.to_string()));
    if e.expiration != u32::MAX {
        put(&mut r, "date_expires", unix(e.expiration));
    }
    r.occurred = r
        .data
        .get("last_fetched")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(vec![r])
}

#[cfg(test)]
mod tests {
    use super::url_of;

    /// `FORENSICS_WINDOWS_E01` + `FORENSICS_CACHE` (a `Cache_Data` folder of the
    /// volume): its `data_1` read, the bodies kept in its block files published
    /// as the case would, and `data_2`/`data_3` opened as the embedded reader
    /// opens them -- how many elements, how many readable, by extension. A
    /// BitLocker volume whose protection is suspended is opened too.
    #[test]
    #[ignore]
    fn real_block_file_bodies() {
        use crate::crypto::attachment_keys::{block_name, Block, Entry, HTTP_CACHE};
        use crate::crypto::{bitlocker::BitLockerProvider, DecryptionProvider, Secret};
        use crate::datasource::{
            ewf_image::EwfDataSource, partition_view::PartitionViewSource, DataSource,
        };
        use std::sync::Arc;
        let (Ok(path), Ok(dir)) = (
            std::env::var("FORENSICS_WINDOWS_E01"),
            std::env::var("FORENSICS_CACHE"),
        ) else {
            return;
        };
        let _lock = crate::crypto::attachment_keys::test_lock();
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        let registry = crate::filesystem::FileSystemRegistry::with_defaults();
        for p in parts {
            let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
                image.clone(),
                p.start,
                p.size,
                "p".into(),
            ));
            let fs = registry.mount(view.clone()).ok().flatten().or_else(|| {
                let unlocked = BitLockerProvider.unlock(view, &Secret::clear_key()).ok()?;
                registry.mount(unlocked).ok().flatten()
            });
            let Some(fs) = fs else { continue };
            let Ok(data_1) = fs.open_file(&format!("{dir}/data_1")) else {
                continue;
            };
            let sibling = |n: &str| {
                fs.open_file(&format!("{dir}/{n}"))
                    .ok()
                    .map(|s| Arc::from(s) as Arc<dyn DataSource>)
            };
            let input = super::Input {
                path: &format!("{dir}/data_1"),
                source: Arc::from(data_1),
                sibling: &sibling,
            };
            let rows = super::chromium_blocks(&input, "Chrome", "Default").unwrap();
            let mut table = Vec::new();
            for r in &rows {
                let t = |k: &str| {
                    r.data
                        .get(k)
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                let (Some((file_path, start)), hex) = (
                    t("body_file")
                        .rsplit_once(" @ ")
                        .map(|(a, b)| (a.to_string(), b.to_string())),
                    t("body_sha256"),
                ) else {
                    continue;
                };
                if hex.len() != 64 {
                    continue;
                }
                let mut digest = [0u8; 32];
                for i in 0..32 {
                    digest[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
                }
                let block = Block {
                    start: start.parse().unwrap(),
                    len: t("size").parse().unwrap(),
                    digest,
                };
                let file = file_path.rsplit('/').next().unwrap().to_string();
                let enc = Some(t("content_encoding")).filter(|e| !e.is_empty());
                table.push((
                    block_name(&file, &block),
                    Entry {
                        key: Vec::new(),
                        size: block.len,
                        title: Some("b".into()),
                        block: Some(block),
                        app: Some(HTTP_CACHE),
                        encoding: enc,
                    },
                ));
            }
            println!("{} rows, {} bodies in block files", rows.len(), table.len());
            crate::crypto::attachment_keys::set_all(table);
            for name in ["data_2", "data_3"] {
                let src: Arc<dyn DataSource> =
                    Arc::from(fs.open_file(&format!("{dir}/{name}")).unwrap());
                let Ok(Some(inner)) = crate::filesystem::embedded::open(src, Some(name)) else {
                    println!("{name}: no elements");
                    continue;
                };
                let (mut n, mut readable) = (0, 0);
                let mut kinds = std::collections::BTreeMap::<String, usize>::new();
                for e in inner.read_dir("/").unwrap_or_default() {
                    n += 1;
                    if let Ok(f) = inner.open_file(&format!("/{}", e.name)) {
                        readable += 1;
                        let head = f.read_range(0..f.len().min(8)).unwrap_or_default();
                        let k = if head.starts_with(b"\x89PNG") {
                            "png"
                        } else if head.starts_with(&[0xff, 0xd8]) {
                            "jpeg"
                        } else if head.starts_with(b"GIF8") {
                            "gif"
                        } else if head.starts_with(b"RIFF") {
                            "webp"
                        } else {
                            "other"
                        };
                        *kinds.entry(k.into()).or_default() += 1;
                    }
                }
                println!("{name}: {n} elements, {readable} readable, {kinds:?}");
            }
            crate::crypto::attachment_keys::clear();
        }
    }

    #[test]
    fn the_url_is_the_last_word_of_the_key() {
        assert_eq!(
            url_of("1/0/_dk_https://a.example https://a.example https://cdn.example/x.png"),
            "https://cdn.example/x.png"
        );
        assert_eq!(url_of("https://a.example/"), "https://a.example/");
    }
}
