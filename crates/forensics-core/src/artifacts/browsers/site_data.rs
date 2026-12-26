//! What sites keep in the browser besides `localStorage`
//! ([`super::local_storage`]):
//!
//! - `browsers.indexeddb`, a site's **IndexedDB** databases, one row a record
//!   (the site, the database, the object store, the key, the value as JSON):
//!   - **Chromium**: `<profile>/IndexedDB/<origin>.indexeddb.leveldb`, read by
//!     name from its `CURRENT` ([`crate::indexeddb`]); a record's files kept
//!     apart are in `<origin>.indexeddb.blob/<database>/<xx>/<number>` (named
//!     in the `blob_files` column: the volume has them as files);
//!   - **Firefox**: `<profile>/storage/default/<origin>/idb/<hash>.sqlite`
//!     (`object_data`, values in SpiderMonkey's structured clone, a big one in
//!     `<hash>.files/<id>`, a `Blob` there too).
//! - `browsers.cache_storage`, the **Cache Storage** of service workers (the
//!   responses a site's worker put aside to work offline), one row a response:
//!   - **Chromium**: `<profile>/Service Worker/CacheStorage/<origin hash>/<cache
//!     id>/<16 hex>_0`, one "simple cache" entry a response ([`crate::simple_cache`]:
//!     the URL its key, the body the entry's stream 1, the `CacheMetadata`
//!     protobuf its stream 0); the origin and the cache's name are in
//!     `<origin hash>/index.txt` (`CacheStorageIndex`). The body is the entry's
//!     element (`filesystem::embedded::cached`);
//!   - **Firefox**: `<profile>/storage/default/<origin>/cache/caches.sqlite`
//!     (`entries`, `response_headers`, `storage` for the caches' names); a body
//!     is `morgue/<n>/<id>.final` beside it, Snappy-framed.
//!
//! Formats: Chromium's `indexed_db_leveldb_coding.cc` and `cache_storage.proto`,
//! Mozilla's `dom/indexedDB/Key.cpp` and `dom/cache/DBSchema.cpp` (described, not
//! copied).

use super::{each_row, get, put, small_row, text, webkit, Input, NewArtifact, Value, MAX_SMALL};
use crate::indexeddb::{self, structured_clone};

const IDB: &str = "browsers.indexeddb";
const CACHE: &str = "browsers.cache_storage";
/// A value is kept up to this many characters, one holding files up to 16 MiB
/// (as `localStorage`'s).
const MAX_VALUE: usize = 256 * 1024;
const MAX_MEDIA_VALUE: usize = 16 << 20;
/// Bytes of a value file (`<hash>.files/<id>`) read at most.
const MAX_VALUE_FILE: u64 = 64 << 20;
/// Nesting of a value written as JSON.
const MAX_DEPTH: u32 = 64;

/// A JavaScript value as JSON: bytes as base64 (so that a picture they hold
/// is found, `filesystem::embedded::local_storage::media_in`), a date as text.
fn json(v: &indexeddb::Value, depth: u32) -> serde_json::Value {
    use base64::Engine;
    use indexeddb::Value as V;
    use serde_json::Value as J;
    if depth == 0 {
        return J::String("…".into());
    }
    match v {
        V::Undefined | V::Null => J::Null,
        V::Bool(b) => J::Bool(*b),
        V::Int(n) => J::from(*n),
        V::Double(d) if d.fract() == 0.0 && d.abs() < 9.0e15 => J::from(*d as i64),
        V::Double(d) => serde_json::Number::from_f64(*d).map_or(J::Null, J::Number),
        V::Date(ms) => J::String(
            (ms.is_finite() && ms.abs() < 9.0e15)
                .then(|| crate::util::unix_millis_text(*ms as i64))
                .flatten()
                .unwrap_or_else(|| ms.to_string()),
        ),
        V::String(s) => J::String(s.clone()),
        V::Bytes(b) => J::String(base64::engine::general_purpose::STANDARD.encode(b)),
        V::Array(items) => J::Array(items.iter().map(|i| json(i, depth - 1)).collect()),
        V::Object(entries) => J::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), json(v, depth - 1)))
                .collect(),
        ),
    }
}

/// A value as the row shows it: a string as it is, anything else as JSON.
fn value_text(v: &indexeddb::Value) -> String {
    match v {
        indexeddb::Value::String(s) => s.clone(),
        other => json(other, MAX_DEPTH).to_string(),
    }
}

fn capped(s: String, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => {
            let total = s.chars().count();
            format!("{}… ({total} characters)", &s[..at])
        }
        None => s,
    }
}

/// A record's row.
#[allow(clippy::too_many_arguments)]
fn idb_row(
    b: &str,
    p: &str,
    origin: &str,
    database: &str,
    store: &str,
    key: String,
    value: Option<String>,
    files: Vec<String>,
) -> NewArtifact {
    let mut r = small_row(IDB, b, p);
    r.title = Some(key.clone());
    put(&mut r, "origin", Some(origin.into()));
    put(&mut r, "database_name", Some(database.into()));
    put(&mut r, "object_store", Some(store.into()));
    put(&mut r, "key", Some(key));
    if let Some(value) = value {
        let media: Vec<&str> = crate::filesystem::embedded::local_storage::media_in(&value)
            .iter()
            .map(|f| f.ext)
            .collect();
        let max = if media.is_empty() {
            MAX_VALUE
        } else {
            put(&mut r, "media", Some(media.join(", ")));
            MAX_MEDIA_VALUE
        };
        put(&mut r, "value", Some(capped(value, max)));
    }
    put(&mut r, "blob_files", Some(files.join("\n")));
    r
}

/// `https_www.example.com_0` as `https://www.example.com` (the last `_` part
/// is the port, 0 the scheme's own).
pub(crate) fn chromium_origin(folder: &str) -> String {
    let Some((rest, port)) = folder.rsplit_once('_') else {
        return folder.to_string();
    };
    let Some((scheme, host)) = rest.split_once('_') else {
        return folder.to_string();
    };
    match port {
        "0" | "" => format!("{scheme}://{host}"),
        port => format!("{scheme}://{host}:{port}"),
    }
}

/// The folder `name` of `path` counted from its end (0 the file itself).
fn up(path: &str, n: usize) -> Option<&str> {
    path.rsplit('/').filter(|p| !p.is_empty()).nth(n)
}

/// The folder holding `path`.
fn dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Chromium's IndexedDB of a site, by its `CURRENT`.
pub(super) fn chromium_idb(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(records) = crate::leveldb::read_named(input.sibling) else {
        return Ok(Vec::new());
    };
    let folder = up(input.path, 1).unwrap_or("");
    let stem = folder.strip_suffix(".indexeddb.leveldb").unwrap_or(folder);
    let origin = chromium_origin(stem);
    let blobs = format!("{}/{stem}.indexeddb.blob", dir(dir(input.path)));
    let db = indexeddb::IndexedDb::new(records);
    let mut rows = Vec::new();
    for database in db.database_names() {
        for store in db.store_names(database) {
            for mut e in db.entries(database, store, MAX_SMALL - rows.len().min(MAX_SMALL)) {
                // A value too big for its record is in a blob of its own.
                if e.value.is_none() {
                    if let Some(f) = e.blobs.iter().find(|f| f.mime == indexeddb::WRAPPED_VALUE) {
                        e.value = (input.sibling)(&format!("{blobs}/{}", f.path))
                            .and_then(|s| s.read_range(0..s.len().min(MAX_VALUE_FILE)).ok())
                            .and_then(|b| indexeddb::wrapped_value(&b));
                    }
                }
                let files = e
                    .blobs
                    .iter()
                    .map(|f| {
                        let what = match (&f.name, f.size) {
                            (Some(name), _) => format!("{name}, {}", f.mime),
                            (None, Some(size)) => format!("{}, {size} bytes", f.mime),
                            (None, None) => f.mime.clone(),
                        };
                        format!("{blobs}/{} ({})", f.path, what.trim_start_matches(", "))
                    })
                    .collect();
                rows.push(idb_row(
                    b,
                    p,
                    &origin,
                    database,
                    store,
                    e.key,
                    e.value.as_ref().map(value_text),
                    files,
                ));
            }
        }
    }
    Ok(rows)
}

/// A key as Firefox encodes it (`Key::EncodeJSVal`): a type byte (0x10 a
/// number, 0x20 a date, 0x30 a string, 0x40 bytes, 0x50 an array -- an array's
/// first item adds its type to the array's byte), then the value, a string or
/// bytes ending with a 0. A number is its double's bits big-endian, the sign
/// bit set for a positive one, all bits flipped for a negative one, trailing
/// zero bytes left out.
pub(crate) fn firefox_key_text(b: &[u8]) -> Option<String> {
    let mut at = 0;
    let text = firefox_key_at(b, &mut at, 0, 0)?;
    Some(text)
}

fn firefox_key_at(b: &[u8], at: &mut usize, offset: u8, depth: u32) -> Option<String> {
    let kind = b.get(*at)?.checked_sub(offset)?;
    if kind >= 0x50 {
        // An array: its items until a 0 (the first item's type is in this byte).
        if depth > 16 {
            return None;
        }
        let mut items = Vec::new();
        let mut inner = offset.checked_add(0x50)?;
        if kind == 0x50 {
            *at += 1;
            inner = 0;
        }
        while *at < b.len() && b[*at] != 0 && items.len() < 4096 {
            items.push(firefox_key_at(b, at, inner, depth + 1)?);
            inner = 0;
        }
        *at += 1;
        return Some(format!("[{}]", items.join(", ")));
    }
    *at += 1;
    match kind {
        0x10 | 0x20 => {
            let mut word = [0u8; 8];
            let n = b.len().saturating_sub(*at).min(8);
            word[..n].copy_from_slice(&b[*at..*at + n]);
            *at += n;
            let bits = u64::from_be_bytes(word);
            let bits = if bits & (1 << 63) != 0 {
                bits & !(1 << 63)
            } else {
                !bits
            };
            let d = f64::from_bits(bits);
            Some(if kind == 0x20 && d.is_finite() && d.abs() < 9.0e15 {
                crate::util::unix_millis_text(d as i64).unwrap_or_else(|| d.to_string())
            } else if d.fract() == 0.0 && d.abs() < 9.0e15 {
                format!("{}", d as i64)
            } else {
                d.to_string()
            })
        }
        0x30 | 0x40 => {
            // One unit a byte (+1) under 0x7F, two (0x80 | ...) under 0x3FFF + 0x7F,
            // else three; ended by a 0.
            let mut units = Vec::new();
            while let Some(&c) = b.get(*at) {
                if c == 0 {
                    *at += 1;
                    break;
                }
                if c & 0x80 == 0 {
                    units.push(u16::from(c) - 1);
                    *at += 1;
                } else if c & 0x40 == 0 {
                    let two = u16::from_be_bytes([c, *b.get(*at + 1)?]);
                    units.push((two & 0x7fff) + 0x7f);
                    *at += 2;
                } else {
                    let three = u32::from_be_bytes([0, c, *b.get(*at + 1)?, *b.get(*at + 2)?]);
                    units.push(((three & 0x3f_ffff) >> 6) as u16);
                    *at += 3;
                }
            }
            Some(if kind == 0x30 {
                String::from_utf16_lossy(&units)
            } else {
                units.iter().map(|u| format!("{:02x}", u & 0xff)).collect()
            })
        }
        _ => None,
    }
}

/// `https+++www.example.com` (or `…^userContextId=…`) as `https://www.example.com`.
fn firefox_folder_origin(folder: &str) -> String {
    let (site, attrs) = folder.split_once('^').unwrap_or((folder, ""));
    let site = site.replacen("+++", "://", 1).replace('+', ":");
    with_attributes(&site, attrs)
}

/// An origin with Firefox's attributes (`^partitionKey=%28https%2Ca.com%29`,
/// `^userContextId=2`: the site it was partitioned under, the container) as
/// `https://b.com (partitionKey=(https,a.com))`.
pub(crate) fn with_attributes(site: &str, attrs: &str) -> String {
    let b = attrs.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if let Some(c) = b
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(c);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    let decoded = String::from_utf8_lossy(&out).replace('&', ", ");
    if decoded.is_empty() {
        site.to_string()
    } else {
        format!("{site} ({decoded})")
    }
}

/// An origin as Firefox's databases write it (`https://b.com^partitionKey=...`).
pub(crate) fn firefox_origin_text(origin: &str) -> String {
    match origin.split_once('^') {
        Some((site, attrs)) => with_attributes(site, attrs),
        None => origin.to_string(),
    }
}

/// The file ids of an `object_data` row: `.<id>` the value itself kept in a
/// file (Snappy-framed), `<id>` a `Blob` the value holds.
fn file_ids(t: &str) -> (Option<u64>, Vec<u64>) {
    let (mut value, mut blobs) = (None, Vec::new());
    for id in t.split_whitespace() {
        if let Some(n) = id.strip_prefix('.').and_then(|n| n.parse().ok()) {
            value = Some(n);
        } else if let Ok(n) = id.trim_start_matches('-').parse() {
            blobs.push(n);
        }
    }
    (value, blobs)
}

/// Firefox's IndexedDB database `<hash>.sqlite`.
pub(super) fn firefox_idb(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let name = up(input.path, 0).unwrap_or("");
    let stem = name.strip_suffix(".sqlite").unwrap_or(name);
    let files = format!("{}/{stem}.files", dir(input.path));
    let mut database = String::new();
    let mut origin = None;
    each_row(input, "database", &mut |c, _, v| {
        database = text(get(v, c.at("name"))).unwrap_or_default();
        origin = text(get(v, c.at("origin")));
        false
    })?;
    let origin = origin
        .map(|o| firefox_origin_text(&o))
        .unwrap_or_else(|| firefox_folder_origin(up(input.path, 2).unwrap_or("")));
    let mut stores = std::collections::HashMap::new();
    each_row(input, "object_store", &mut |c, rowid, v| {
        let id = get(v, c.at("id")).and_then(Value::as_int).or(rowid);
        if let (Some(id), Some(name)) = (id, text(get(v, c.at("name")))) {
            stores.insert(id, name);
        }
        true
    })?;
    let mut rows = Vec::new();
    each_row(input, "object_data", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let store = g("object_store_id")
            .and_then(Value::as_int)
            .and_then(|id| stores.get(&id).cloned())
            .unwrap_or_default();
        let key = g("key")
            .and_then(Value::as_blob)
            .map(|k| {
                firefox_key_text(k)
                    .unwrap_or_else(|| k.iter().map(|c| format!("{c:02x}")).collect())
            })
            .unwrap_or_default();
        let (in_file, blobs) = file_ids(&text(g("file_ids")).unwrap_or_default());
        let bytes = match in_file {
            Some(id) => (input.sibling)(&format!("{stem}.files/{id}"))
                .and_then(|s| s.read_range(0..s.len().min(MAX_VALUE_FILE)).ok()),
            None => g("data").and_then(Value::as_blob).map(<[u8]>::to_vec),
        };
        let value = bytes
            .and_then(|b| structured_clone::unsnappy(&b))
            .and_then(|b| structured_clone::parse(&b))
            .map(|v| value_text(&v));
        let blob_files = blobs.iter().map(|id| format!("{files}/{id}")).collect();
        rows.push(idb_row(
            b, p, &origin, &database, &store, key, value, blob_files,
        ));
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

// --- Cache Storage ----------------------------------------------------------------

fn cache_row(b: &str, p: &str, origin: &str, cache: &str, url: &str) -> NewArtifact {
    let mut r = small_row(CACHE, b, p);
    r.title = Some(url.to_string());
    put(&mut r, "origin", Some(origin.into()));
    put(&mut r, "cache_name", Some(cache.into()));
    put(&mut r, "url", Some(url.into()));
    r
}

/// `<origin hash>/index.txt` (`CacheStorageIndex`): the origin (field 2) and,
/// for each cache (field 1), its name (1) and its folder (2).
fn cache_index(bytes: &[u8]) -> (Option<String>, Vec<(String, String)>) {
    use crate::protobuf::{bytes_of, wire, Wire};
    let Some(fields) = wire(bytes) else {
        return (None, Vec::new());
    };
    let utf8 = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let origin = bytes_of(&fields, 2).map(utf8);
    let caches = fields
        .iter()
        .filter_map(|(f, v)| match v {
            Wire::Bytes(b) if *f == 1 => wire(b),
            _ => None,
        })
        .filter_map(|c| Some((utf8(bytes_of(&c, 1)?), utf8(bytes_of(&c, 2)?))))
        .collect();
    (origin, caches)
}

/// A Cache Storage entry of Chromium (`<16 hex>_0`).
pub(super) fn chromium_cache(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    use crate::protobuf::{int_of, wire};
    let Some(entry) = crate::simple_cache::parse(input.source.as_ref()) else {
        return Ok(Vec::new());
    };
    let cache_dir = up(input.path, 1).unwrap_or("");
    let index = format!("{}/index.txt", dir(dir(input.path)));
    let (origin, caches) = (input.sibling)(&index)
        .and_then(|s| s.read_range(0..s.len().min(1 << 20)).ok())
        .map(|b| cache_index(&b))
        .unwrap_or_default();
    let cache = caches
        .iter()
        .find(|(_, d)| d == cache_dir)
        .map_or(cache_dir, |(n, _)| n.as_str());
    // The key may carry the isolation prefix (`1/0/_dk_<site> <site> `): the URL is its last word.
    let url = entry.key.rsplit(' ').next().unwrap_or(&entry.key);
    let mut r = cache_row(b, p, origin.as_deref().unwrap_or(""), cache, url);
    put(
        &mut r,
        "size",
        Some((entry.body.end - entry.body.start).to_string()),
    );
    let meta = input.source.read_range(entry.headers.clone()).ok();
    let fields = meta.as_deref().and_then(wire);
    let response = meta
        .as_deref()
        .and_then(crate::simple_cache::cache_storage_response);
    if let (Some(fields), Some(response)) = (fields, response) {
        put(
            &mut r,
            "status",
            int_of(&response, 1).map(|s| s.to_string()),
        );
        put(
            &mut r,
            "content_type",
            crate::simple_cache::cache_storage_header(&response, "content-type"),
        );
        let time = |n: Option<u64>| {
            n.and_then(|n| i64::try_from(n).ok())
                .and_then(|us| webkit(Some(&Value::Int(us))))
        };
        put(&mut r, "response_time", time(int_of(&response, 6)));
        put(&mut r, "date_added", time(int_of(&fields, 3)));
        r.occurred = r
            .data
            .get("date_added")
            .or_else(|| r.data.get("response_time"))
            .and_then(|v| v.as_str())
            .map(String::from);
    }
    Ok(vec![r])
}

/// Firefox's `caches.sqlite`.
pub(super) fn firefox_cache(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    use std::collections::HashMap;
    let origin = firefox_folder_origin(up(input.path, 2).unwrap_or(""));
    let mut names = HashMap::new();
    each_row(input, "storage", &mut |c, _, v| {
        // The cache's name: UTF-16LE in a blob.
        let name = get(v, c.at("key")).and_then(|k| {
            k.as_blob()
                .map(|b| {
                    let units: Vec<u16> = b
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&units)
                })
                .or_else(|| text(Some(k)))
        });
        if let (Some(id), Some(name)) = (get(v, c.at("cache_id")).and_then(Value::as_int), name) {
            names.insert(id, name);
        }
        true
    })?;
    let mut types = HashMap::new();
    each_row(input, "response_headers", &mut |c, _, v| {
        let name = text(get(v, c.at("name"))).unwrap_or_default();
        if name.eq_ignore_ascii_case("content-type") {
            if let Some(id) = get(v, c.at("entry_id")).and_then(Value::as_int) {
                types.insert(id, text(get(v, c.at("value"))).unwrap_or_default());
            }
        }
        types.len() < MAX_SMALL
    })?;
    let morgue = format!("{}/morgue", dir(input.path));
    let mut rows = Vec::new();
    each_row(input, "entries", &mut |c, rowid, v| {
        let g = |n: &str| get(v, c.at(n));
        let url = format!(
            "{}{}{}",
            text(g("request_url_no_query")).unwrap_or_default(),
            text(g("request_url_query")).unwrap_or_default(),
            text(g("request_url_fragment"))
                .map(|f| format!("#{f}"))
                .unwrap_or_default()
        );
        let cache = g("cache_id")
            .and_then(Value::as_int)
            .and_then(|id| names.get(&id).cloned())
            .unwrap_or_default();
        let mut r = cache_row(b, p, &origin, &cache, &url);
        put(
            &mut r,
            "status",
            g("response_status")
                .and_then(Value::as_int)
                .map(|s| s.to_string()),
        );
        let id = g("id").and_then(Value::as_int).or(rowid);
        put(
            &mut r,
            "content_type",
            id.and_then(|id| types.get(&id).cloned()),
        );
        // The body: `morgue/<its id's last byte, decimal>/<id>.final`.
        if let Some(body) = text(g("response_body_id")) {
            let last = body
                .trim_matches(['{', '}'])
                .get(body.trim_matches(['{', '}']).len().saturating_sub(2)..)
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(last) = last {
                put(
                    &mut r,
                    "body_file",
                    Some(format!("{morgue}/{last}/{body}.final")),
                );
            }
        }
        rows.push(r);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

#[cfg(test)]
mod tests;
