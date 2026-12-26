//! The pictures, sounds, videos and documents a site kept in the browser's
//! local storage (`localStorage`), as the elements of the file that holds
//! them. The storage holds text only: a file is there as a `data:` address
//! (`data:image/png;base64,...`, an SVG percent-encoded) or as a long run of
//! base64 inside a value (often JSON), told by what it decodes to (the
//! signature of a picture, a sound, a PDF, a ZIP...) -- never a guess from
//! the text alone.
//!
//! The files read (`artifacts::browsers::local_storage` reads their keys and
//! values as rows):
//! - Chromium's `Local Storage/leveldb` (and any LevelDB): each `.ldb` table and
//!   `.log` alone, every record it holds -- what a later file replaced or
//!   deleted too: a file is evidence of what it holds;
//! - Firefox's `webappsstore.sqlite` and `storage/default/<site>/ls/data.sqlite`
//!   (without their `-wal`: an embedded element is read from its file alone);
//! - the `DOMStore` XML files of Internet Explorer, Edge Legacy and the
//!   applications' web views (the site named from the file's name).
//!
//! A file decoded to fewer than [`MIN_MEDIA`] bytes (a tracking pixel) is
//! left out; fonts, scripts and style sheets are not someone's content.

use std::collections::HashSet;
use std::sync::Arc;

use base64::Engine;

use super::{element, field};
use crate::artifacts::browsers::local_storage as ls;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::filesystem::archive::{Content, Item};

/// A storage file read at most.
const MAX_FILE: u64 = 256 << 20;
/// A file decoded to less than this is left out.
pub(crate) const MIN_MEDIA: usize = 64;
/// A run of base64 shorter than this is not looked at.
const MIN_RUN: usize = 256;
/// Bytes decoded at most from one storage file, and files listed.
const MAX_TOTAL: usize = 512 << 20;
const MAX_ITEMS: usize = 20_000;

/// A file found in a value.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub mime: String,
    pub ext: &'static str,
    pub bytes: Vec<u8>,
    /// `data: URI` or `base64`.
    pub form: &'static str,
}

/// The kind of a file of the formats that matter, from its first bytes.
fn signature(b: &[u8]) -> Option<(&'static str, &'static str)> {
    let at = |o: usize, s: &[u8]| b.get(o..o + s.len()) == Some(s);
    Some(if at(0, b"\x89PNG\r\n\x1a\n") {
        ("png", "image/png")
    } else if at(0, b"\xFF\xD8\xFF") {
        ("jpg", "image/jpeg")
    } else if at(0, b"GIF87a") || at(0, b"GIF89a") {
        ("gif", "image/gif")
    } else if at(0, b"RIFF") && at(8, b"WEBP") {
        ("webp", "image/webp")
    } else if at(0, b"RIFF") && at(8, b"WAVE") {
        ("wav", "audio/wav")
    } else if at(0, b"%PDF-") {
        ("pdf", "application/pdf")
    } else if at(0, b"ID3") {
        ("mp3", "audio/mpeg")
    } else if at(4, b"ftyp") {
        ("mp4", "video/mp4")
    } else if at(0, b"OggS") {
        ("ogg", "audio/ogg")
    } else if at(0, b"\x1A\x45\xDF\xA3") {
        ("webm", "video/webm")
    } else if at(0, b"PK\x03\x04") {
        ("zip", "application/zip")
    } else {
        return None;
    })
}

/// The extension of a `data:` address's type, `None` for a type that is
/// nobody's content (a font, a script, a style sheet, plain text).
fn ext_of(mime: &str) -> Option<&'static str> {
    Some(match mime {
        "image/png" => "png",
        "image/jpeg" | "image/jpg" | "image/pjpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "image/bmp" => "bmp",
        "image/x-icon" | "image/vnd.microsoft.icon" => "ico",
        "image/avif" => "avif",
        "image/heic" => "heic",
        "image/tiff" => "tif",
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/ogg" => "ogg",
        "audio/wav" | "audio/x-wav" | "audio/wave" => "wav",
        "audio/webm" => "webm",
        "audio/mp4" | "audio/aac" | "audio/x-m4a" => "m4a",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "video/quicktime" => "mov",
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        m if m.starts_with("image/") || m.starts_with("audio/") || m.starts_with("video/") => "bin",
        _ => return None,
    })
}

fn base64_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_')
}

/// Base64, standard or URL-safe, padded or not.
fn decode(s: &str) -> Option<Vec<u8>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let config =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let s = s.trim_end_matches('=');
    // A last lone character carries no whole byte.
    let s = if s.len() % 4 == 1 {
        &s[..s.len() - 1]
    } else {
        s
    };
    let url = s.contains(['-', '_']);
    let alphabet = if url {
        &base64::alphabet::URL_SAFE
    } else {
        &base64::alphabet::STANDARD
    };
    GeneralPurpose::new(alphabet, config).decode(s).ok()
}

/// The files `text` holds: its `data:` addresses, then its long runs of
/// base64 that decode to a known format.
pub fn media_in(text: &str) -> Vec<Found> {
    // A JSON string escapes its `/`.
    let unescaped;
    let text = if text.contains("\\/") {
        unescaped = text.replace("\\/", "/");
        unescaped.as_str()
    } else {
        text
    };
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut taken: Vec<(usize, usize)> = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find("data:").map(|i| i + from) {
        from = at + 5;
        let Some(comma) = text[from..].find(',').map(|i| i + from) else {
            break;
        };
        let head = &text[from..comma];
        if head.len() > 200 || head.contains(['"', '\'', ' ', '<', '>']) {
            continue;
        }
        let mime = head
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_base64 = head
            .split(';')
            .any(|p| p.trim().eq_ignore_ascii_case("base64"));
        let start = comma + 1;
        let (end, bytes) = if is_base64 {
            let end = b[start..]
                .iter()
                .position(|&c| !base64_char(c))
                .map_or(b.len(), |i| start + i);
            (end, decode(&text[start..end]))
        } else {
            let end = b[start..]
                .iter()
                .position(|&c| matches!(c, b'"' | b'\'' | b')' | b' ' | b'\n'))
                .map_or(b.len(), |i| start + i);
            let decoded = crate::util::percent_decode(&text[start..end], false).into_bytes();
            (end, Some(decoded))
        };
        from = end.max(from);
        taken.push((at, end));
        let Some(bytes) = bytes.filter(|d| d.len() >= MIN_MEDIA) else {
            continue;
        };
        let known = signature(&bytes);
        let ext = match ext_of(&mime) {
            Some("bin") | None if mime == "application/octet-stream" || mime.is_empty() => {
                match known {
                    Some((e, _)) => e,
                    None => continue,
                }
            }
            Some("bin") => known.map_or("bin", |(e, _)| e),
            Some(e) => e,
            None => continue,
        };
        out.push(Found {
            mime: if mime.is_empty() {
                known.map_or("", |(_, m)| m).to_string()
            } else {
                mime
            },
            ext,
            bytes,
            form: "data: URI",
        });
    }
    // Runs of base64 outside the addresses.
    let mut i = 0;
    while i < b.len() {
        if !base64_char(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && base64_char(b[i]) {
            i += 1;
        }
        if i - start < MIN_RUN || taken.iter().any(|&(s, e)| start < e && i > s) {
            continue;
        }
        let run = &text[start..i];
        // The first bytes first: most runs are no file at all.
        let Some((ext, mime)) = decode(&run[..24]).as_deref().and_then(signature) else {
            continue;
        };
        if let Some(bytes) = decode(run).filter(|d| d.len() >= MIN_MEDIA) {
            out.push(Found {
                mime: mime.to_string(),
                ext,
                bytes,
                form: "base64",
            });
        }
    }
    out
}

/// A value's bytes as text: Chromium's (an encoding byte first), else
/// UTF-16LE when it looks like it, else Latin-1.
fn value_text(v: &[u8]) -> String {
    if let Some(t) = ls::chromium_text(v) {
        return t;
    }
    let zeros = v.iter().skip(1).step_by(2).filter(|&&c| c == 0).count();
    if v.len() >= 4 && zeros * 2 >= v.len() / 2 {
        String::from_utf16_lossy(
            &v.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        )
    } else {
        v.iter().map(|&c| c as char).collect()
    }
}

/// What kind of storage file `name` (and its first bytes) is.
#[derive(Clone, Copy)]
enum Kind {
    LevelDb,
    Firefox,
    DomStore,
}

fn kind(name: &str, head: &[u8]) -> Option<Kind> {
    let lower = name.to_ascii_lowercase();
    let (stem, ext) = lower.rsplit_once('.')?;
    if (ext == "ldb" || ext == "log") && stem.len() == 6 && stem.bytes().all(|c| c.is_ascii_digit())
    {
        return Some(Kind::LevelDb);
    }
    if (lower == "webappsstore.sqlite" || lower == "data.sqlite")
        && head.starts_with(b"SQLite format 3\0")
    {
        return Some(Kind::Firefox);
    }
    if ext == "xml" && head.starts_with(b"<root") {
        return Some(Kind::DomStore);
    }
    None
}

pub(super) fn candidate(name: &str, head: &[u8]) -> bool {
    kind(name, head).is_some()
}

/// `(site, key, value)` of the storage file.
fn entries(kind: Kind, source: &Arc<dyn DataSource>, name: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    match kind {
        Kind::LevelDb => {
            let records = crate::leveldb::read(&[(name.to_string(), source.clone())]);
            for (k, v) in records {
                let (site, key) = match (k.first(), k.iter().position(|&c| c == 0)) {
                    (Some(b'_'), Some(nul)) => (
                        String::from_utf8_lossy(&k[1..nul]).into_owned(),
                        ls::chromium_text(&k[nul + 1..]).unwrap_or_default(),
                    ),
                    _ => (String::new(), String::from_utf8_lossy(&k).into_owned()),
                };
                out.push((site, key, value_text(&v)));
            }
        }
        Kind::Firefox => {
            let Ok(db) = crate::sqlite::Database::open(source.clone(), None) else {
                return out;
            };
            let column = |sql: &str, n: &str| {
                crate::sqlite::table_columns(sql)
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(n))
            };
            let text = |v: Option<&crate::sqlite::Value>| {
                v.and_then(|v| v.as_text()).unwrap_or("").to_string()
            };
            if let Ok(Some(t)) = db.table("webappsstore2") {
                let (o, k, v, a) = (
                    column(&t.sql, "originKey"),
                    column(&t.sql, "key"),
                    column(&t.sql, "value"),
                    column(&t.sql, "originAttributes"),
                );
                db.read(&t, &mut |_, row| {
                    let get = |i: Option<usize>| i.and_then(|i| row.get(i));
                    let site = ls::firefox_origin(&text(get(o))) + &text(get(a));
                    out.push((site, text(get(k)), text(get(v))));
                    crate::job::room(out.len(), MAX_ITEMS * 10, "items")
                });
            }
            let mut site = String::new();
            if let Ok(Some(t)) = db.table("database") {
                let o = column(&t.sql, "origin");
                db.read(&t, &mut |_, row| {
                    site = text(o.and_then(|i| row.get(i)));
                    false
                });
            }
            if let Ok(Some(t)) = db.table("data") {
                let cols = [
                    "key",
                    "value",
                    "conversion_type",
                    "compression_type",
                    "utf16_length",
                ]
                .map(|n| column(&t.sql, n));
                db.read(&t, &mut |_, row| {
                    let get = |i: Option<usize>| i.and_then(|i| row.get(i));
                    let int = |i| get(i).and_then(|v| v.as_int()).unwrap_or(0);
                    let value =
                        ls::firefox_value(get(cols[1]), int(cols[2]), int(cols[3]), int(cols[4]));
                    out.push((site.clone(), text(get(cols[0])), value));
                    crate::job::room(out.len(), MAX_ITEMS * 10, "items")
                });
            }
        }
        Kind::DomStore => {
            let Ok(xml) = source.read_range(0..source.len().min(MAX_FILE)) else {
                return out;
            };
            // `www.example[1].xml`: the site, without its last suffix.
            let site = name.rsplit_once('[').map_or(name, |(s, _)| s).to_string();
            for (key, value, _) in ls::domstore(&xml) {
                out.push((site.clone(), key, value));
            }
        }
    }
    out
}

/// A name usable as one segment of a path.
fn segment(s: &str, fallback: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | '\0' | ':') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .take(120)
        .collect();
    let clean = clean.trim().trim_matches('.').to_string();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

/// The files the storage file `source` holds, `None` when it is no storage
/// file or holds none.
pub(super) fn items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name?.rsplit(['/', '\\']).next()?;
    if source.len() > MAX_FILE {
        return None;
    }
    let head = source.read_range(0..16).ok()?;
    let kind = kind(name, &head)?;
    let mut items = Vec::new();
    let mut paths = HashSet::new();
    let mut total = 0usize;
    for (site, key, value) in entries(kind, source, name) {
        for f in media_in(&value) {
            total += f.bytes.len();
            if total > MAX_TOTAL || items.len() >= MAX_ITEMS {
                return (!items.is_empty()).then_some(items);
            }
            let dir = segment(&site, "(site)");
            let stem = segment(&key, "(key)");
            let mut path = format!("{dir}/{stem}.{}", f.ext);
            let mut n = 2;
            while !paths.insert(path.to_lowercase()) {
                path = format!("{dir}/{stem} ({n}).{}", f.ext);
                n += 1;
            }
            let size = f.bytes.len() as u64;
            let data: Arc<dyn DataSource> = Arc::new(BytesSource::new(f.bytes));
            items.push(element(
                path,
                size,
                Content::Range(data, 0, size),
                vec![
                    field("Embedded in", "Browser local storage"),
                    field("Site", site.clone()),
                    field("Key", key.clone()),
                    field("Stored as", f.form),
                    field("Type", f.mime),
                ],
            ));
        }
    }
    (!items.is_empty()).then_some(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png() -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        p.extend((0..120u8).collect::<Vec<_>>());
        p
    }

    #[test]
    fn files_are_found_by_address_or_by_what_they_decode_to() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(png());
        let mut pdf = b"%PDF-1.4\n".to_vec();
        pdf.extend(vec![b'x'; 400]);
        let pdf64 = base64::engine::general_purpose::STANDARD.encode(&pdf);
        let text = format!(
            r#"{{"avatar":"data:image/png;base64,{b64}","doc":"{pdf64}","pixel":"data:image/gif;base64,R0lGODlhAQABAAAAACw=","font":"data:font/woff2;base64,{b64}","svg":"data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2210%22%20height%3D%2210%22%3E%3C%2Fsvg%3E"}}"#
        );
        let found = media_in(&text);
        let kinds: Vec<(&str, &str, usize)> = found
            .iter()
            .map(|f| (f.ext, f.form, f.bytes.len()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("png", "data: URI", 128),
                ("svg", "data: URI", 69),
                ("pdf", "base64", 409)
            ]
        );
        assert_eq!(found[0].bytes, png());
        // JSON's escaped `/`, URL-safe base64, no padding.
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pdf);
        assert_eq!(
            media_in(&format!("\"{}\"", url.replace('/', "\\/"))).len(),
            1
        );
        // Text that only looks like base64.
        assert!(media_in(&"abcdefgh".repeat(100)).is_empty());
        assert!(media_in("data:").is_empty());
        assert!(media_in("data:image/png;base64,").is_empty());
    }

    #[test]
    fn a_domstore_file_lists_its_pictures() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(png());
        let xml = format!(
            r#"<root><item name="photo" value="data:image/png;base64,{b64}" ltime="1" htime="2" /><item name="photo" value="&quot;data:image/png;base64,{b64}&quot;" /><item name="x" value="1" /></root>"#
        );
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(xml.into_bytes()));
        let items = items(&src, Some("www.exemple[1].xml")).unwrap();
        let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            ["www.exemple/photo.png", "www.exemple/photo (2).png"]
        );
        assert_eq!(items[0].size, 128);
        // Not a storage file, or one without a file in it.
        assert!(super::items(&src, Some("autre.txt")).is_none());
        let empty: Arc<dyn DataSource> = Arc::new(BytesSource::new(b"<root></root>".to_vec()));
        assert!(super::items(&empty, Some("a[1].xml")).is_none());
    }

    #[test]
    fn damaged_values_never_panic() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(png());
        let text = format!("data:image/png;base64,{b64} data:;base64,{b64} {b64}");
        for n in 0..text.len() {
            if text.is_char_boundary(n) {
                let _ = media_in(&text[..n]);
                let _ = media_in(&text[n..]);
            }
        }
    }
}

/// `FORENSICS_WINDOWS_E01` + `FORENSICS_FOLDERS` (folders of the volume,
/// `;`-separated): the files of each folder's storage files, counted by
/// type, with `--nocapture`.
#[cfg(test)]
#[test]
#[ignore]
fn real_local_storage_media() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(path), Ok(folders)) = (
        std::env::var("FORENSICS_WINDOWS_E01"),
        std::env::var("FORENSICS_FOLDERS"),
    ) else {
        return;
    };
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
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        for dir in folders.split(';') {
            // The folder's files, four levels down.
            let mut files = Vec::new();
            let mut stack = vec![(dir.to_string(), 0)];
            while let Some((d, depth)) = stack.pop() {
                for e in fs.read_dir(&d).unwrap_or_default() {
                    let p = format!("{d}/{}", e.name);
                    if !e.is_dir {
                        files.push(p);
                    } else if depth < 4 && e.name != "." && e.name != ".." {
                        stack.push((p, depth + 1));
                    }
                }
            }
            let mut by: std::collections::BTreeMap<String, (usize, u64)> = Default::default();
            for f in &files {
                let Ok(src) = fs.open_file(f) else { continue };
                let src: Arc<dyn DataSource> = Arc::from(src);
                let name = f.rsplit('/').next().unwrap();
                for i in items(&src, Some(name)).unwrap_or_default() {
                    let t = i
                        .metadata
                        .iter()
                        .find(|m| m.label == "Type")
                        .map(|m| m.value.clone())
                        .unwrap_or_default();
                    let form = i
                        .metadata
                        .iter()
                        .find(|m| m.label == "Stored as")
                        .map(|m| m.value.clone())
                        .unwrap_or_default();
                    let e = by.entry(format!("{t} ({form})")).or_default();
                    e.0 += 1;
                    e.1 += i.size;
                    if e.0 <= 2 {
                        println!("  {f} -> {} ({} bytes)", i.path, i.size);
                    }
                }
            }
            println!("{dir}: {} files read, {by:?}", files.len());
        }
    }
}
