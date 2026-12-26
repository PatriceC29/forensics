//! `browsers.local_storage`: what sites kept in the browser (`localStorage`),
//! one row a key -- the site (its origin), the key, the value.
//!
//! - **Chromium**: `<profile>/Local Storage/leveldb`, read by name from its
//!   `CURRENT` (`leveldb::read_named`). `_<origin>\0<k>` holds a value,
//!   `META:<origin>` when the site last wrote (a protobuf: field 1, Chromium's
//!   time). Key and value start with a byte saying their encoding: 0
//!   UTF-16LE, 1 Latin-1.
//! - **Firefox** before version 68: `webappsstore.sqlite` (`webappsstore2`:
//!   `originKey` = the host reversed, `:scheme:port`); since: one
//!   `storage/default/<origin>/ls/data.sqlite` a site (`database.origin`,
//!   `data`: the value UTF-8 when `conversion_type` is 1, snappy-compressed
//!   when `compression_type` is 1).
//! - **WebKit** (Safari, the web views of iOS apps): `WebsiteData/Default/<h>/<h>/
//!   LocalStorage/localstorage.sqlite3` (`ItemTable`: the key, the value in
//!   UTF-16LE), the site in the `origin` file two folders up ([`webkit_origin`]).
//! - **Internet Explorer / Edge Legacy**: the `DOMStore` XML files the
//!   WebCache names (`browsers::webcache`), [`domstore`]: an `<item>` a
//!   key, with when it was written (`ltime`/`htime`, a FILETIME's halves).

use super::{each_row, get, put, small_row, text, Input, NewArtifact, Value, MAX_SMALL};

const KIND: &str = "browsers.local_storage";
/// A value is kept up to this many characters (the file keeps the rest).
const MAX_VALUE: usize = 256 * 1024;

/// A value holding files is kept up to this many characters.
const MAX_MEDIA_VALUE: usize = 16 << 20;

fn capped(s: String) -> String {
    capped_at(s, MAX_VALUE)
}

fn capped_at(mut s: String, max: usize) -> String {
    if s.chars().count() > max {
        let total = s.chars().count();
        s = s.chars().take(max).collect();
        s.push_str(&format!("… ({total} characters)"));
    }
    s
}

fn row(b: &str, p: &str, origin: &str, key: String, value: String) -> NewArtifact {
    let mut r = small_row(KIND, b, p);
    r.title = Some(key.clone());
    put(&mut r, "origin", Some(origin.to_string()));
    put(&mut r, "key", Some(key));
    // The files the value holds (a picture as a `data:` address, base64): the
    // storage file lists them as its elements (`filesystem::embedded::local_storage`).
    let media: Vec<&str> = crate::filesystem::embedded::local_storage::media_in(&value)
        .iter()
        .map(|f| f.ext)
        .collect();
    if media.is_empty() {
        put(&mut r, "value", Some(capped(value)));
    } else {
        put(&mut r, "media", Some(media.join(", ")));
        // Kept whole (up to 16 MiB): the row's files are decoded from it.
        put(&mut r, "value", Some(capped_at(value, MAX_MEDIA_VALUE)));
    }
    r
}

/// Chromium's text: an encoding byte, then UTF-16LE (0) or Latin-1 (1).
pub(crate) fn chromium_text(b: &[u8]) -> Option<String> {
    let (&kind, rest) = b.split_first()?;
    match kind {
        0 => Some(String::from_utf16_lossy(
            &rest
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        )),
        1 => Some(rest.iter().map(|&c| c as char).collect()),
        _ => None,
    }
}

/// Field 1 (a varint) of a protobuf message.
fn protobuf_field1(b: &[u8]) -> Option<i64> {
    let mut at = 0;
    while at < b.len() {
        let tag = crate::protobuf::varint(b, &mut at)?;
        match tag & 7 {
            0 => {
                let v = crate::protobuf::varint(b, &mut at)?;
                if tag >> 3 == 1 {
                    return i64::try_from(v).ok();
                }
            }
            1 => at += 8,
            2 => {
                let len = usize::try_from(crate::protobuf::varint(b, &mut at)?).ok()?;
                at = at.checked_add(len)?;
            }
            5 => at += 4,
            _ => return None,
        }
    }
    None
}

/// The rows of a Chromium `Local Storage/leveldb` folder (`input` is its `CURRENT`).
pub(super) fn chromium(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(records) = crate::leveldb::read_named(input.sibling) else {
        return Ok(Vec::new());
    };
    let mut written = std::collections::HashMap::new();
    for (k, v) in records.range(b"META:".to_vec()..b"META;".to_vec()) {
        let origin = String::from_utf8_lossy(&k[5..]).into_owned();
        let when = protobuf_field1(v).and_then(|us| super::webkit(Some(&Value::Int(us))));
        written.insert(origin, when);
    }
    let mut rows = Vec::new();
    for (k, v) in records.range(b"_".to_vec()..b"`".to_vec()) {
        let Some(nul) = k.iter().position(|&c| c == 0) else {
            continue;
        };
        let origin = String::from_utf8_lossy(&k[1..nul]).into_owned();
        let (Some(key), Some(value)) = (chromium_text(&k[nul + 1..]), chromium_text(v)) else {
            continue;
        };
        let mut r = row(b, p, &origin, key, value);
        if let Some(when) = written.get(&origin).cloned().flatten() {
            r.occurred = Some(when.clone());
            put(&mut r, "last_modified", Some(when));
        }
        rows.push(r);
        if rows.len() >= MAX_SMALL {
            break;
        }
    }
    Ok(rows)
}

/// `moc.elpmaxe.www.:https:443` as `https://www.example.com`.
pub(crate) fn firefox_origin(key: &str) -> String {
    let mut parts = key.splitn(3, ':');
    let host: String = parts.next().unwrap_or("").chars().rev().collect();
    let host = host.trim_start_matches('.');
    let (scheme, port) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let default = matches!((scheme, port), ("https", "443") | ("http", "80"));
    match (scheme.is_empty(), port.is_empty() || default) {
        (true, _) => host.to_string(),
        (false, true) => format!("{scheme}://{host}"),
        (false, false) => format!("{scheme}://{host}:{port}"),
    }
}

/// Firefox's `webappsstore.sqlite` (before version 68).
pub(super) fn firefox_webappsstore(
    input: &Input,
    b: &str,
    p: &str,
) -> Result<Vec<NewArtifact>, String> {
    let mut rows = Vec::new();
    each_row(input, "webappsstore2", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let (Some(origin_key), Some(key)) = (text(g("originKey")), text(g("key"))) else {
            return true;
        };
        let origin = firefox_origin(&origin_key) + &text(g("originAttributes")).unwrap_or_default();
        rows.push(row(
            b,
            p,
            &origin,
            key,
            text(g("value")).unwrap_or_default(),
        ));
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

/// A value of Firefox's `ls/data.sqlite`.
pub(crate) fn firefox_value(
    v: Option<&Value>,
    conversion: i64,
    compression: i64,
    utf16_len: i64,
) -> String {
    let raw: Vec<u8> = match v {
        Some(Value::Blob(b)) => b.clone(),
        Some(Value::Text(t)) => t.clone().into_bytes(),
        _ => return String::new(),
    };
    let bytes = if compression == 1 {
        let max = usize::try_from(utf16_len)
            .unwrap_or(0)
            .saturating_mul(4)
            .max(raw.len());
        crate::util::snappy(&raw, max.min(64 << 20)).unwrap_or(raw)
    } else {
        raw
    };
    match (conversion, String::from_utf8(bytes)) {
        (1, Ok(s)) => s,
        (_, Ok(s)) => s,
        (_, Err(e)) => {
            let b = e.into_bytes();
            String::from_utf16_lossy(
                &b.chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            )
        }
    }
}

/// Firefox's `storage/default/<origin>/ls/data.sqlite` (version 68 and later).
pub(super) fn firefox_ls(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut origin = None;
    each_row(input, "database", &mut |c, _, v| {
        origin = text(get(v, c.at("origin"))).map(|o| super::site_data::firefox_origin_text(&o));
        false
    })?;
    // Else from the folder: `https+++www.example.com` (`+` for `:`, `/`).
    let origin = origin.unwrap_or_else(|| {
        let parts: Vec<&str> = input.path.rsplit('/').collect();
        parts
            .get(2)
            .map(|o| o.replacen("+++", "://", 1).replace('+', ":"))
            .unwrap_or_default()
    });
    let mut rows = Vec::new();
    each_row(input, "data", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let Some(key) = text(g("key")) else {
            return true;
        };
        let int = |n: &str| g(n).and_then(Value::as_int).unwrap_or(0);
        let value = firefox_value(
            g("value"),
            int("conversion_type"),
            int("compression_type"),
            int("utf16_length"),
        );
        rows.push(row(b, p, &origin, key, value));
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

/// The items of an Internet Explorer / Edge Legacy `DOMStore` file:
/// `(key, value, written)`.
pub(crate) fn domstore(xml: &[u8]) -> Vec<(String, String, Option<String>)> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(xml);
    let mut out = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(e) | Event::Start(e)) if e.name().as_ref() == b"item" => {
                let (mut name, mut value, mut lo, mut hi) = (None, None, None, None);
                for a in e.attributes().flatten() {
                    let v = a
                        .decoded_and_normalized_value(
                            quick_xml::XmlVersion::default(),
                            reader.decoder(),
                        )
                        .map(|v| v.into_owned())
                        .ok();
                    match a.key.as_ref() {
                        b"name" => name = v,
                        b"value" => value = v,
                        b"ltime" => lo = v.and_then(|v| v.parse::<u64>().ok()),
                        b"htime" => hi = v.and_then(|v| v.parse::<u64>().ok()),
                        _ => {}
                    }
                }
                let written = match (lo, hi) {
                    (Some(lo), Some(hi)) => hi
                        .checked_shl(32)
                        .map(|h| h | (lo & 0xFFFF_FFFF))
                        .and_then(crate::filesystem::archive::filetime_utc),
                    _ => None,
                };
                if let Some(name) = name {
                    out.push((name, value.unwrap_or_default(), written));
                }
                if out.len() >= MAX_SMALL {
                    break;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

pub(super) fn domstore_rows(
    xml: &[u8],
    browser: &str,
    profile: &str,
    origin: &str,
) -> Vec<NewArtifact> {
    domstore(xml)
        .into_iter()
        .map(|(key, value, written)| {
            let mut r = row(browser, profile, origin, key, value);
            r.occurred = written.clone();
            put(&mut r, "last_modified", written);
            r
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_and_encodings() {
        assert_eq!(
            firefox_origin("moc.elpmaxe.www.:https:443"),
            "https://www.example.com"
        );
        assert_eq!(firefox_origin("tset.:http:8080"), "http://test:8080");
        assert_eq!(chromium_text(b"\x01caf\xe9").as_deref(), Some("café"));
        assert_eq!(chromium_text(b"\x00a\x00b\x00").as_deref(), Some("ab"));
        assert_eq!(chromium_text(b""), None);
        // Field 1 after a length-delimited field 3.
        assert_eq!(
            protobuf_field1(&[0x1a, 1, 0xff, 0x08, 0x96, 0x01]),
            Some(150)
        );
        assert_eq!(protobuf_field1(&[0x08]), None);
    }

    #[test]
    fn domstore_items_come_with_their_times() {
        let xml = br#"<root><item name="vu" value="{&quot;n&quot;:1}" ltime="3329032192" htime="31070023" /><item name="x" value="2" /></root>"#;
        let items = domstore(xml);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, "vu");
        assert_eq!(items[0].1, r#"{"n":1}"#);
        assert!(items[0]
            .2
            .as_deref()
            .is_some_and(|t| t.starts_with("2023-11-14")));
        assert_eq!(items[1].2, None);
        assert!(domstore(b"<root><item name=").is_empty());
    }

    #[test]
    fn firefox_values_decode() {
        assert_eq!(
            firefox_value(Some(&Value::Blob(b"abc".to_vec())), 1, 0, 3),
            "abc"
        );
        // Snappy: length 3, one literal of 3 bytes.
        assert_eq!(
            firefox_value(
                Some(&Value::Blob(vec![3, 0b1000, b'x', b'y', b'z'])),
                1,
                1,
                3
            ),
            "xyz"
        );
    }
}

/// WebKit's `origin` file (beside the `LocalStorage` folder): the top origin then
/// the frame's, each a scheme and a host -- strings of a 32-bit length, a byte
/// saying 8-bit (1) or UTF-16 (0), the characters -- and a port (a byte saying
/// whether there is one, then 16 bits). As text: `https://b.com`, or
/// `https://f.com (in https://b.com)` for a frame of another site.
pub(crate) fn webkit_origin(b: &[u8]) -> Option<String> {
    fn string(b: &[u8], at: &mut usize) -> Option<String> {
        let n = u32::from_le_bytes(b.get(*at..*at + 4)?.try_into().ok()?) as usize;
        let latin1 = *b.get(*at + 4)? == 1;
        *at += 5;
        let len = if latin1 { n } else { n.checked_mul(2)? };
        let bytes = b.get(*at..at.checked_add(len)?)?;
        *at += len;
        Some(if latin1 {
            bytes.iter().map(|&c| c as char).collect()
        } else {
            String::from_utf16_lossy(
                &bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            )
        })
    }
    fn origin(b: &[u8], at: &mut usize) -> Option<String> {
        let scheme = string(b, at)?;
        let host = string(b, at)?;
        let port = match *b.get(*at)? {
            0 => {
                *at += 1;
                None
            }
            _ => {
                let p = u16::from_le_bytes(b.get(*at + 1..*at + 3)?.try_into().ok()?);
                *at += 3;
                Some(p)
            }
        };
        Some(match port {
            Some(p) => format!("{scheme}://{host}:{p}"),
            None => format!("{scheme}://{host}"),
        })
    }
    let mut at = 0;
    let top = origin(b, &mut at)?;
    match origin(b, &mut at) {
        Some(frame) if frame != top => Some(format!("{frame} (in {top})")),
        _ => Some(top),
    }
}

/// WebKit's `localstorage.sqlite3`.
pub(super) fn webkit(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    // `<h>/<h>/origin`, two folders up.
    let norm = input.path.replace('\\', "/");
    let site = norm
        .rsplitn(3, '/')
        .nth(2)
        .and_then(|dir| (input.sibling)(&format!("{dir}/origin")))
        .and_then(|s| s.read_range(0..s.len().min(4096)).ok())
        .and_then(|b| webkit_origin(&b))
        .unwrap_or_default();
    let mut rows = Vec::new();
    each_row(input, "ItemTable", &mut |c, _, v| {
        let Some(key) = text(get(v, c.at("key"))) else {
            return true;
        };
        let value = match get(v, c.at("value")) {
            Some(Value::Blob(b)) => String::from_utf16_lossy(
                &b.chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            ),
            other => text(other).unwrap_or_default(),
        };
        rows.push(row(b, p, &site, key, value));
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

#[cfg(test)]
mod webkit_tests {
    use super::webkit_origin;

    fn string(out: &mut Vec<u8>, s: &str) {
        out.extend((s.len() as u32).to_le_bytes());
        out.push(1);
        out.extend(s.as_bytes());
    }

    #[test]
    fn webkit_s_origin_file_is_read() {
        let mut b = Vec::new();
        for _ in 0..2 {
            string(&mut b, "https");
            string(&mut b, "www.google.com");
            b.push(0);
        }
        assert_eq!(webkit_origin(&b).as_deref(), Some("https://www.google.com"));
        // A frame of another site, with a port.
        let mut f = Vec::new();
        string(&mut f, "https");
        string(&mut f, "a.example");
        f.push(0);
        string(&mut f, "http");
        string(&mut f, "b.example");
        f.extend([1, 0x90, 0x1f]);
        assert_eq!(
            webkit_origin(&f).as_deref(),
            Some("http://b.example:8080 (in https://a.example)")
        );
        // Cut anywhere: no panic.
        for n in 0..f.len() {
            let _ = webkit_origin(&f[..n]);
        }
    }
}
