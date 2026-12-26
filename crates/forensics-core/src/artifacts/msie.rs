//! Internet Explorer's history, cache and cookies before Edge: the
//! `index.dat` files ("Client UrlCache MMF Ver 5.x", libyal/libmsiecf's
//! "MSIE Cache File (index.dat) format"), kept by every Windows from 98 to 10
//! for IE (and by the Windows shell, which logs files opened).
//!
//! ```text
//! file : 0x4000-byte header ("Client UrlCache MMF Ver 5.2", size at 0x1C,
//!        block count at 0x24, allocated blocks at 0x28, a bitmap with one
//!        bit a block at 0x250), then 128-byte blocks
//! HASH : the hash table (blocks), REDR: a redirect, LEAK: a deleted entry
//!        whose file stayed behind
//! URL  : "URL ", blocks, last modified (FILETIME), last accessed (FILETIME),
//!        expiry (DOS), ..., size @32, URL offset @52, cache directory @56,
//!        file name offset @60, flags @64, data offset @68, data size @72,
//!        last checked (DOS) @80, hits @84
//! ```
//!
//! The location is `Visited: user@url` (history), `Cookie:user@host/path`,
//! `PrivacIE:host/path` (IE 9's tracking records), `userdata:user@host/path`,
//! `:YYYYMMDDYYYYMMDD: user@url` (the daily and weekly history containers
//! `MSHist01…`, whose times are **local**) or a bare URL (a cached file, with
//! its HTTP headers as data). A record whose first block the bitmap no longer
//! marks is an entry IE deleted that has not been overwritten yet: kept, and
//! said so. Checked on the eleven `index.dat` of a real Windows XP SP3 /
//! IE 8 profile (history 66 records, cache 91, cookies, dailies).

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le32, le64};

const BLOCK: usize = 128;
const BASE: usize = 0x4000;
const BITMAP: usize = 0x250;
const MAX_FILE: u64 = 256 << 20;
const MAX_RECORDS: usize = 1_000_000;
const MAX_TEXT: usize = 4096;

/// A NUL-terminated byte string at `at` in `rec`, as text.
fn ansi(rec: &[u8], at: usize) -> Option<String> {
    let s = rec.get(at..)?;
    let end = s.iter().take(MAX_TEXT).position(|&b| b == 0)?;
    let b = &s[..end];
    Some(match std::str::from_utf8(b) {
        Ok(t) => t.to_string(),
        Err(_) => b.iter().map(|&c| c as char).collect(),
    })
}

/// The page title of a history record. Its data is a list of properties
/// (a 16-bit size, a 16-bit tag, the value); the title is the one tagged
/// `0x1F10`, a NUL-terminated UTF-16 string (read on a real IE 8 history:
/// the favicon's address is the ASCII property `0x1E15` before it).
fn title(data: &[u8]) -> Option<String> {
    let at = (2..data.len().saturating_sub(4)).find(|&i| {
        data[i..i + 2] == [0x10, 0x1F]
            && u16::from_le_bytes([data[i - 2], data[i - 1]]) as usize >= 6
    })? + 2;
    let units: Vec<u16> = data[at..]
        .chunks_exact(2)
        .take(MAX_TEXT)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    let t = String::from_utf16_lossy(&units);
    (!t.is_empty()).then_some(t)
}

struct Location {
    entry_type: &'static str,
    user: Option<String>,
    url: String,
    local: bool,
}

fn location(raw: &str) -> Location {
    let split_user = |rest: &str| -> (Option<String>, String) {
        match rest.split_once('@') {
            Some((u, url)) if !u.is_empty() && !u.contains('/') => {
                (Some(u.trim().to_string()), url.to_string())
            }
            _ => (None, rest.to_string()),
        }
    };
    if let Some(rest) = raw.strip_prefix("Visited: ") {
        let (user, url) = split_user(rest);
        return Location {
            entry_type: "visited",
            user,
            url,
            local: false,
        };
    }
    if let Some(rest) = raw.strip_prefix("Cookie:") {
        let (user, url) = split_user(rest);
        return Location {
            entry_type: "cookie",
            user,
            url,
            local: false,
        };
    }
    if let Some(rest) = raw.strip_prefix("PrivacIE:") {
        return Location {
            entry_type: "tracking (PrivacIE)",
            user: None,
            url: rest.to_string(),
            local: false,
        };
    }
    if let Some(rest) = raw.strip_prefix("userdata:") {
        let (user, url) = split_user(rest);
        return Location {
            entry_type: "userData storage",
            user,
            url,
            local: false,
        };
    }
    if let Some(rest) = raw.strip_prefix(':') {
        let digits = rest.bytes().take(16).filter(u8::is_ascii_digit).count();
        if digits == 16 && rest.as_bytes().get(16) == Some(&b':') {
            let (user, url) = split_user(rest[17..].trim_start());
            return Location {
                entry_type: "daily/weekly history",
                user,
                url,
                local: true,
            };
        }
    }
    Location {
        entry_type: "cached file",
        user: None,
        url: raw.to_string(),
        local: false,
    }
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let d = input
        .source
        .read_range(0..input.source.len().min(MAX_FILE))
        .map_err(|e| e.to_string())?;
    if !d.starts_with(b"Client UrlCache MMF Ver 5") {
        return Ok(Vec::new());
    }
    let blocks = le32(&d, 0x24).unwrap_or(0) as usize;
    let allocated = |p: usize| -> bool {
        let b = (p - BASE) / BLOCK;
        // Without a usable bitmap every record counts as live.
        if b >= blocks || BITMAP + blocks.div_ceil(8) > BASE {
            return true;
        }
        d.get(BITMAP + b / 8)
            .is_none_or(|byte| byte >> (b % 8) & 1 == 1)
    };
    let mut rows = Vec::new();
    let mut p = BASE;
    while p + BLOCK <= d.len() && rows.len() < MAX_RECORDS {
        let sig = &d[p..p + 4];
        let n = le32(&d, p + 4).unwrap_or(0) as usize;
        if !matches!(sig, b"URL " | b"LEAK" | b"HASH" | b"REDR") || n == 0 || n > 0x4000 {
            p += BLOCK;
            continue;
        }
        let end = (p + n * BLOCK).min(d.len());
        if sig == b"URL " || sig == b"LEAK" {
            if let Some(row) = record(&d[p..end], sig == b"LEAK", allocated(p)) {
                rows.push(row);
            }
        }
        p = end.max(p + BLOCK);
    }
    Ok(rows)
}

fn record(rec: &[u8], leak: bool, live: bool) -> Option<NewArtifact> {
    let raw = ansi(rec, le32(rec, 52)? as usize)?;
    let loc = location(&raw);
    let (modified, accessed) = (
        le64(rec, 8).and_then(filetime_utc),
        le64(rec, 16).and_then(filetime_utc),
    );
    let mut row = NewArtifact {
        kind: "internet_history".into(),
        title: Some(loc.url.clone()),
        ..Default::default()
    };
    let entry_type = if leak {
        "leaked (deleted, file kept)"
    } else {
        loc.entry_type
    };
    let data_at = le32(rec, 68)? as usize;
    let data = rec.get(data_at..data_at.checked_add(le32(rec, 72)? as usize)?.min(rec.len()))?;
    let d = &mut row.data;
    d.insert("url".into(), loc.url.into());
    d.insert("entry_type".into(), entry_type.into());
    if let Some(u) = loc.user {
        d.insert("user".into(), u.into());
    }
    if loc.local {
        if let Some(t) = &accessed {
            d.insert("last_visit_local".into(), t.clone().into());
        }
    } else if let Some(t) = &accessed {
        d.insert("last_visit".into(), t.clone().into());
    }
    if loc.entry_type != "visited" && !loc.local {
        if let Some(t) = &modified {
            d.insert("last_modified".into(), t.clone().into());
        }
    }
    if let Some(h) = le32(rec, 84).filter(|&h| h > 0) {
        d.insert("visits".into(), h.into());
    }
    match loc.entry_type {
        "visited" | "daily/weekly history" => {
            if let Some(t) = title(data) {
                d.insert("title".into(), t.into());
            }
        }
        "cached file" => {
            if let Some(size) = le32(rec, 32).filter(|&s| s > 0) {
                d.insert("size".into(), size.into());
            }
            if let Some(name) = le32(rec, 60)
                .filter(|&o| o > 0)
                .and_then(|o| ansi(rec, o as usize))
            {
                d.insert("cached_file".into(), name.into());
            }
            let headers = String::from_utf8_lossy(data);
            if let Some(first) = headers.lines().next().filter(|l| l.starts_with("HTTP/")) {
                d.insert("response".into(), first.trim().to_string().into());
            }
            if let Some(ct) = headers
                .lines()
                .find_map(|l| l.strip_prefix("Content-Type:"))
            {
                d.insert("content_type".into(), ct.trim().to_string().into());
            }
        }
        _ => {}
    }
    if !live {
        d.insert(
            "state".into(),
            "recovered (block no longer allocated)".into(),
        );
    }
    row.occurred = d
        .get("last_visit")
        .or_else(|| d.get("last_visit_local"))
        .or_else(|| d.get("last_modified"))
        .and_then(|v| v.as_str().map(str::to_string));
    Some(row)
}

#[cfg(test)]
mod tests;

/// The same records for "Navigateurs web": the visits as `browsers.history`
/// rows (Internet Explorer's history next to the other browsers'), the cached
/// files as `browsers.http_cache` rows. The Windows artefact keeps its own
/// rows (`internet_history`).
pub(super) fn browser_rows(rows: &[NewArtifact]) -> Vec<NewArtifact> {
    let text = |r: &NewArtifact, k: &str| r.data.get(k).and_then(|v| v.as_str()).map(String::from);
    rows.iter()
        .filter_map(|r| {
            let entry = text(r, "entry_type")?;
            let mut out = NewArtifact {
                kind: match entry.as_str() {
                    "visited" | "daily/weekly history" => "browsers.history",
                    "cached file" => "browsers.http_cache",
                    _ => return None,
                }
                .into(),
                title: r.title.clone(),
                occurred: r.occurred.clone(),
                origin_locator: r.origin_locator.clone(),
                ..Default::default()
            };
            let d = &mut out.data;
            d.insert("web_browser".into(), "Internet Explorer".into());
            d.insert("profile".into(), text(r, "user").unwrap_or_default().into());
            for k in [
                "url",
                "title",
                "visits",
                "size",
                "content_type",
                "last_modified",
            ] {
                if let Some(v) = r.data.get(k) {
                    d.insert(k.into(), v.clone());
                }
            }
            if out.kind == "browsers.history" {
                for (from, to) in [
                    ("last_visit", "visit_time"),
                    ("last_visit_local", "visit_time_local"),
                ] {
                    if let Some(v) = r.data.get(from) {
                        d.insert(to.into(), v.clone());
                    }
                }
                d.insert("container".into(), format!("index.dat ({entry})").into());
            } else {
                if let Some(v) = r.data.get("last_visit") {
                    d.insert("last_fetched".into(), v.clone());
                }
                if let Some(status) =
                    text(r, "response").and_then(|l| l.split_whitespace().nth(1).map(String::from))
                {
                    d.insert("status".into(), status.into());
                }
            }
            Some(out)
        })
        .collect()
}

#[cfg(test)]
mod browser_tests {
    use super::*;

    #[test]
    fn visits_and_cached_files_are_the_browsers_rows_too() {
        let row = |entry: &str, extra: &[(&str, &str)]| {
            let mut r = NewArtifact {
                kind: "internet_history".into(),
                title: Some("https://a.example/".into()),
                ..Default::default()
            };
            r.data.insert("url".into(), "https://a.example/".into());
            r.data.insert("entry_type".into(), entry.into());
            r.data.insert("user".into(), "bob".into());
            for (k, v) in extra {
                r.data.insert((*k).into(), (*v).into());
            }
            r
        };
        let rows = [
            row(
                "visited",
                &[("last_visit", "2010-01-02 03:04:05"), ("title", "A")],
            ),
            row(
                "cached file",
                &[
                    ("response", "HTTP/1.1 200 OK"),
                    ("content_type", "image/gif"),
                    ("last_visit", "2010-01-02 03:04:06"),
                ],
            ),
            row("cookie", &[]),
        ];
        let b = browser_rows(&rows);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].kind, "browsers.history");
        assert_eq!(b[0].data["visit_time"], "2010-01-02 03:04:05");
        assert_eq!(b[0].data["profile"], "bob");
        assert_eq!(b[0].data["web_browser"], "Internet Explorer");
        assert_eq!(b[1].kind, "browsers.http_cache");
        assert_eq!(b[1].data["status"], "200");
        assert_eq!(b[1].data["last_fetched"], "2010-01-02 03:04:06");
    }
}
