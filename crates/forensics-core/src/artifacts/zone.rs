//! The "Mark of the Web": when a browser, a mail client or an archive tool
//! saves a file that came from outside, Windows (or the program) attaches a
//! `Zone.Identifier` alternate data stream to it --
//!
//! ```text
//! [ZoneTransfer]
//! ZoneId=3
//! ReferrerUrl=https://example.org/page
//! HostUrl=https://example.org/files/report.pdf
//! ```
//!
//! -- the security zone (3: the Internet) and, from most browsers, the page
//! and the address it was downloaded from: **where a file came from**, kept
//! as long as the file is on an NTFS volume. One row per stream. The stream
//! has no dates of its own; the file's (its creation is when it was saved)
//! are added when the rows are stored.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// A stream is a few hundred bytes.
const MAX_BYTES: u64 = 64 << 10;

/// The ending of a stream's path (`/<file>/:Zone.Identifier`).
pub(super) const SUFFIX: &str = "/:zone.identifier";

fn zone_name(id: u32) -> String {
    match id {
        0 => "My Computer (0)".into(),
        1 => "Local intranet (1)".into(),
        2 => "Trusted sites (2)".into(),
        3 => "Internet (3)".into(),
        4 => "Restricted sites (4)".into(),
        n => format!("zone {n}"),
    }
}

/// The host of a URL (`https://user@host:8080/path` -> `host`).
fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = host.rsplit_once(':').map_or(host, |(h, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    let mut in_section = false;
    let mut found = false;
    let mut zone = None;
    let (mut referrer, mut host_url, mut app) = (None, None, None);
    let mut other: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
            found |= in_section;
            continue;
        }
        let (true, Some((key, value))) = (in_section, line.split_once('=')) else {
            continue;
        };
        let value = value.trim().to_string();
        match key.trim().to_ascii_lowercase().as_str() {
            "zoneid" => zone = value.parse::<u32>().ok(),
            "referrerurl" => referrer = Some(value),
            "hosturl" => host_url = Some(value),
            "lastwriterpackagefamilyname" => app = Some(value),
            _ if !value.is_empty() => other.push(format!("{}={value}", key.trim())),
            _ => {}
        }
    }
    if !found {
        // Not a zone stream (a stray `Zone.Identifier` of another content).
        return Ok(Vec::new());
    }
    let file = input
        .path
        .get(..input.path.len().saturating_sub(SUFFIX.len()))
        .unwrap_or(input.path)
        .to_string();
    let name = file.rsplit(['/', '\\']).next().unwrap_or(&file).to_string();
    let mut row = NewArtifact {
        kind: "zone_identifier".into(),
        title: Some(name),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("file".into(), file.into());
    if let Some(z) = zone {
        d.insert("zone".into(), zone_name(z).into());
    }
    if let Some(host) = host_url.as_deref().and_then(host_of) {
        d.insert("host".into(), host.into());
    }
    for (key, value) in [
        ("referrer_url", referrer),
        ("host_url", host_url),
        ("app", app),
    ] {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            d.insert(key.into(), v.into());
        }
    }
    if !other.is_empty() {
        d.insert("other".into(), other.join("; ").into());
    }
    Ok(vec![row])
}
