//! Jump lists: the lists Explorer keeps per application of the files and
//! locations it opened. `*.automaticDestinations-ms` is an OLE2 file with a
//! `DestList` stream (path, last use, access count, pin) and one shortcut
//! (LNK) stream per entry; `*.customDestinations-ms` is a run of shortcuts.
//! Layouts: libyal/dtformats, "Jump lists format" (`docs/artefacts-windows.md`).

use serde_json::Value;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};
use crate::filesystem::ole::Cfb;
use crate::viewer::lnk;

/// Entries at most per list (a damaged count must not run away).
const MAX_ENTRIES: usize = 50_000;

/// The application a jump list belongs to, from the identifier its file is
/// named with (a CRC-64 of the executable's path -- the same for every
/// machine, so these are the well-known ones only).
fn app_name(app_id: &str) -> Option<&'static str> {
    Some(match app_id.to_ascii_lowercase().as_str() {
        "1b4dd67f29cb1962" | "f01b4d95cf55d32a" => "Windows Explorer",
        "5f7b5f1e01b83767" => "Quick Access",
        "9b9cdc69c1c24e2b" => "Notepad (64-bit)",
        "7e4dca80246863e3" => "Control Panel",
        "1bc392b8e104a00e" => "Remote Desktop Connection",
        "5d696d521de238c3" => "Google Chrome",
        _ => return None,
    })
}

fn app_id_of(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.split('.').next().unwrap_or("").to_string()
}

/// What one shortcut says, in the artefact's columns.
pub(super) fn link_columns(link: &[u8], row: &mut NewArtifact) {
    let Some(groups) = lnk::parse(link) else {
        return;
    };
    let get = |g: &str, c: &str| -> Option<String> {
        groups
            .iter()
            .find(|(n, _)| n == g)?
            .1
            .iter()
            .find(|(k, _)| k == c)
            .map(|(_, v)| v.clone())
    };
    let d = &mut row.data;
    let mut put = |col: &str, v: Option<String>| {
        if let Some(v) = v {
            d.insert(col.into(), Value::String(v));
        }
    };
    put(
        "linked_path",
        get("lnkTarget", "localPath")
            .or_else(|| get("lnkTarget", "networkShare"))
            .or_else(|| get("lnkTarget", "idListPath"))
            .or_else(|| get("lnkTarget", "environmentTarget"))
            .or_else(|| get("lnkTarget", "relativePath")),
    );
    put("arguments", get("lnkTarget", "arguments"));
    put("volume_label", get("lnkVolume", "volumeLabel"));
    put("volume_serial", get("lnkVolume", "volumeSerial"));
    put("target_created", get("lnk", "targetCreated"));
    put("target_modified", get("lnk", "targetModified"));
    put("target_accessed", get("lnk", "targetAccessed"));
    if row.title.is_none() {
        row.title = d
            .get("linked_path")
            .and_then(|v| v.as_str())
            .map(String::from);
    }
}

fn base_row(app_id: &str, kind: &str) -> NewArtifact {
    let mut row = NewArtifact {
        kind: "jump_lists".into(),
        ..Default::default()
    };
    row.data.insert("app_id".into(), app_id.into());
    if let Some(n) = app_name(app_id) {
        row.data.insert("app_name".into(), n.into());
    }
    row.data.insert("jump_list_kind".into(), kind.into());
    row
}

/// The `DestList` entries: `(entry number, last modified, pin status,
/// access count, hostname, path)`.
pub(super) struct DestEntry {
    pub(super) number: u32,
    pub(super) modified: Option<String>,
    pub(super) pinned: bool,
    pub(super) accesses: Option<u32>,
    pub(super) hostname: String,
    pub(super) path: String,
}

pub(super) fn dest_list(b: &[u8]) -> Vec<DestEntry> {
    let mut out = Vec::new();
    let (Some(version), Some(count)) = (le32(b, 0), le32(b, 4)) else {
        return out;
    };
    // Version 1 (Windows 7): the path size is at 112; later: at 128.
    let (path_size_at, extra_tail) = if version == 1 { (112, 0) } else { (128, 4) };
    let mut pos = 32usize;
    for _ in 0..(count as usize).min(MAX_ENTRIES) {
        let Some(chars) = le16(b, pos + path_size_at) else {
            break;
        };
        let text_at = pos + path_size_at + 2;
        let Some(raw) = b.get(text_at..text_at + chars as usize * 2) else {
            break;
        };
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let hostname: String = b
            .get(pos + 72..pos + 88)
            .unwrap_or(&[])
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as char)
            .collect();
        out.push(DestEntry {
            number: le32(b, pos + 88).unwrap_or(0),
            modified: le64(b, pos + 100).and_then(filetime_utc),
            pinned: le32(b, pos + 108).is_some_and(|p| p != 0xFFFF_FFFF),
            accesses: (version != 1).then(|| le32(b, pos + 116)).flatten(),
            hostname,
            path: String::from_utf16_lossy(&units),
        });
        pos = text_at + chars as usize * 2 + extra_tail;
    }
    out
}

pub fn automatic(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let app_id = app_id_of(input.path);
    let cfb = Cfb::open(input.source.clone()).map_err(|e| e.to_string())?;
    let list = cfb.read("/DestList").unwrap_or_default();
    let mut rows = Vec::new();
    for e in dest_list(&list) {
        let mut row = base_row(&app_id, "automatic");
        row.occurred = e.modified.clone();
        row.origin_locator = Some(format!("DestList entry {:x}", e.number));
        if !e.path.is_empty() {
            row.title = Some(e.path.clone());
        }
        let d = &mut row.data;
        if let Some(m) = &e.modified {
            d.insert("last_modified".into(), m.clone().into());
        }
        if let Some(n) = e.accesses {
            d.insert("access_count".into(), n.into());
        }
        d.insert("pinned".into(), if e.pinned { "yes" } else { "no" }.into());
        if !e.hostname.is_empty() {
            d.insert("hostname".into(), e.hostname.into());
        }
        d.insert("entry_id".into(), format!("{:x}", e.number).into());
        // The DestList path is what was opened; the shortcut adds the rest.
        d.insert("linked_path".into(), e.path.clone().into());
        if let Some(link) = cfb.read(&format!("/{:x}", e.number)) {
            link_columns(&link, &mut row);
        }
        rows.push(row);
    }
    // A list nobody wrote a DestList for: its shortcut streams alone.
    if rows.is_empty() {
        for entry in cfb
            .entries
            .iter()
            .filter(|e| e.kind == crate::filesystem::ole::STREAM)
        {
            let name = entry.path.trim_start_matches('/');
            // Shortcut streams are named by their entry number (hex).
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(link) = cfb.read(&entry.path) {
                let mut row = base_row(&app_id, "automatic");
                row.origin_locator = Some(format!("stream {name}"));
                link_columns(&link, &mut row);
                if row.data.contains_key("linked_path") {
                    row.occurred = row
                        .data
                        .get("target_modified")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    rows.push(row);
                }
            }
        }
    }
    Ok(rows)
}

/// The shortcuts of a custom list: each starts with the LNK header, and runs
/// to the next one (or the `0xbabffbab` footer).
pub fn custom(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let app_id = app_id_of(input.path);
    let bytes = input
        .source
        .read_range(0..input.source.len().min(64 << 20))
        .map_err(|e| e.to_string())?;
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 20 <= bytes.len() && starts.len() < MAX_ENTRIES {
        if lnk::is_lnk(&bytes[i..]) {
            starts.push(i);
            i += 76;
        } else {
            i += 1;
        }
    }
    let mut rows = Vec::new();
    for (n, &s) in starts.iter().enumerate() {
        let end = starts.get(n + 1).copied().unwrap_or(bytes.len());
        let mut row = base_row(&app_id, "custom");
        row.origin_locator = Some(format!("offset {s}"));
        link_columns(&bytes[s..end], &mut row);
        if row.data.contains_key("linked_path") {
            row.occurred = row
                .data
                .get("target_modified")
                .and_then(|v| v.as_str())
                .map(String::from);
            rows.push(row);
        }
    }
    Ok(rows)
}
