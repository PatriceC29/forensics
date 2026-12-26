//! Registry hives in the file viewer, laid out like Regedit (read-only): a
//! tree of keys and, for the key selected, its values -- name, type, data --,
//! the selected value's bytes and what they can mean, and a search of key
//! names, value names and data. Read by `crate::registry`. The transaction
//! logs beside a hive are not applied here (the viewer is given the file
//! alone; the artefact readers do): a hive that was being written says so.
//!
//! The viewer's own rendering ([`RegistryViewer`]) is only the hive's
//! description: the keys and values are fetched as the reader opens them
//! ([`list_key`], [`value_detail`], [`find`]; the application keeps the parsed
//! hive), because a real hive holds hundreds of thousands of keys.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::filetime_utc;
use crate::registry::{Hive, Key, Value};

/// Subkeys and values of one key listed at most (the rest is counted).
const MAX_LISTED: usize = 5_000;
const MAX_LISTED_VALUES: usize = 20_000;
/// Characters of a value's data shown in the list.
const MAX_PREVIEW: usize = 300;
/// Bytes of a value shown in its detail (the rest is counted).
const MAX_DETAIL: usize = 64 * 1024;
/// Results of a search kept, keys looked at and time spent at most.
const MAX_HITS: usize = 1_000;
const MAX_VISITED: usize = 10_000_000;
const SEARCH_BUDGET: Duration = Duration::from_secs(30);

pub struct RegistryViewer;

/// A key as the tree and the list show it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    pub name: String,
    /// From the root, `\`-separated (`""` for the root).
    pub path: String,
    /// Naive UTC.
    pub last_written: Option<String>,
    pub subkey_count: u32,
    pub value_count: u32,
}

/// A value as the list shows it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ValueInfo {
    /// `""` is the key's default value.
    pub name: String,
    /// `REG_SZ`, `REG_DWORD`...
    pub kind: String,
    pub size: usize,
    /// The data as text (strings as they are, numbers in decimal, binary in
    /// hexadecimal), abridged.
    pub preview: String,
}

/// A key opened: itself, its subkeys and its values.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyListing {
    pub key: KeyInfo,
    pub subkeys: Vec<KeyInfo>,
    pub values: Vec<ValueInfo>,
    /// Subkeys and values the key has beyond what is listed.
    pub more_subkeys: u32,
    pub more_values: u32,
}

/// One value, whole: its bytes (as hexadecimal, up to `MAX_DETAIL`) and the
/// readings that fit them.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ValueDetail {
    pub name: String,
    pub kind: String,
    pub size: usize,
    pub hex: String,
    /// More bytes than `hex` holds.
    pub truncated: bool,
    /// `(label, text)`: what the bytes read as (a number, a date, a GUID,
    /// UTF-16 text...), none of it stored as such.
    pub readings: Vec<(String, String)>,
}

/// A search hit: a key, a value of it or its data matched.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FindHit {
    pub path: String,
    /// The value, for a hit on a value's name or data (`""` is the default).
    pub value: Option<String>,
    /// `key`, `value` or `data`.
    pub matched: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FindResult {
    pub hits: Vec<FindHit>,
    /// The search stopped early (too many hits, keys or too long): the list
    /// is not all there is.
    pub partial: bool,
    pub visited: usize,
}

/// What to look for.
#[derive(Debug, Clone, Copy)]
pub struct FindWhat {
    pub keys: bool,
    pub values: bool,
    pub data: bool,
}

fn abridged(s: String) -> String {
    if s.chars().count() > MAX_PREVIEW {
        let mut t: String = s.chars().take(MAX_PREVIEW).collect();
        t.push('…');
        t
    } else {
        s
    }
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}\\{name}")
    }
}

fn key_info(k: &Key, path: String) -> KeyInfo {
    KeyInfo {
        name: k.name.clone(),
        path,
        last_written: k.last_written.clone(),
        subkey_count: k.subkey_count,
        value_count: k.value_count,
    }
}

/// The hive `source` (a file named `name`), with the transaction logs beside
/// it applied when it was not cleanly closed and the volume has them.
pub fn open_with_siblings(
    source: &dyn DataSource,
    name: &str,
    siblings: &super::Siblings,
) -> Result<Hive, ForensicsError> {
    let logs: Vec<Arc<dyn DataSource>> = [".LOG1", ".LOG2", ".LOG"]
        .iter()
        .filter_map(|ext| siblings.open(&format!("{name}{ext}")))
        .collect();
    let refs: Vec<&dyn DataSource> = logs.iter().map(|l| l.as_ref()).collect();
    Hive::open_with_logs(source, &refs)
}

/// The root key, as the tree's first node.
pub fn root_info(h: &Hive) -> Option<KeyInfo> {
    h.root().map(|r| key_info(&r, String::new()))
}

/// The key at `path` (`""`: the root) with its subkeys by name and its
/// values by name (the default value first), or `None` when there is no
/// such key.
pub fn list_key(h: &Hive, path: &str) -> Option<KeyListing> {
    let key = h.key(path)?;
    let canonical = canonical_path(h, path);
    let mut subs = h.subkeys(&key);
    subs.sort_by_key(|k| k.name.to_lowercase());
    let more_subkeys = subs.len().saturating_sub(MAX_LISTED) as u32;
    let subkeys = subs
        .iter()
        .take(MAX_LISTED)
        .map(|k| key_info(k, join(&canonical, &k.name)))
        .collect();
    let mut vals = h.values(&key);
    vals.sort_by_key(|v| (!v.name.is_empty(), v.name.to_lowercase()));
    let more_values = vals.len().saturating_sub(MAX_LISTED_VALUES) as u32;
    let values = vals
        .iter()
        .take(MAX_LISTED_VALUES)
        .map(|v| ValueInfo {
            name: v.name.clone(),
            kind: v.kind_name().to_string(),
            size: v.data.len(),
            preview: abridged(v.display()),
        })
        .collect();
    Some(KeyListing {
        key: key_info(&key, canonical),
        subkeys,
        values,
        more_subkeys,
        more_values,
    })
}

/// `path` with each key's own spelling (the registry ignores case; the tree
/// shows, and a copied path keeps, the names as stored).
fn canonical_path(h: &Hive, path: &str) -> String {
    let mut key = match h.root() {
        Some(k) => k,
        None => return path.to_string(),
    };
    let mut out = String::new();
    for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
        match h.subkey(&key, part) {
            Some(k) => {
                out = join(&out, &k.name);
                key = k;
            }
            None => return path.to_string(),
        }
    }
    out
}

/// Whether `ft` reads as a date between 1980 and 2100.
fn plausible_filetime(ft: u64) -> bool {
    (119_600_064_000_000_000..157_766_400_000_000_000).contains(&ft)
}

/// A Windows GUID in braces from 16 bytes.
fn guid(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.try_into().ok()?;
    Some(format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// Printable text in `b`: UTF-16LE, or single-byte ASCII.
fn text_of(b: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let printable = |s: &str| {
        let n = s.chars().count();
        n >= 3 && s.chars().filter(|c| !c.is_control()).count() * 10 >= n * 9
    };
    if b.len() >= 4 && b.len().is_multiple_of(2) {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            let s = s.trim_end_matches('\0').to_string();
            if printable(&s) {
                out.push(("UTF-16 text".to_string(), abridged(s)));
            }
        }
    }
    if b.len() >= 3
        && b.iter()
            .all(|&c| c == 0 || (0x20..0x7f).contains(&c) || c == b'\t' || c == b'\r' || c == b'\n')
    {
        let s = String::from_utf8_lossy(b)
            .trim_end_matches('\0')
            .to_string();
        if printable(&s) {
            out.push(("ASCII text".to_string(), abridged(s)));
        }
    }
    out
}

fn readings(v: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    match v.kind {
        1 | 2 | 6 => {
            if let Some(s) = v.as_string() {
                out.push(("text".into(), abridged(s)));
            }
        }
        7 => {
            if let Some(list) = v.as_multi_string() {
                out.push(("strings".into(), abridged(list.join("\n"))));
            }
        }
        4 | 5 => {
            if let Some(n) = v.as_u32() {
                out.push(("decimal".into(), n.to_string()));
                out.push(("hexadecimal".into(), format!("{n:#010x}")));
                // A number of seconds since 1970 in the recent decades.
                if (946_684_800..4_102_444_800).contains(&n) {
                    if let Some(date) = crate::dates::text(i64::from(n)) {
                        out.push(("as a Unix time (UTC)".into(), date));
                    }
                }
            }
        }
        11 => {
            if let Some(n) = v.as_u64() {
                out.push(("decimal".into(), n.to_string()));
                out.push(("hexadecimal".into(), format!("{n:#018x}")));
                if plausible_filetime(n) {
                    if let Some(d) = filetime_utc(n) {
                        out.push(("as a FILETIME (UTC)".into(), d));
                    }
                }
            }
        }
        _ => {}
    }
    // What a binary value may hold, whatever its declared type.
    if !matches!(v.kind, 1 | 2 | 6 | 7) {
        match v.data.len() {
            4 if !matches!(v.kind, 4 | 5) => {
                let n = u32::from_le_bytes([v.data[0], v.data[1], v.data[2], v.data[3]]);
                out.push(("as a 32-bit number".into(), format!("{n} ({n:#010x})")));
            }
            8 if v.kind != 11 => {
                let n = u64::from_le_bytes(v.data[..8].try_into().unwrap_or([0; 8]));
                if plausible_filetime(n) {
                    if let Some(d) = filetime_utc(n) {
                        out.push(("as a FILETIME (UTC)".into(), d));
                    }
                }
                out.push(("as a 64-bit number".into(), n.to_string()));
            }
            16 => {
                if let Some(g) = guid(&v.data) {
                    out.push(("as a GUID".into(), g));
                }
            }
            _ => {}
        }
        out.extend(text_of(&v.data));
    }
    out
}

/// The value `name` of the key at `path`, whole.
pub fn value_detail(h: &Hive, path: &str, name: &str) -> Option<ValueDetail> {
    let key = h.key(path)?;
    let v = h.value(&key, name)?;
    let shown = &v.data[..v.data.len().min(MAX_DETAIL)];
    Some(ValueDetail {
        name: v.name.clone(),
        kind: v.kind_name().to_string(),
        size: v.data.len(),
        hex: shown.iter().map(|b| format!("{b:02x}")).collect(),
        truncated: v.data.len() > shown.len(),
        readings: readings(&v),
    })
}

/// What of a value a search looks into: its text, number or bytes' text.
fn searchable(v: &Value) -> String {
    let mut s = String::new();
    if let Some(t) = v.as_string() {
        s.push_str(&t);
    } else if let Some(l) = v.as_multi_string() {
        s.push_str(&l.join("\n"));
    } else if matches!(v.kind, 4 | 5 | 11) {
        if let Some(n) = v.as_u64() {
            s.push_str(&format!("{n} {n:#x}"));
        }
    } else {
        // A binary value holding text, UTF-16 or single-byte.
        for (_, t) in text_of(&v.data) {
            s.push_str(&t);
            s.push('\n');
        }
    }
    s
}

/// Looks for `needle` (no case) in the key names, value names and data below
/// the key at `from` (itself included), depth first in name order. At most
/// `MAX_HITS` hits, `MAX_VISITED` keys and `SEARCH_BUDGET` of time: the
/// result says when it stopped before the end.
pub fn find(h: &Hive, from: &str, needle: &str, what: FindWhat) -> FindResult {
    let started = Instant::now();
    let needle = needle.to_lowercase();
    let mut result = FindResult {
        hits: Vec::new(),
        partial: false,
        visited: 0,
    };
    if needle.is_empty() {
        return result;
    }
    let Some(start) = h.key(from) else {
        return result;
    };
    let mut stack = vec![(start, canonical_path(h, from), 0usize)];
    while let Some((key, path, depth)) = stack.pop() {
        result.visited += 1;
        if result.visited > MAX_VISITED
            || result.hits.len() >= MAX_HITS
            || (result.visited.is_multiple_of(256) && started.elapsed() > SEARCH_BUDGET)
        {
            result.partial = true;
            break;
        }
        if what.keys && key.name.to_lowercase().contains(&needle) {
            result.hits.push(FindHit {
                path: path.clone(),
                value: None,
                matched: "key",
            });
        }
        if (what.values || what.data) && key.value_count > 0 {
            for v in h.values(&key) {
                if result.hits.len() >= MAX_HITS {
                    result.partial = true;
                    break;
                }
                if what.values && v.name.to_lowercase().contains(&needle) {
                    result.hits.push(FindHit {
                        path: path.clone(),
                        value: Some(v.name.clone()),
                        matched: "value",
                    });
                } else if what.data && searchable(&v).to_lowercase().contains(&needle) {
                    result.hits.push(FindHit {
                        path: path.clone(),
                        value: Some(v.name.clone()),
                        matched: "data",
                    });
                }
            }
        }
        if depth < crate::registry::MAX_DEPTH && key.subkey_count > 0 {
            let mut kids = h.subkeys(&key);
            // Popped last-first: name order.
            kids.sort_by_key(|k| std::cmp::Reverse(k.name.to_lowercase()));
            for k in kids {
                let p = join(&path, &k.name);
                stack.push((k, p, depth + 1));
            }
        }
    }
    result
}

impl ViewerProvider for RegistryViewer {
    fn name(&self) -> &'static str {
        "registry"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(b"regf")
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Ok(hive) = open_with_siblings(source.as_ref(), name, &options.siblings) else {
            return Ok(None);
        };
        let Some(root) = root_info(&hive) else {
            return Ok(None);
        };
        Ok(Some(ViewerOutput::content(
            "registry",
            ViewerContent::Registry {
                hive_name: hive.name.clone(),
                last_written: hive.last_written.clone(),
                version: format!("1.{}", hive.minor),
                dirty: hive.dirty,
                logs_applied: hive.recovery.as_ref().map_or(0, |r| r.applied),
                root,
            },
            0,
            1,
            Vec::new(),
        )))
    }
}

#[cfg(test)]
mod tests;
