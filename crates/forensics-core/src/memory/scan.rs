//! What can be read in the bytes of a memory image without knowing its operating
//! system's structures: strings (URLs, e-mail addresses, IPv4 addresses, Windows
//! paths, SIDs, secrets), the symbol references of loaded modules (`RSDS`: the
//! PDB's GUID, age and path) and the headers of the executables mapped in it
//! (`MZ`/`PE`). It is what every memory tool does first, and what still works on
//! a dump whose kernel structures are out of reach (a dump cut short, a build the
//! tool does not know).
//!
//! The image is read in chunks by several threads (the work is CPU bound: the
//! disk gives the bytes far faster than the strings are searched); each chunk
//! keeps what it finds, the chunks are merged by address. A value is reported
//! once, with how many times it was seen and where it was first (the lowest
//! address) -- an image holds the same URL thousands of times. **Bounded**: a
//! class keeps at most [`CAP`] distinct values (`Findings::truncated` says so),
//! a string is cut at [`MAX_STRING`] characters, nothing is sized by the
//! image's content.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use aho_corasick::AhoCorasick;
use regex::Regex;

use super::carve::{self, Media};
use super::mft::{self, Record as MftRecord};
use crate::datasource::DataSource;

/// Bytes read and searched at a time (a multiple of the page size).
const CHUNK: u64 = 16 << 20;
/// What is read beyond a chunk so that a string crossing its end is whole.
const OVERLAP: u64 = 16 << 10;
/// What is read before a chunk, to tell a string that began before it (kept by
/// the previous chunk) from one that begins in it.
const LEAD: u64 = 2;
/// The shortest string looked at, in characters.
const MIN_STRING: usize = 6;
/// The longest string looked at: a longer run is cut.
pub const MAX_STRING: usize = 4096;
/// Distinct values a class keeps.
pub const CAP: usize = 200_000;
/// Distinct media files kept.
pub const MAX_MEDIA_ROWS: usize = 50_000;
/// Distinct `$MFT` records kept.
pub const MAX_MFT_ROWS: usize = 500_000;

/// How many [`Class`]es there are.
const NCLASS: usize = 7;

/// The kinds of value looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Url,
    Email,
    Ip,
    Path,
    Sid,
    Secret,
    /// A Tor hidden service (`<16 or 56 characters>.onion`).
    Onion,
}

impl Class {
    fn index(self) -> usize {
        self as usize
    }
}

/// What is looked for (the user may ask for some only).
#[derive(Debug, Clone, Copy, Default)]
pub struct Wanted {
    pub classes: [bool; NCLASS],
    pub symbols: bool,
    pub executables: bool,
    /// Pictures, sound, video and documents ([`super::carve`]).
    pub media: bool,
    /// `$MFT` records ([`super::mft`]).
    pub mft: bool,
}

impl Wanted {
    pub fn all() -> Self {
        Self {
            classes: [true; NCLASS],
            symbols: true,
            executables: true,
            media: true,
            mft: true,
        }
    }

    pub fn wants(&self, class: Class) -> bool {
        self.classes[class.index()]
    }

    fn any_string(&self) -> bool {
        self.classes.iter().any(|c| *c)
    }
}

/// A value found.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub value: String,
    /// Where it was first seen (the lowest address).
    pub address: u64,
    pub count: u64,
    /// Stored as UTF-16 (else ASCII).
    pub wide: bool,
    /// What kind of value (a secret's label: `Basic`, `JWT`, `password`...).
    pub label: String,
    /// What the value says once decoded (a Basic header's `user:password`, a
    /// JWT's claims).
    pub detail: String,
}

/// A `RSDS` record: what identifies a module's PDB.
#[derive(Debug, Clone, PartialEq)]
pub struct Symbol {
    pub guid: String,
    pub age: u32,
    pub pdb: String,
    pub address: u64,
    pub count: u64,
}

impl Symbol {
    /// The symbol server's key.
    pub fn key(&self) -> String {
        format!(
            "{}{:X}",
            self.guid.replace('-', "").to_uppercase(),
            self.age
        )
    }
}

/// The header of a Portable Executable found in memory.
#[derive(Debug, Clone, PartialEq)]
pub struct Executable {
    pub address: u64,
    pub count: u64,
    pub machine: u16,
    pub characteristics: u16,
    pub linked: u32,
    pub entry_point: u32,
    pub image_size: u32,
    pub subsystem: u16,
    pub sections: Vec<String>,
}

impl Executable {
    pub fn is_dll(&self) -> bool {
        self.characteristics & 0x2000 != 0
    }

    /// A kernel-mode image (native subsystem) is a driver.
    pub fn is_driver(&self) -> bool {
        self.subsystem == 1
    }

    pub fn machine_name(&self) -> &'static str {
        match self.machine {
            0x014c => "x86",
            0x8664 => "x64",
            0x01c4 => "ARM",
            0xaa64 => "ARM64",
            _ => "?",
        }
    }
}

/// Everything found.
#[derive(Debug, Default)]
pub struct Findings {
    classes: [Vec<Hit>; NCLASS],
    pub symbols: Vec<Symbol>,
    pub executables: Vec<Executable>,
    pub media: Vec<Media>,
    pub mft: Vec<MftRecord>,
    /// A class that met more distinct values than it keeps.
    truncated: [bool; NCLASS],
    /// Bytes looked at.
    pub scanned: u64,
    /// More distinct files were found than are kept.
    pub media_truncated: bool,
    /// The scan was stopped before the end.
    pub cancelled: bool,
}

impl Findings {
    pub fn hits(&self, class: Class) -> &[Hit] {
        &self.classes[class.index()]
    }

    pub fn truncated(&self, class: Class) -> bool {
        self.truncated[class.index()]
    }
}

struct Patterns {
    url: Regex,
    email: Regex,
    ip: Regex,
    path: Regex,
    sid: Regex,
    basic: Regex,
    jwt: Regex,
    pem: Regex,
    labelled: Regex,
    onion: Regex,
    markers: AhoCorasick,
    media: AhoCorasick,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        url: Regex::new(r#"(?i)\b(?:https?|ftp|wss?|sftp|smb)://[^\s"'<>\\^`{}|\x00-\x1f]{3,2000}"#)
            .expect("url"),
        email: Regex::new(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,6}\.[A-Za-z]{2,24}")
            .expect("email"),
        ip: Regex::new(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}").expect("ip"),
        path: Regex::new(r#"[A-Za-z]:\\[^\x00-\x1f"*<>?|/]{3,260}"#).expect("path"),
        sid: Regex::new(r"\bS-1-[0-9]{1,2}(?:-[0-9]{1,10}){1,15}\b").expect("sid"),
        basic: Regex::new(r"(?i)\bAuthorization:\s*(Basic|Bearer)\s+([A-Za-z0-9+/=._~\-]{8,2000})")
            .expect("basic"),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}")
            .expect("jwt"),
        pem: Regex::new(r"-----BEGIN [A-Z ]{0,24}PRIVATE KEY-----").expect("pem"),
        labelled: Regex::new(
            r#"(?i)\b(passw(?:or)?d|pwd|secret|api[_\-]?key|(?:access[_\-]?)?token)\b\s*[=:]\s*(?:"([^"]{3,100})"|'([^']{3,100})'|([^\s&;,"'<>]{4,100}))"#,
        )
        .expect("labelled"),
        // A host name of a hidden service: the name is base32.
        onion: Regex::new(r"(?i)(?:^|[^a-z0-9.\-])([a-z2-7]{8,56})\.onion").expect("onion"),
        media: AhoCorasick::new(carve::SIGNATURES).expect("media"),
        markers: AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "authorization",
                "eyj",
                "-----begin",
                "passw",
                "pwd",
                "secret",
                "token",
                "api_key",
                "apikey",
                "api-key",
            ])
            .expect("markers"),
    })
}

/// What one thread keeps while it reads its chunks.
#[derive(Default)]
struct Local {
    maps: [HashMap<String, Hit>; NCLASS],
    truncated: [bool; NCLASS],
    symbols: HashMap<String, Symbol>,
    executables: HashMap<(u16, u32, u32, u32, u16, String), Executable>,
    media: HashMap<(&'static str, u64, [u8; 32]), Media>,
    media_truncated: bool,
    mft: HashMap<(u64, u16, String, u64), MftRecord>,
}

impl Local {
    fn note(
        &mut self,
        class: Class,
        value: &str,
        address: u64,
        wide: bool,
        label: &str,
        detail: &str,
    ) {
        let map = &mut self.maps[class.index()];
        if let Some(hit) = map.get_mut(value) {
            hit.count += 1;
            if address < hit.address {
                hit.address = address;
                hit.wide = wide;
            }
            return;
        }
        if map.len() >= CAP {
            self.truncated[class.index()] = true;
            return;
        }
        map.insert(
            value.to_string(),
            Hit {
                value: value.to_string(),
                address,
                count: 1,
                wide,
                label: label.to_string(),
                detail: detail.to_string(),
            },
        );
    }
}

/// Searches `source`. `cancel` is asked between chunks, `progress` gets the
/// bytes of each chunk once done.
pub fn scan(
    source: &Arc<dyn DataSource>,
    wanted: Wanted,
    cancel: &(dyn Fn() -> bool + Sync),
    progress: &(dyn Fn(u64) + Sync),
) -> Findings {
    let len = source.len();
    let chunks = len.div_ceil(CHUNK);
    let next = AtomicU64::new(0);
    let stopped = AtomicU64::new(0);
    let merged: Mutex<Vec<Local>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(1, 16)
        .min(chunks.max(1) as usize);
    // Compiled before the threads start: the first use is not raced.
    let _ = patterns();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut local = Local::default();
                let mut buf = Vec::new();
                loop {
                    if cancel() {
                        stopped.store(1, Ordering::Relaxed);
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= chunks {
                        break;
                    }
                    let start = index * CHUNK;
                    let from = start.saturating_sub(LEAD);
                    let to = (start + CHUNK + OVERLAP).min(len);
                    buf.clear();
                    buf.resize((to - from) as usize, 0);
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        match source.read_at(from + filled as u64, &mut buf[filled..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => filled += n,
                        }
                    }
                    buf.truncate(filled);
                    let lead = (start - from) as usize;
                    let end = (CHUNK as usize + lead).min(buf.len());
                    chunk(source.as_ref(), &buf, lead, end, from, &wanted, &mut local);
                    progress((len - start).min(CHUNK));
                }
                merged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(local);
            });
        }
    });
    let locals = merged
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut out = Findings {
        scanned: len,
        cancelled: stopped.load(Ordering::Relaxed) != 0,
        ..Default::default()
    };
    let mut maps: [HashMap<String, Hit>; NCLASS] = Default::default();
    let mut symbols: HashMap<String, Symbol> = HashMap::new();
    let mut executables: HashMap<(u16, u32, u32, u32, u16, String), Executable> = HashMap::new();
    let mut medias: HashMap<(&'static str, u64, [u8; 32]), Media> = HashMap::new();
    let mut records: HashMap<(u64, u16, String, u64), MftRecord> = HashMap::new();
    for local in locals {
        for (key, r) in local.mft {
            match records.get_mut(&key) {
                Some(have) => {
                    have.count += r.count;
                    have.address = have.address.min(r.address);
                    if have.si.is_none() {
                        have.si = r.si;
                    }
                }
                None => {
                    records.insert(key, r);
                }
            }
        }
        out.media_truncated |= local.media_truncated;
        for (key, m) in local.media {
            match medias.get_mut(&key) {
                Some(have) => {
                    have.count += m.count;
                    have.address = have.address.min(m.address);
                }
                None => {
                    medias.insert(key, m);
                }
            }
        }
        for (i, map) in local.maps.into_iter().enumerate() {
            out.truncated[i] |= local.truncated[i];
            for (key, hit) in map {
                match maps[i].get_mut(&key) {
                    Some(have) => {
                        have.count += hit.count;
                        if hit.address < have.address {
                            have.address = hit.address;
                            have.wide = hit.wide;
                        }
                    }
                    None => {
                        maps[i].insert(key, hit);
                    }
                }
            }
        }
        for (key, symbol) in local.symbols {
            match symbols.get_mut(&key) {
                Some(have) => {
                    have.count += symbol.count;
                    have.address = have.address.min(symbol.address);
                }
                None => {
                    symbols.insert(key, symbol);
                }
            }
        }
        for (key, exe) in local.executables {
            match executables.get_mut(&key) {
                Some(have) => {
                    have.count += exe.count;
                    have.address = have.address.min(exe.address);
                }
                None => {
                    executables.insert(key, exe);
                }
            }
        }
    }
    for (i, map) in maps.into_iter().enumerate() {
        let mut hits: Vec<Hit> = map.into_values().collect();
        if hits.len() > CAP {
            out.truncated[i] = true;
            hits.sort_by(|a, b| b.count.cmp(&a.count).then(a.address.cmp(&b.address)));
            hits.truncate(CAP);
        }
        hits.sort_by(|a, b| {
            a.address
                .cmp(&b.address)
                .then_with(|| a.value.cmp(&b.value))
        });
        out.classes[i] = hits;
    }
    out.symbols = symbols.into_values().collect();
    out.symbols
        .sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.pdb.cmp(&b.pdb)));
    out.symbols.truncate(CAP);
    out.executables = executables.into_values().collect();
    out.executables.sort_by_key(|e| e.address);
    out.executables.truncate(CAP);
    // A file found inside another (a thumbnail in a JPEG's metadata) is not one more.
    let mut all: Vec<Media> = medias.into_values().collect();
    all.sort_by_key(|m| (m.address, std::cmp::Reverse(m.size)));
    let mut until = 0u64;
    for m in all {
        if m.address >= until {
            until = m.address + m.size;
            out.media.push(m);
        }
    }
    out.media.truncate(MAX_MEDIA_ROWS);
    out.mft = records.into_values().collect();
    out.mft.sort_by_key(|r| (r.address, r.number));
    out.mft.truncate(MAX_MFT_ROWS);
    out
}

/// One chunk: `buf[lead..end]` is the part whose strings belong to it, `from`
/// the address of `buf[0]`.
fn chunk(
    source: &dyn DataSource,
    buf: &[u8],
    lead: usize,
    end: usize,
    from: u64,
    wanted: &Wanted,
    local: &mut Local,
) {
    if wanted.any_string() {
        ascii_runs(buf, lead, end, from, wanted, local);
        wide_runs(buf, lead, end, from, wanted, local);
    }
    if wanted.symbols {
        for at in memchr::memmem::find_iter(&buf[..end], b"RSDS") {
            if at >= lead {
                symbol(buf, at, from, local);
            }
        }
    }
    if wanted.media {
        media(source, buf, lead, end, from, local);
    }
    if wanted.mft {
        for at in memchr::memmem::find_iter(&buf[..end.min(buf.len())], mft::SIGNATURE) {
            // Records lie on 1 024 boundaries.
            if at < lead || !(from + at as u64).is_multiple_of(mft::RECORD as u64) {
                continue;
            }
            let Some(raw) = buf.get(at..at + mft::RECORD) else {
                continue;
            };
            let Some(r) = mft::parse(raw, from + at as u64) else {
                continue;
            };
            let key = (r.number, r.sequence, r.name.clone(), r.name_times[0]);
            let full = local.mft.len() >= MAX_MFT_ROWS;
            match local.mft.get_mut(&key) {
                Some(have) => {
                    have.count += 1;
                    have.address = have.address.min(r.address);
                    // The copy that has the most (a freed one may have lost its times).
                    if have.si.is_none() {
                        have.si = r.si;
                    }
                }
                None if !full => {
                    local.mft.insert(key, r);
                }
                None => {}
            }
        }
    }
    if wanted.executables {
        // Headers sit at the start of a page: the first one at or after `lead`.
        let mut at = ((4096 - from % 4096) % 4096) as usize;
        if at < lead {
            at += 4096;
        }
        while at < end {
            if buf.get(at..at + 2) == Some(b"MZ") {
                executable(buf, at, from, local);
            }
            at += 4096;
        }
    }
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

fn ascii_runs(buf: &[u8], lead: usize, end: usize, from: u64, wanted: &Wanted, local: &mut Local) {
    let mut i = lead;
    // A run that began in the lead belongs to the previous chunk: skipped whole.
    while i < end && i > 0 && printable(buf[i]) && printable(buf[i - 1]) {
        i += 1;
    }
    while i < end {
        if !printable(buf[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < buf.len() && printable(buf[i]) && i - start < MAX_STRING {
            i += 1;
        }
        if i - start >= MIN_STRING {
            // Printable ASCII is valid UTF-8.
            if let Ok(s) = std::str::from_utf8(&buf[start..i]) {
                analyse(s, from + start as u64, false, wanted, local);
            }
        }
    }
}

fn wide_runs(buf: &[u8], lead: usize, end: usize, from: u64, wanted: &Wanted, local: &mut Local) {
    // Strings are 2-aligned; `lead` keeps the parity of the image's addresses.
    let mut i = lead;
    let pair = |i: usize| buf.get(i + 1) == Some(&0) && buf.get(i).is_some_and(|b| printable(*b));
    // Skip the tail of a run that began before this chunk's part.
    if i >= 2 && i < end {
        while i < end && pair(i) && pair(i - 2) {
            i += 2;
        }
    }
    let mut text = String::new();
    while i < end {
        if !pair(i) {
            i += 2;
            continue;
        }
        let start = i;
        text.clear();
        while pair(i) && text.len() < MAX_STRING {
            text.push(buf[i] as char);
            i += 2;
        }
        if text.len() >= MIN_STRING {
            analyse(&text, from + start as u64, true, wanted, local);
        }
    }
}

/// The values one string holds.
fn analyse(s: &str, address: u64, wide: bool, wanted: &Wanted, local: &mut Local) {
    let p = patterns();
    let bytes = s.as_bytes();
    if wanted.wants(Class::Url) && s.contains("://") {
        for m in p.url.find_iter(s) {
            let url = m
                .as_str()
                .trim_end_matches(['.', ',', ';', ')', ']', '\'', '"', '>']);
            if url.len() >= 10 {
                local.note(
                    Class::Url,
                    url,
                    address + offset(m.start(), wide),
                    wide,
                    "",
                    "",
                );
            }
        }
    }
    if wanted.wants(Class::Email) && bytes.contains(&b'@') {
        for m in p.email.find_iter(s) {
            let mail = m.as_str();
            let tld = mail.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if !NOT_TLD.contains(&tld.as_str()) {
                local.note(
                    Class::Email,
                    mail,
                    address + offset(m.start(), wide),
                    wide,
                    "",
                    "",
                );
            }
        }
    }
    if wanted.wants(Class::Ip) && bytes.iter().filter(|b| **b == b'.').count() >= 3 {
        for m in p.ip.find_iter(s) {
            let before = s[..m.start()].bytes().next_back();
            let after = s[m.end()..].bytes().next();
            // Part of a longer dotted number (a version): not an address.
            if before.is_some_and(|b| b.is_ascii_digit() || b == b'.')
                || after.is_some_and(|b| b.is_ascii_digit() || b == b'.')
            {
                continue;
            }
            let octets: Vec<u32> = m
                .as_str()
                .split('.')
                .filter_map(|o| o.parse().ok())
                .collect();
            if octets.len() == 4
                && octets.iter().all(|o| *o <= 255)
                && !looks_like_a_version(&octets)
                && m.as_str()
                    .split('.')
                    .all(|o| o.len() == 1 || !o.starts_with('0'))
            {
                local.note(
                    Class::Ip,
                    m.as_str(),
                    address + offset(m.start(), wide),
                    wide,
                    "",
                    "",
                );
            }
        }
    }
    if wanted.wants(Class::Path) && s.contains(":\\") {
        for m in p.path.find_iter(s) {
            let path = m.as_str().trim_end_matches([' ', '.', ',', ';', '\'', ')']);
            if path.len() >= 6 && path[3..].contains(['\\', '.']) {
                local.note(
                    Class::Path,
                    path,
                    address + offset(m.start(), wide),
                    wide,
                    "",
                    "",
                );
            }
        }
    }
    if wanted.wants(Class::Onion) && s.len() >= 14 && has_onion(bytes) {
        for c in p.onion.captures_iter(s) {
            let (Some(whole), Some(host)) = (c.get(0), c.get(1)) else {
                continue;
            };
            let host = host.as_str().to_ascii_lowercase();
            // Fragments of a damaged text have letters after them: only a whole
            // name (16 or 56 characters) is kept then.
            if s[whole.end()..].starts_with(|c: char| c.is_ascii_alphanumeric())
                && !matches!(host.len(), 16 | 56)
            {
                continue;
            }
            // v2 names are 16 characters, v3 56: the others are pieces.
            let label = match host.len() {
                16 => "v2",
                56 => "v3",
                _ => "incomplete",
            };
            local.note(
                Class::Onion,
                &format!("{host}.onion"),
                address + offset(whole.end() - host.len() - 6, wide),
                wide,
                label,
                "",
            );
        }
    }
    if wanted.wants(Class::Sid) && s.contains("S-1-") {
        for m in p.sid.find_iter(s) {
            local.note(
                Class::Sid,
                m.as_str(),
                address + offset(m.start(), wide),
                wide,
                "",
                "",
            );
        }
    }
    if wanted.wants(Class::Secret) && s.len() >= 8 && p.markers.is_match(s) {
        secrets(s, address, wide, local);
    }
}

/// A dotted number of four fields that is no address: an object identifier
/// (`2.5.29.15`), a version (`2.0.32.0`, `23.0.0.0`), an address of no host.
fn looks_like_a_version(o: &[u32]) -> bool {
    o[0] == 0
        || o[1..] == [0, 0, 0]
        || (o[1] == 0 && o[3] == 0)
        || matches!((o[0], o[1]), (1, 2) | (1, 3) | (2, 5) | (2, 16))
}

/// Whether a string holds `.onion` (in any case).
fn has_onion(b: &[u8]) -> bool {
    memchr::memmem::find(b, b".onion").is_some()
        || memchr::memmem::find(b, b".ONION").is_some()
        || b.windows(6).any(|w| w.eq_ignore_ascii_case(b".onion"))
}

/// Top-level domains that are file extensions: `name@2x.png` is no address.
const NOT_TLD: &[&str] = &[
    "dll", "exe", "sys", "png", "jpg", "jpeg", "gif", "bmp", "ico", "txt", "dat", "xml", "ini",
    "log", "tmp", "lib", "pdb", "obj", "css", "js", "html", "htm", "json", "cfg", "bin", "cab",
    "mui", "ttf", "svg", "webp", "mp3", "mp4", "zip", "gz", "tar", "pak", "idx", "db", "so", "ocx",
    "drv", "cpl", "msi", "inf", "cat", "man", "mof",
];

/// Values that follow a label without being a secret.
const NOT_SECRET: &[&str] = &[
    "null",
    "true",
    "false",
    "none",
    "undefined",
    "empty",
    "string",
    "bool",
    "boolean",
    "required",
    "password",
    "token",
    "secret",
    "value",
    "type",
    "text",
    "hidden",
    "%s",
    "0",
    "1",
];

fn secrets(s: &str, address: u64, wide: bool, local: &mut Local) {
    let p = patterns();
    for c in p.basic.captures_iter(s) {
        let (Some(whole), Some(scheme), Some(value)) = (c.get(0), c.get(1), c.get(2)) else {
            continue;
        };
        let scheme = if scheme.as_str().eq_ignore_ascii_case("basic") {
            "Basic"
        } else {
            "Bearer"
        };
        let detail = if scheme == "Basic" {
            decode_base64(value.as_str())
                .and_then(|b| String::from_utf8(b).ok())
                .filter(|t| t.contains(':') && t.chars().all(|c| !c.is_control()))
                .unwrap_or_default()
        } else {
            String::new()
        };
        if scheme == "Basic" && detail.is_empty() {
            continue;
        }
        let text = format!("{scheme} {}", value.as_str());
        local.note(
            Class::Secret,
            &text,
            address + offset(whole.start(), wide),
            wide,
            scheme,
            &detail,
        );
    }
    for m in p.jwt.find_iter(s) {
        let claims = m
            .as_str()
            .split('.')
            .nth(1)
            .and_then(decode_base64)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        local.note(
            Class::Secret,
            m.as_str(),
            address + offset(m.start(), wide),
            wide,
            "JWT",
            &claims,
        );
    }
    for m in p.pem.find_iter(s) {
        local.note(
            Class::Secret,
            m.as_str(),
            address + offset(m.start(), wide),
            wide,
            "PEM",
            "",
        );
    }
    for c in p.labelled.captures_iter(s) {
        let (Some(whole), Some(label)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let value = c
            .get(2)
            .or_else(|| c.get(3))
            .or_else(|| c.get(4))
            .map_or("", |m| m.as_str());
        let lower = value.to_ascii_lowercase();
        let first = value.chars().next().unwrap_or(' ');
        if NOT_SECRET.contains(&lower.as_str())
            || value.chars().all(|ch| ch == first)
            || value.starts_with(['%', '$', '{', '(', '<'])
            || value.chars().filter(|ch| ch.is_alphanumeric()).count() < 3
        {
            continue;
        }
        let kind = label.as_str().to_ascii_lowercase();
        let kind = if kind.starts_with("pass") || kind == "pwd" {
            "password"
        } else if kind.contains("token") {
            "token"
        } else if kind.contains("key") {
            "api key"
        } else {
            "secret"
        };
        local.note(
            Class::Secret,
            &format!("{}={value}", label.as_str()),
            address + offset(whole.start(), wide),
            wide,
            kind,
            "",
        );
    }
}

/// The address of a match inside a string that was UTF-16: two bytes a character.
fn offset(at: usize, wide: bool) -> u64 {
    if wide {
        2 * at as u64
    } else {
        at as u64
    }
}

/// Standard or URL-safe Base64, padding optional.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// A `RSDS` CodeView record at `buf[at..]`: signature, GUID, age, a path ending
/// in `.pdb`.
fn symbol(buf: &[u8], at: usize, from: u64, local: &mut Local) {
    let Some(rec) = buf.get(at..at + 24) else {
        return;
    };
    let tail = &buf[at + 24..buf.len().min(at + 24 + 300)];
    let Some(nul) = tail.iter().position(|b| *b == 0) else {
        return;
    };
    let name = &tail[..nul];
    if name.len() < 5 || !name.iter().all(|b| printable(*b)) {
        return;
    }
    let name = String::from_utf8_lossy(name).into_owned();
    if !name.to_ascii_lowercase().ends_with(".pdb") {
        return;
    }
    let guid = format!(
        "{:08X}-{:04X}-{:04X}-{}-{}",
        u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]),
        u16::from_le_bytes([rec[8], rec[9]]),
        u16::from_le_bytes([rec[10], rec[11]]),
        rec[12..14]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>(),
        rec[14..20]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>(),
    );
    let age = u32::from_le_bytes([rec[20], rec[21], rec[22], rec[23]]);
    if age > 10_000 {
        return;
    }
    let address = from + at as u64;
    let key = format!("{guid}{age}{name}");
    local
        .symbols
        .entry(key)
        .and_modify(|s| {
            s.count += 1;
            s.address = s.address.min(address);
        })
        .or_insert(Symbol {
            guid,
            age,
            pdb: name,
            address,
            count: 1,
        });
}

/// A PE header at the start of a page.
fn executable(buf: &[u8], at: usize, from: u64, local: &mut Local) {
    let u16at = |o: usize| {
        buf.get(at + o..at + o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32at = |o: usize| {
        buf.get(at + o..at + o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let Some(pe) = u32at(0x3c)
        .map(|v| v as usize)
        .filter(|v| (0x40..=0x400).contains(v))
    else {
        return;
    };
    if buf.get(at + pe..at + pe + 4) != Some(b"PE\0\0") {
        return;
    }
    let (Some(machine), Some(count), Some(linked), Some(opt_size), Some(characteristics)) = (
        u16at(pe + 4),
        u16at(pe + 6),
        u32at(pe + 8),
        u16at(pe + 20),
        u16at(pe + 22),
    ) else {
        return;
    };
    let opt = pe + 24;
    let (Some(magic), Some(entry), Some(image_size), Some(subsystem)) = (
        u16at(opt),
        u32at(opt + 16),
        u32at(opt + 56),
        u16at(opt + 68),
    ) else {
        return;
    };
    if !(1..=96).contains(&count)
        || !matches!(magic, 0x10b | 0x20b)
        || opt_size < 96
        || image_size == 0
        || image_size > 0x4000_0000
    {
        return;
    }
    let mut sections = Vec::new();
    let table = opt + usize::from(opt_size);
    for i in 0..usize::from(count).min(24) {
        let Some(name) = buf.get(at + table + i * 40..at + table + i * 40 + 8) else {
            break;
        };
        let name: String = name
            .iter()
            .take_while(|b| **b != 0)
            .map(|b| if printable(*b) { *b as char } else { '?' })
            .collect();
        sections.push(name);
    }
    let address = from + at as u64;
    let key = (
        machine,
        linked,
        image_size,
        entry,
        subsystem,
        sections.join(","),
    );
    local
        .executables
        .entry(key)
        .and_modify(|e| {
            e.count += 1;
            e.address = e.address.min(address);
        })
        .or_insert(Executable {
            address,
            count: 1,
            machine,
            characteristics,
            linked,
            entry_point: entry,
            image_size,
            subsystem,
            sections,
        });
}

/// The files the signatures of `buf[lead..end]` start: each is walked on the
/// image itself ([`carve::carve`]); what lies inside a file found is skipped.
fn media(
    source: &dyn DataSource,
    buf: &[u8],
    lead: usize,
    end: usize,
    from: u64,
    local: &mut Local,
) {
    let p = patterns();
    let mut hits: Vec<(usize, usize)> = p
        .media
        .find_overlapping_iter(&buf[..end.min(buf.len())])
        .filter(|m| m.start() >= lead)
        .filter_map(|m| {
            let at = m.start();
            let sig = m.pattern().as_usize();
            // An MP4 box starts four bytes before its `ftyp`.
            let at = if sig == 5 {
                at.checked_sub(4).filter(|a| *a >= lead)?
            } else {
                at
            };
            plausible_head(buf, at, sig).then_some((at, sig))
        })
        .collect();
    hits.sort_unstable();
    let mut until = 0usize;
    for (at, sig) in hits {
        if at < until {
            continue;
        }
        let Some(mut m) = carve::carve(source, from + at as u64, sig) else {
            continue;
        };
        until = at + m.size as usize;
        let key = (m.format, m.size, fingerprint(source, m.address, m.size));
        if let Some(have) = local.media.get_mut(&key) {
            have.count += 1;
            have.address = have.address.min(m.address);
        } else if local.media.len() >= MAX_MEDIA_ROWS {
            local.media_truncated = true;
        } else {
            m.count = 1;
            local.media.insert(key, m);
        }
    }
}

/// A cheap look at the first bytes, before any read of the image.
fn plausible_head(buf: &[u8], at: usize, sig: usize) -> bool {
    let b = |o: usize| buf.get(at + o).copied();
    match sig {
        0 => matches!(b(3), Some(0xe0..=0xef | 0xdb | 0xc0 | 0xc4 | 0xfe | 0xdd)),
        4 => matches!(buf.get(at + 8..at + 12), Some(b"WEBP" | b"WAVE" | b"AVI ")),
        5 => buf
            .get(at..at + 4)
            .is_some_and(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]) >= 16),
        6 => b(5).is_some_and(|c| c.is_ascii_digit()) && b(6) == Some(b'.'),
        7 => {
            buf.get(at + 6..at + 10) == Some(&[0, 0, 0, 0])
                && matches!(b(14), Some(40 | 52 | 56 | 108 | 124))
        }
        _ => true,
    }
}

/// What tells two copies of a file from two files: the SHA-256 of all its
/// bytes (two pictures of one size and the same ends may differ in between).
/// One too large to read again, or unreadable, is a file of its own (its
/// address), never merged.
fn fingerprint(source: &dyn DataSource, address: u64, size: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    const MAX_COMPARED: u64 = 64 << 20;
    let mut h = Sha256::new();
    let mut whole = size <= MAX_COMPARED;
    let mut at = address;
    while whole && at < address + size {
        let n = (address + size - at).min(1 << 20);
        match source.read_range(at..at + n) {
            Ok(b) if b.len() as u64 == n => h.update(&b),
            _ => whole = false,
        }
        at += n;
    }
    if !whole {
        let mut own = [0u8; 32];
        own[..8].copy_from_slice(&address.to_le_bytes());
        own[8] = 1;
        return own;
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn source(bytes: Vec<u8>) -> Arc<dyn DataSource> {
        Arc::new(BytesSource::new(bytes))
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn run(bytes: Vec<u8>) -> Findings {
        scan(&source(bytes), Wanted::all(), &|| false, &|_| {})
    }

    #[test]
    fn strings_are_found_in_ascii_and_utf16_with_their_addresses() {
        let mut m = vec![0u8; 0x3000];
        let url = b"GET https://example.org/login?x=1 HTTP/1.1";
        m[0x100..0x100 + url.len()].copy_from_slice(url);
        let mail = wide("contact: jane.doe@example.org ");
        m[0x2000..0x2000 + mail.len()].copy_from_slice(&mail);
        let f = run(m);
        let url = &f.hits(Class::Url)[0];
        assert_eq!(url.value, "https://example.org/login?x=1");
        assert_eq!(url.address, 0x100 + 4);
        assert!(!url.wide);
        let mail = f.hits(Class::Email);
        assert_eq!(mail.len(), 1);
        assert_eq!(mail[0].value, "jane.doe@example.org");
        assert!(mail[0].wide);
        assert_eq!(mail[0].address, 0x2000 + 2 * "contact: ".len() as u64);
    }

    /// Two pictures of one size with the same first and last 4 KiB but other
    /// bytes in between are two files, not one seen twice.
    #[test]
    fn two_media_alike_at_their_ends_are_told_apart() {
        let mut bytes = vec![7u8; 40_000];
        bytes[35_000] = 1; // the middle of the last copy differs
        let s = source(bytes);
        let (a, b) = (
            fingerprint(s.as_ref(), 0, 10_000),
            fingerprint(s.as_ref(), 30_000, 10_000),
        );
        assert_ne!(a, b);
        assert_eq!(a, fingerprint(s.as_ref(), 10_000, 10_000));
    }

    #[test]
    fn a_value_seen_twice_is_one_row_with_its_first_address_and_its_count() {
        let mut m = vec![0u8; 0x4000];
        for at in [0x3000usize, 0x800] {
            let s = b"see http://a.example/x now";
            m[at..at + s.len()].copy_from_slice(s);
        }
        let f = run(m);
        assert_eq!(f.hits(Class::Url).len(), 1);
        assert_eq!(f.hits(Class::Url)[0].count, 2);
        assert_eq!(f.hits(Class::Url)[0].address, 0x800 + 4);
    }

    #[test]
    fn ips_paths_sids_and_secrets() {
        let mut m = vec![0u8; 0x2000];
        let mut put = |at: usize, s: &[u8]| m[at..at + s.len()].copy_from_slice(s);
        put(0x10, b"connect 192.168.1.20:443 and 10.0.19045.1 done");
        put(0x100, b"C:\\Users\\jane\\Documents\\plan.docx");
        put(0x200, b"owner S-1-5-21-111-222-333-1001 end");
        put(0x300, b"Authorization: Basic YWRtaW46aHVudGVyMg== ");
        put(0x400, b"password=Tr0ub4dor&3 ");
        put(0x500, b"-----BEGIN RSA PRIVATE KEY-----");
        let f = run(m);
        let values = |c| {
            f.hits(c)
                .iter()
                .map(|h| h.value.clone())
                .collect::<Vec<_>>()
        };
        // A version is no address.
        assert_eq!(values(Class::Ip), vec!["192.168.1.20"]);
        assert_eq!(
            values(Class::Path),
            vec!["C:\\Users\\jane\\Documents\\plan.docx"]
        );
        assert_eq!(values(Class::Sid), vec!["S-1-5-21-111-222-333-1001"]);
        let secrets = f.hits(Class::Secret);
        let basic = secrets.iter().find(|h| h.label == "Basic").unwrap();
        assert_eq!(basic.detail, "admin:hunter2");
        let pass = secrets.iter().find(|h| h.label == "password").unwrap();
        assert_eq!(pass.value, "password=Tr0ub4dor");
        assert!(secrets.iter().any(|h| h.label == "PEM"));
    }

    #[test]
    fn symbols_and_executables_are_read_from_their_signatures() {
        let mut m = vec![0u8; 0x3000];
        // RSDS at 0x500.
        let mut rsds = b"RSDS".to_vec();
        rsds.extend(0x0123_4567u32.to_le_bytes());
        rsds.extend(0x89abu16.to_le_bytes());
        rsds.extend(0xcdefu16.to_le_bytes());
        rsds.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        rsds.extend(3u32.to_le_bytes());
        rsds.extend(b"ntdll.pdb\0");
        m[0x500..0x500 + rsds.len()].copy_from_slice(&rsds);
        // A PE header at 0x1000: x64 DLL, one section.
        let h = 0x1000;
        m[h..h + 2].copy_from_slice(b"MZ");
        m[h + 0x3c] = 0x80;
        let pe = h + 0x80;
        m[pe..pe + 4].copy_from_slice(b"PE\0\0");
        m[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        m[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        m[pe + 8..pe + 12].copy_from_slice(&1_600_000_000u32.to_le_bytes());
        m[pe + 20..pe + 22].copy_from_slice(&0xf0u16.to_le_bytes());
        m[pe + 22..pe + 24].copy_from_slice(&0x2022u16.to_le_bytes());
        let opt = pe + 24;
        m[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        m[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        m[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        m[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
        let sec = opt + 0xf0;
        m[sec..sec + 5].copy_from_slice(b".text");
        let f = run(m);
        assert_eq!(f.symbols.len(), 1);
        assert_eq!(f.symbols[0].pdb, "ntdll.pdb");
        assert_eq!(f.symbols[0].key(), "0123456789ABCDEF01020304050607083");
        assert_eq!(f.symbols[0].address, 0x500);
        assert_eq!(f.executables.len(), 1);
        let e = &f.executables[0];
        assert_eq!(
            (e.address, e.machine, e.image_size),
            (0x1000, 0x8664, 0x5000)
        );
        assert!(e.is_dll());
        assert_eq!(e.sections, vec![".text"]);
    }

    #[test]
    fn a_string_across_two_chunks_is_found_once() {
        // A page of padding, the URL straddling the end of the first chunk.
        let len = CHUNK as usize + 4096;
        let mut m = vec![0u8; len];
        let url = b"https://straddle.example/path";
        let at = CHUNK as usize - 10;
        m[at..at + url.len()].copy_from_slice(url);
        let f = run(m);
        assert_eq!(f.hits(Class::Url).len(), 1);
        assert_eq!(f.hits(Class::Url)[0].count, 1);
        assert_eq!(f.hits(Class::Url)[0].address, at as u64);
    }

    #[test]
    fn a_scan_can_be_cancelled_and_reads_nothing_beyond_the_image() {
        let f = scan(&source(vec![b'a'; 100]), Wanted::all(), &|| true, &|_| {});
        assert!(f.cancelled);
        let f = run(Vec::new());
        assert!(f.hits(Class::Url).is_empty());
    }
}
