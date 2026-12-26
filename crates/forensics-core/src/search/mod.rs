//! Raw search ("Recherche simple"): a text or a byte sequence looked for in
//! the bytes of a source, whatever they belong to. A text is looked for in
//! every encoding the user ticked (UTF-8, UTF-16, Windows and DOS code
//! pages...), with or without case; each encoding becomes a byte pattern and
//! all of them one `regex::bytes` expression (linear time, literal
//! prefilters), run over the source in slices on several threads. Which file
//! a hit lies in is `owners`' business.

pub mod owners;
pub mod text;

use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use regex::bytes::{Regex, RegexBuilder};

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::job::CancellationToken;

/// An encoding a text can be looked for in: its id (stored with each hit)
/// and its technical name (the interface adds what it is for).
pub struct Encoding {
    pub id: &'static str,
    pub label: &'static str,
    /// Ticked when the search window opens.
    pub default: bool,
}

/// Every encoding offered, in the order shown.
pub const ENCODINGS: &[Encoding] = &[
    Encoding {
        id: "utf-8",
        label: "UTF-8",
        default: true,
    },
    Encoding {
        id: "utf-16le",
        label: "UTF-16LE",
        default: true,
    },
    Encoding {
        id: "windows-1252",
        label: "Windows-1252",
        default: true,
    },
    Encoding {
        id: "utf-16be",
        label: "UTF-16BE",
        default: false,
    },
    Encoding {
        id: "ibm850",
        label: "DOS 850",
        default: false,
    },
    Encoding {
        id: "ibm437",
        label: "DOS 437",
        default: false,
    },
    Encoding {
        id: "iso-8859-15",
        label: "ISO-8859-15",
        default: false,
    },
    Encoding {
        id: "macintosh",
        label: "Mac Roman",
        default: false,
    },
    Encoding {
        id: "windows-1250",
        label: "Windows-1250",
        default: false,
    },
    Encoding {
        id: "iso-8859-2",
        label: "ISO-8859-2",
        default: false,
    },
    Encoding {
        id: "windows-1251",
        label: "Windows-1251",
        default: false,
    },
    Encoding {
        id: "koi8-r",
        label: "KOI8-R",
        default: false,
    },
    Encoding {
        id: "ibm866",
        label: "DOS 866",
        default: false,
    },
    Encoding {
        id: "windows-1253",
        label: "Windows-1253",
        default: false,
    },
    Encoding {
        id: "windows-1254",
        label: "Windows-1254",
        default: false,
    },
    Encoding {
        id: "shift_jis",
        label: "Shift_JIS",
        default: false,
    },
    Encoding {
        id: "gbk",
        label: "GBK",
        default: false,
    },
    Encoding {
        id: "big5",
        label: "Big5",
        default: false,
    },
    Encoding {
        id: "euc-kr",
        label: "EUC-KR",
        default: false,
    },
];

/// The id stored for a hit of a byte sequence (no encoding).
pub const HEX: &str = "hex";

/// The bytes of `c` in encoding `id`, `None` when it has none there.
pub fn encode_char(id: &str, c: char) -> Option<Vec<u8>> {
    let mut buf = [0u16; 2];
    match id {
        "utf-8" => Some(c.to_string().into_bytes()),
        "utf-16le" => Some(
            c.encode_utf16(&mut buf)
                .iter()
                .flat_map(|u| u.to_le_bytes())
                .collect(),
        ),
        "utf-16be" => Some(
            c.encode_utf16(&mut buf)
                .iter()
                .flat_map(|u| u.to_be_bytes())
                .collect(),
        ),
        "ibm437" | "ibm850" => {
            let cp = if id == "ibm437" { 437 } else { 850 };
            let table = oem_cp::code_table::ENCODING_TABLE_CP_MAP.get(&cp)?;
            if c.is_ascii() {
                Some(vec![c as u8])
            } else {
                oem_cp::encode_char_checked(c, table).map(|b| vec![b])
            }
        }
        _ => {
            let encoding = encoding_rs::Encoding::for_label(id.as_bytes())?;
            let mut utf8 = [0u8; 4];
            let (bytes, _, unmappable) = encoding.encode(c.encode_utf8(&mut utf8));
            (!unmappable && !bytes.is_empty()).then(|| bytes.into_owned())
        }
    }
}

/// The text `bytes` hold in encoding `id` (`hex`: none -- shown as Windows-1252).
pub fn decode(id: &str, bytes: &[u8]) -> String {
    match id {
        "utf-16le" => encoding_rs::UTF_16LE
            .decode_without_bom_handling(bytes)
            .0
            .into_owned(),
        "utf-16be" => encoding_rs::UTF_16BE
            .decode_without_bom_handling(bytes)
            .0
            .into_owned(),
        "ibm437" | "ibm850" => {
            let cp = if id == "ibm437" { 437 } else { 850 };
            oem_cp::code_table::DECODING_TABLE_CP_MAP
                .get(&cp)
                .map(|t| t.decode_string_lossy(bytes))
                .unwrap_or_default()
        }
        _ => encoding_rs::Encoding::for_label(id.as_bytes())
            .unwrap_or(encoding_rs::WINDOWS_1252)
            .decode_without_bom_handling(bytes)
            .0
            .into_owned(),
    }
}

/// The forms of `c` a search without case accepts: itself and its upper
/// and lower case, when each is a single character (`ß` → `SS` is not).
fn case_forms(c: char, case_sensitive: bool) -> Vec<char> {
    let mut forms = vec![c];
    if !case_sensitive {
        for other in [
            c.to_lowercase().collect::<Vec<char>>(),
            c.to_uppercase().collect(),
        ] {
            if let [single] = other[..] {
                if !forms.contains(&single) {
                    forms.push(single);
                }
            }
        }
    }
    forms
}

fn escape(bytes: &[u8], out: &mut String) {
    for b in bytes {
        out.push_str(&format!("\\x{b:02X}"));
    }
}

fn compile(pattern: &str) -> Result<Regex, ForensicsError> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(64 << 20)
        .build()
        .map_err(|e| ForensicsError::InvalidPattern(e.to_string()))
}

/// What is looked for, compiled.
pub struct RawQuery {
    /// Every part at once, for the scan.
    all: Regex,
    /// Each part alone and anchored (`^...$`), with its encoding id: which
    /// ones a hit is.
    parts: Vec<(String, Regex)>,
    /// The longest match possible: the overlap between two slices.
    max_len: usize,
    /// The encodings ticked that cannot hold the text (a character missing
    /// from the code page).
    pub skipped: Vec<String>,
}

impl RawQuery {
    /// A text in each of `encodings` (ids of `ENCODINGS`).
    pub fn text(
        needle: &str,
        case_sensitive: bool,
        encodings: &[String],
    ) -> Result<Self, ForensicsError> {
        if needle.is_empty() {
            return Err(ForensicsError::InvalidPattern("nothing to look for".into()));
        }
        let mut parts = Vec::new();
        let mut skipped = Vec::new();
        let mut max_len = 0;
        'encodings: for id in encodings {
            let mut pattern = String::new();
            let mut longest = 0;
            for c in needle.chars() {
                let mut variants: Vec<Vec<u8>> = Vec::new();
                for form in case_forms(c, case_sensitive) {
                    match encode_char(id, form) {
                        Some(bytes) => {
                            if !variants.contains(&bytes) {
                                variants.push(bytes);
                            }
                        }
                        // The character itself has no bytes here: no match
                        // in this encoding at all. Another case form may.
                        None if form == c => {
                            skipped.push(id.clone());
                            continue 'encodings;
                        }
                        None => {}
                    }
                }
                longest += variants.iter().map(Vec::len).max().unwrap_or(0);
                if let [only] = &variants[..] {
                    escape(only, &mut pattern);
                } else {
                    pattern.push_str("(?:");
                    for (i, v) in variants.iter().enumerate() {
                        if i > 0 {
                            pattern.push('|');
                        }
                        escape(v, &mut pattern);
                    }
                    pattern.push(')');
                }
            }
            max_len = max_len.max(longest);
            parts.push((id.clone(), pattern));
        }
        if parts.is_empty() {
            return Err(ForensicsError::InvalidPattern(
                "no ticked encoding can hold this text".into(),
            ));
        }
        Self::build(parts, max_len, skipped)
    }

    /// A byte sequence.
    pub fn hex(bytes: &[u8]) -> Result<Self, ForensicsError> {
        if bytes.is_empty() {
            return Err(ForensicsError::InvalidPattern("nothing to look for".into()));
        }
        let mut pattern = String::new();
        escape(bytes, &mut pattern);
        Self::build(vec![(HEX.to_string(), pattern)], bytes.len(), Vec::new())
    }

    fn build(
        parts: Vec<(String, String)>,
        max_len: usize,
        skipped: Vec<String>,
    ) -> Result<Self, ForensicsError> {
        let all = compile(
            &parts
                .iter()
                .map(|(_, p)| format!("(?:{p})"))
                .collect::<Vec<_>>()
                .join("|"),
        )?;
        let parts = parts
            .into_iter()
            .map(|(id, p)| Ok((id, compile(&format!("^(?:{p})$"))?)))
            .collect::<Result<_, ForensicsError>>()?;
        Ok(Self {
            all,
            parts,
            max_len,
            skipped,
        })
    }

    /// The encodings `matched` (the bytes of a hit) is the text in, comma
    /// separated (ASCII text is the same bytes in UTF-8 and Windows-1252).
    pub fn encodings_of(&self, matched: &[u8]) -> String {
        self.parts
            .iter()
            .filter(|(_, r)| r.is_match(matched))
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// One hit: where, how long, in which encodings.
#[derive(Debug, Clone)]
pub struct RawHit {
    pub offset: u64,
    pub len: usize,
    pub encodings: String,
}

/// The size of a slice one thread reads at a time.
const SLICE: u64 = 8 << 20;

/// Looks for `query` in `range` of `source`, on `threads` threads (one for a
/// source that reads only forwards). `on_hit` receives every hit as it is
/// found, in no particular order, never two that overlap, and returns
/// `false` to stop; `progress` the bytes done so far. A slice that cannot be read is skipped -- a damaged image
/// still gets searched everywhere else -- and its size added to the
/// returned count of unreadable bytes.
pub fn scan(
    source: &dyn DataSource,
    range: Range<u64>,
    query: &RawQuery,
    threads: usize,
    cancel: &CancellationToken,
    on_hit: &(dyn Fn(RawHit) -> bool + Sync),
    progress: &(dyn Fn(u64) + Sync),
) -> Result<u64, ForensicsError> {
    let threads = if source.sequential() {
        1
    } else {
        threads.max(1)
    };
    let next = AtomicU64::new(range.start);
    let done = AtomicU64::new(0);
    let unreadable = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let overlap = query.max_len.saturating_sub(1) as u64;
    // Two slices side by side can each find a match of a pattern that
    // overlaps itself (`aa` in `aaa`) across their edge, where one reading
    // finds one: a hit that close to an edge waits for the end, the ones
    // overlapping the hit before it then dropped. Only there can two meet.
    let max_len = query.max_len.max(1) as u64;
    let near_edge = |offset: u64| {
        let rel = offset - range.start;
        let r = rel % SLICE;
        (rel >= SLICE && r < max_len) || r + max_len > SLICE
    };
    let deferred: std::sync::Mutex<Vec<RawHit>> = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                if stop.load(Ordering::Relaxed) || cancel.is_cancelled() {
                    return;
                }
                let start = next.fetch_add(SLICE, Ordering::Relaxed);
                if start >= range.end {
                    return;
                }
                let end = (start + SLICE).min(range.end);
                let read_end = (end + overlap).min(range.end);
                match source.read_range(start..read_end) {
                    Ok(bytes) => {
                        // What the source does not hold (an image cut short
                        // under a larger partition) was not searched: said so.
                        let got = (bytes.len() as u64).min(end - start);
                        if got < end - start {
                            unreadable.fetch_add(end - start - got, Ordering::Relaxed);
                        }
                        for m in query.all.find_iter(&bytes) {
                            // A hit starting in the overlap belongs to the
                            // next slice.
                            if m.start() as u64 >= end - start {
                                break;
                            }
                            let hit = RawHit {
                                offset: start + m.start() as u64,
                                len: m.len(),
                                encodings: query.encodings_of(m.as_bytes()),
                            };
                            if near_edge(hit.offset) {
                                deferred.lock().unwrap_or_else(|e| e.into_inner()).push(hit);
                                continue;
                            }
                            if !on_hit(hit) {
                                stop.store(true, Ordering::Relaxed);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        unreadable.fetch_add(end - start, Ordering::Relaxed);
                    }
                }
                progress(done.fetch_add(end - start, Ordering::Relaxed) + (end - start));
            });
        }
    });
    if cancel.is_cancelled() {
        return Err(ForensicsError::Cancelled);
    }
    let mut deferred = deferred.into_inner().unwrap_or_else(|e| e.into_inner());
    deferred.sort_unstable_by_key(|h| h.offset);
    let mut end = 0u64;
    for hit in deferred {
        if hit.offset < end {
            continue;
        }
        end = hit.offset + hit.len as u64;
        if !on_hit(hit) {
            break;
        }
    }
    Ok(unreadable.into_inner())
}

/// Parses a hex search pattern in either spaced (`4D 5A 90 00`) or compact
/// (`4D5A9000`) form.
pub fn parse_hex_pattern(input: &str) -> Result<Vec<u8>, ForensicsError> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(ForensicsError::InvalidPattern(
            "hex pattern must not be empty".into(),
        ));
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(ForensicsError::InvalidPattern(
            "hex pattern must have an even number of digits".into(),
        ));
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ForensicsError::InvalidPattern(
            "hex pattern contains non-hexadecimal characters".into(),
        ));
    }

    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().chunks(2) {
        let byte_str = std::str::from_utf8(pair).expect("hex digits are ASCII");
        bytes.push(u8::from_str_radix(byte_str, 16).expect("validated hex digits"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
