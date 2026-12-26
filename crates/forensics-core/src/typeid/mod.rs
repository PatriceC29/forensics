//! File type identification (§9-adjacent, not yet in the cahier des
//! charges' own phase table -- the first "traitement", ahead of §5+'s
//! actual treatment framework): a "type" (JPEG image, Windows Registry
//! hive, ...), a "type category" (images, documents, ...), and a "type
//! status" -- whether the extension actually matches the content.
//!
//! **Two catalogs, both this project's own, embedded as plain TSV text**
//! (`assets/file_type_extensions.tsv`, `assets/file_type_signatures.tsv`,
//! `include_str!`, parsed once via [`std::sync::OnceLock`]) -- not X-Ways'.
//! The user pointed at X-Ways' own `File Type Categories.txt`/`File Type
//! Signatures *.txt` (and its file-type-signatures documentation PDF) as a
//! reference for what a good identification pass looks like, but those are
//! X-Ways/WinHex's own compiled, proprietary data -- copying them verbatim
//! into this project's (currently private, but not necessarily forever)
//! source tree would carry their license into it. Magic numbers themselves
//! are technical facts, not copyrightable expression, so this module's own
//! signature list was authored and cross-checked against public references
//! instead -- mainly `file`(1)/libmagic's own magic source (BSD 2-clause,
//! `/usr/share/file/magic` on most Unix systems), which independently
//! documents the same well-known headers. Deliberately smaller than
//! X-Ways' ~1500-entry list: this covers common, forensically-relevant
//! formats, not an exhaustive reproduction -- both files are plain
//! tab-separated text, easy to extend as real cases turn up a gap.
//!
//! **Two tiers, matching the cahier des charges request directly**: (1)
//! [`type_from_name`] -- a pure function of the file's name, free, always
//! available, `TypeStatus::NotVerified`; what the browser shows before any
//! treatment runs. (2) [`identify`] -- reads the file's own first bytes,
//! run by the "Identification des types de fichiers" treatment
//! (`src-tauri/src/commands/treatment_commands/`), persisted in the
//! case's `file_type` table. A signature match whose own extension list
//! includes the file's actual extension is `Confirmed`, using the
//! extension catalog's own (more specific) label -- a signature only
//! proves "this is a ZIP", so a `.docx` that passes it is *not* thereby
//! proven to really be a Word document, just that its container is
//! genuinely a ZIP; the extension catalog's label is what supplies the
//! more specific "Word document" text. When the file's own extension has
//! no matching signature, every signature is tried. **Content that
//! contradicts a checkable extension is always `Mismatch`**, whether or
//! not another signature then recognizes it (a `.pdf` holding only zeros
//! is not a PDF -- "unknown" would hide exactly that); the type shown is
//! the recognized one, or blank. Content recognized behind an unknown or
//! absent extension is `Identified` -- X-Ways' own real vocabulary for that
//! case, per its "extension mismatch tolerated" flag's own documented text
//! ("newly identified" rather than "mismatch" precisely when the extension
//! didn't make a real claim to begin with). `Unknown` is left for content
//! matching nothing behind an extension that claimed nothing either. An
//! extension this module has literally no signature for (most plain-text
//! formats: `.txt`, `.csv`, `.ini`, ...) has nothing to confirm or refute,
//! so it stays `NotVerified` even after the treatment runs -- as does an
//! empty (or unreadable) file; that is an honest answer, not a skipped
//! file.

mod data;
pub mod magic;

use std::collections::HashMap;
use std::sync::OnceLock;

pub use data::{ExtensionEntry, SignatureEntry};

/// How many bytes of a file's start the identification treatment reads --
/// same convention X-Ways itself documents ("the signature must be
/// contained in the first 512 bytes"), comfortably past this catalog's own
/// largest offset+pattern (TAR's `ustar` at 257+5 = 262).
pub const HEADER_READ_LEN: usize = 512;

/// Whether a file's declared type (by extension/name) is corroborated by
/// its actual content -- only ever `NotVerified` until the identification
/// treatment has actually read the file's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TypeStatus {
    /// The extension-only guess -- no signature has been checked yet.
    NotVerified,
    /// A signature confirms the extension's own claim.
    Confirmed,
    /// No extension (or an extension this catalog doesn't know), but a
    /// signature identified real content anyway.
    Identified,
    /// The content contradicts the extension's checkable claim -- it is
    /// something else (named, when a signature recognizes it) or matches
    /// nothing at all.
    Mismatch,
    /// No known extension, and content matching no known signature either.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TypeInfo {
    pub label: String,
    /// Short code, translated in the UI (`fileTypeCategory.<code>`) --
    /// never free text, so a category can be renamed/relabeled without a
    /// data migration.
    pub category: String,
    pub status: TypeStatus,
}

struct Catalog {
    extensions: HashMap<String, ExtensionEntry>,
    names: HashMap<String, ExtensionEntry>,
    signatures: Vec<SignatureEntry>,
}

static CATALOG: OnceLock<Catalog> = OnceLock::new();

fn catalog() -> &'static Catalog {
    CATALOG.get_or_init(|| {
        let (extensions, names) =
            data::parse_extensions(include_str!("../../assets/file_type_extensions.tsv"));
        let signatures =
            data::parse_signatures(include_str!("../../assets/file_type_signatures.tsv"));
        Catalog {
            extensions,
            names,
            signatures,
        }
    })
}

/// The extension after a name's last `.`, lowercased -- `None` for a
/// dotfile (`.bashrc`) or a name with no `.` at all, both "no extension".
fn extension_of(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    match lower.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => Some(ext.to_string()),
        _ => None,
    }
}

/// The catalog entry for `name`, by exact filename first (registry hives
/// and the like have no useful extension of their own), then by extension.
fn lookup(name: &str) -> Option<&'static ExtensionEntry> {
    let c = catalog();
    if let Some(e) = c.names.get(&name.to_lowercase()) {
        return Some(e);
    }
    extension_of(name).and_then(|ext| c.extensions.get(&ext))
}

const UNKNOWN_CATEGORY: &str = "unknown";

/// Every `(category, label)` the catalogs can give a file, each once, by
/// category then label -- the browser's type filter offers them all.
pub fn all_types() -> Vec<(String, String)> {
    let c = catalog();
    let mut out: Vec<(String, String)> = c
        .extensions
        .values()
        .chain(c.names.values())
        .map(|e| (e.category.clone(), e.label.clone()))
        .chain(
            c.signatures
                .iter()
                .map(|s| (s.category.clone(), s.label.clone())),
        )
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Tier 1: a pure function of `name`, no I/O -- what the browser shows
/// immediately, before any treatment has run. Always `NotVerified`; an
/// extension/name this catalog doesn't recognize gets a generic
/// placeholder rather than nothing, so the column is never simply blank.
pub fn type_from_name(name: &str) -> TypeInfo {
    match lookup(name) {
        Some(e) => TypeInfo {
            label: e.label.clone(),
            category: e.category.clone(),
            status: TypeStatus::NotVerified,
        },
        None => TypeInfo {
            label: String::new(),
            category: UNKNOWN_CATEGORY.to_string(),
            status: TypeStatus::NotVerified,
        },
    }
}

/// What `header` is, whatever the extension says -- the "scan everything"
/// fallback: the first signature (in catalog order) that matches, else
/// zero-filled content, which no signature describes but is itself a real
/// finding (a wiped, never-written or preallocated file -- a real `.pdf`
/// held nothing but 0x00). `(label, category)`.
fn recognize(header: &[u8], zero_ok: bool) -> Option<(String, String)> {
    if let Some(s) = catalog().signatures.iter().find(|s| s.matches(header)) {
        return Some((s.label.clone(), s.category.clone()));
    }
    (zero_ok && header.iter().all(|&b| b == 0))
        .then(|| (ZERO_FILLED_LABEL.to_string(), "other".to_string()))
}

/// A file starting with zeros is read to its end (stopping at its first other
/// byte) to say whether it is *all* zeros: never sampled -- one byte between
/// two probes would make "zero-filled" false. Beyond this size, only when
/// `random_access` (an archive entry that large would be decoded whole).
pub const ZERO_FULL_CHECK_MAX: u64 = 64 << 20;

/// Whether `source` is zeros to its end. `stop` aborts the check (reported as
/// not zero).
pub fn content_is_zero(
    source: &dyn crate::datasource::DataSource,
    random_access: bool,
    stop: &dyn Fn() -> bool,
) -> bool {
    let len = source.len();
    if len > ZERO_FULL_CHECK_MAX && !random_access {
        return false;
    }
    const CHUNK: u64 = 1 << 20;
    let mut at = 0;
    while at < len {
        let n = CHUNK.min(len - at);
        let zeros = source
            .read_range(at..at + n)
            .is_ok_and(|b| b.len() as u64 == n && b.iter().all(|&x| x == 0));
        if stop() || !zeros {
            return false;
        }
        at += n;
    }
    true
}

const ZERO_FILLED_LABEL: &str = "Zero-filled data (0x00)";

/// Signatures that, if matched, *confirm* `name`'s own extension/filename.
fn signatures_confirming(name: &str) -> Vec<&'static SignatureEntry> {
    let lower_ext = extension_of(name);
    let lower_name = name.to_lowercase();
    catalog()
        .signatures
        .iter()
        .filter(|s| {
            s.extensions.iter().any(|e| {
                e.strip_prefix('=')
                    .map(|n| n == lower_name)
                    .unwrap_or_else(|| lower_ext.as_deref() == Some(e.as_str()))
            })
        })
        .collect()
}

/// What a symbolic link is, whatever its name says: its content is the path it
/// points to, not a file of the type its extension names (`zip.svg` -> `zip`).
pub fn symlink_type() -> TypeInfo {
    TypeInfo {
        label: "Symbolic link".into(),
        category: "other".into(),
        status: TypeStatus::Identified,
    }
}

/// Whether a file's attributes (`DirEntry::attributes`, or the case's
/// `", "`-joined text) say it is a symbolic link.
pub fn is_symlink(attributes: &[&str]) -> bool {
    attributes.contains(&"symlink")
}

/// Tier 2: reads `header` (the file's own first [`HEADER_READ_LEN`] bytes,
/// or fewer at end-of-file) to verify `name`'s extension against real
/// content. See the module doc for the exact status rules.
pub fn identify(name: &str, header: &[u8]) -> TypeInfo {
    identify_checked(name, header, true)
}

/// [`identify`], told whether a header of zeros may be called *zero-filled*:
/// `false` when the file is known to hold something after them
/// ([`content_is_zero`]), so they stand for nothing.
pub fn identify_checked(name: &str, header: &[u8], zero_ok: bool) -> TypeInfo {
    let base = type_from_name(name);
    // No bytes at all (an empty file, or one that couldn't be read): there
    // is nothing to confirm or contradict the extension with.
    if header.is_empty() {
        return base;
    }
    let ext_known = lookup(name).is_some();
    // SVG has no magic number either: its root element is the signature. A file
    // named `.svg` that is not one (binary data, plain text) contradicts its
    // extension; a header cut before the root says nothing either way.
    if extension_of(name).as_deref() == Some("svg") {
        match svg_content(header) {
            Svg::Yes => {
                return TypeInfo {
                    status: TypeStatus::Confirmed,
                    ..base
                }
            }
            Svg::Undecided => return base,
            Svg::No => return contradicted(header, zero_ok),
        }
    }
    // INI has no magic number: its structure is the signature.
    if extension_of(name).as_deref() == Some("ini") && looks_like_ini(header) {
        return TypeInfo {
            status: TypeStatus::Confirmed,
            ..base
        };
    }
    let confirming = signatures_confirming(name);
    if !confirming.is_empty() {
        if let Some(hit) = confirming.iter().find(|s| s.matches(header)) {
            // An extension shared by distinct formats (`.db`: SQLite, a
            // Thumbs.db's OLE2, ...) makes no specific claim of its own, so
            // the content names it; otherwise the extension's label is the
            // more specific one (a `.docx` that passes the ZIP signature).
            // A file known by its exact name (`Thumbs.db`, `thumbcache_256.db`)
            // is specific in itself, whatever its extension is shared with.
            let by_name = catalog().names.contains_key(&name.to_lowercase());
            let ambiguous = !by_name && confirming.iter().any(|s| s.label != hit.label);
            return TypeInfo {
                label: if ambiguous {
                    hit.label.clone()
                } else {
                    base.label
                },
                status: TypeStatus::Confirmed,
                ..base
            };
        }
        return contradicted(header, zero_ok);
    }
    match recognize(header, zero_ok) {
        Some((label, category)) => TypeInfo {
            label,
            category,
            status: if ext_known {
                TypeStatus::Mismatch
            } else {
                TypeStatus::Identified
            },
        },
        None if !ext_known && svg_content(header) == Svg::Yes => TypeInfo {
            label: "Scalable Vector Graphics".into(),
            category: "images".into(),
            status: TypeStatus::Identified,
        },
        None => TypeInfo {
            status: if ext_known {
                // Nothing to verify (e.g. plain text) -- an honest
                // "not verified", not a false "unknown".
                TypeStatus::NotVerified
            } else {
                TypeStatus::Unknown
            },
            ..base
        },
    }
}

/// The extension makes a claim this catalog can check, and the content
/// contradicts it: a mismatch, whether or not the content turns out to be
/// something else we know -- "unknown" would hide exactly that (a real case,
/// 2026-09-30). Type and category become what the content is (`recognize`),
/// or blank rather than repeating the extension's disproved claim.
fn contradicted(header: &[u8], zero_ok: bool) -> TypeInfo {
    match recognize(header, zero_ok) {
        Some((label, category)) => TypeInfo {
            label,
            category,
            status: TypeStatus::Mismatch,
        },
        None => TypeInfo {
            label: String::new(),
            category: UNKNOWN_CATEGORY.to_string(),
            status: TypeStatus::Mismatch,
        },
    }
}

/// What a header says of being an SVG picture.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Svg {
    Yes,
    No,
    /// The header ends before the root element: text so far, nothing decided.
    Undecided,
}

/// Whether `header` is an SVG document: text (UTF-8, or UTF-16 with a byte
/// order mark) whose first element -- after an XML declaration, comments and
/// a `DOCTYPE` -- is `svg` (any namespace prefix), or whose `DOCTYPE` names
/// `svg`. Binary content, or another root (`html`), is not.
fn svg_content(header: &[u8]) -> Svg {
    let text = match header {
        [0xFF, 0xFE, rest @ ..] => encoding_rs::UTF_16LE.decode(rest).0.into_owned(),
        [0xFE, 0xFF, rest @ ..] => encoding_rs::UTF_16BE.decode(rest).0.into_owned(),
        _ => {
            let h = header.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(header);
            match std::str::from_utf8(h) {
                Ok(t) => t.to_string(),
                // A multi-byte character cut at the end of the header.
                Err(e) if e.error_len().is_none() => {
                    String::from_utf8_lossy(&h[..e.valid_up_to()]).into_owned()
                }
                Err(_) => return Svg::No,
            }
        }
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Svg::No;
    }
    let mut rest = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    // Each step skips a piece of the prologue; running out is not deciding.
    for _ in 0..64 {
        if rest.is_empty() {
            return Svg::Undecided;
        }
        let skip =
            |rest: &str, end: &str| -> Option<usize> { rest.find(end).map(|i| i + end.len()) };
        if rest.starts_with("<?") {
            let Some(n) = skip(rest, "?>") else {
                return Svg::Undecided;
            };
            rest = rest[n..].trim_start();
        } else if rest.starts_with("<!--") {
            let Some(n) = skip(rest, "-->") else {
                return Svg::Undecided;
            };
            rest = rest[n..].trim_start();
        } else if rest
            .as_bytes()
            .get(..9)
            .is_some_and(|head| head.eq_ignore_ascii_case(b"<!DOCTYPE"))
        {
            let name = rest[9..]
                .trim_start()
                .split(|c: char| c.is_whitespace() || c == '>' || c == '[')
                .next()
                .unwrap_or("");
            if name.is_empty() {
                return Svg::Undecided;
            }
            return if name.eq_ignore_ascii_case("svg") {
                Svg::Yes
            } else {
                Svg::No
            };
        } else if let Some(element) = rest.strip_prefix('<') {
            let name = element
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("");
            // The name may be cut by the header's end: only a whole one decides.
            if name.len() == element.len() && element.len() < 8 {
                return Svg::Undecided;
            }
            let local = name.rsplit(':').next().unwrap_or(name);
            return if local.eq_ignore_ascii_case("svg") {
                Svg::Yes
            } else {
                Svg::No
            };
        } else {
            return Svg::No;
        }
    }
    Svg::No
}

/// Whether `header` (a file's first bytes, possibly cut mid-line) reads as
/// an INI file: text (UTF-8, or UTF-16 with a byte order mark -- a
/// `desktop.ini` often is), made of `[section]` lines, `key=value` lines and
/// comments (`;`, `#`), a stray continuation line tolerated when there are
/// sections.
fn looks_like_ini(header: &[u8]) -> bool {
    let text = match header {
        [0xFF, 0xFE, rest @ ..] => encoding_rs::UTF_16LE.decode(rest).0.into_owned(),
        [0xFE, 0xFF, rest @ ..] => encoding_rs::UTF_16BE.decode(rest).0.into_owned(),
        _ => {
            let h = header.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(header);
            match std::str::from_utf8(h) {
                Ok(t) => t.to_string(),
                // A multi-byte character cut at the end of the header.
                Err(e) if e.error_len().is_none() => {
                    String::from_utf8_lossy(&h[..e.valid_up_to()]).into_owned()
                }
                // Not UTF-8: single-byte text is fine, binary is not.
                Err(_) => h.iter().map(|&b| b as char).collect(),
            }
        }
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return false;
    }
    let mut lines: Vec<&str> = text.lines().collect();
    // The last line may be cut by the header's end.
    if header.len() >= HEADER_READ_LEN && !text.ends_with('\n') {
        lines.pop();
    }
    let (mut sections, mut pairs, mut other) = (0, 0, 0);
    for line in lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        if line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.contains(']') {
            sections += 1;
        } else if line
            .split_once('=')
            .is_some_and(|(k, _)| !k.trim().is_empty())
        {
            pairs += 1;
        } else {
            other += 1;
        }
    }
    (sections + pairs >= 1) && (other == 0 || (sections >= 1 && other <= 1))
}

#[cfg(test)]
mod tests;
