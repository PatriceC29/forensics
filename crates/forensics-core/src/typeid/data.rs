//! Parses the two embedded TSV catalogs (`typeid`'s own module doc). Never
//! panics on a malformed line -- both files are shipped with this crate and
//! covered by their own tests, but the parser stays defensive the same way
//! every other on-disk-data reader in this crate does: a bad line is
//! skipped (logged), not a crash, so a future hand-edit typo degrades
//! gracefully instead of breaking every identification.

use std::collections::HashMap;

use tracing::warn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionEntry {
    pub label: String,
    pub category: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEntry {
    pub label: String,
    pub category: String,
    /// Extensions (lowercase) or `=name` (exact lowercase filename) this
    /// signature confirms when it matches.
    pub extensions: Vec<String>,
    pub offset: usize,
    /// The pattern may start anywhere from `offset` to `offset + window`
    /// (`0-400` in the catalog): a marker whose position varies, such as an
    /// XML document's doctype.
    pub window: usize,
    /// One entry per byte: `Some(b)` must match exactly, `None` is a
    /// wildcard (`??` in the source file).
    pattern: Vec<Option<u8>>,
}

impl SignatureEntry {
    pub fn matches(&self, header: &[u8]) -> bool {
        (self.offset..=self.offset + self.window).any(|start| {
            let end = start + self.pattern.len();
            header.len() >= end
                && self
                    .pattern
                    .iter()
                    .zip(&header[start..end])
                    .all(|(want, got)| want.is_none_or(|w| w == *got))
        })
    }
}

/// Splits a line on tabs and trims a trailing `\r` (the files are plain
/// LF-terminated, but a hand-edit on Windows could introduce one).
fn columns(line: &str) -> Vec<&str> {
    line.trim_end_matches('\r').split('\t').collect()
}

/// Returns `(by extension, by exact filename)` -- an entry whose first
/// column starts with `=` is the latter, keyed without the `=` (both
/// lowercased, matching how the lookup side compares).
pub fn parse_extensions(
    text: &str,
) -> (
    HashMap<String, ExtensionEntry>,
    HashMap<String, ExtensionEntry>,
) {
    let mut extensions = HashMap::new();
    let mut names = HashMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = columns(line);
        let [key, label, category] = cols[..] else {
            warn!(
                "file_type_extensions.tsv:{}: expected 3 columns, skipped",
                i + 1
            );
            continue;
        };
        let entry = ExtensionEntry {
            label: label.to_string(),
            category: category.to_string(),
        };
        if let Some(name) = key.strip_prefix('=') {
            names.insert(name.to_lowercase(), entry);
        } else {
            extensions.insert(key.to_lowercase(), entry);
        }
    }
    (extensions, names)
}

/// `??` = wildcard byte; anything else must be a two-hex-digit byte.
/// `None` on a malformed pattern (odd length, a bad chunk).
fn parse_pattern(hex: &str) -> Option<Vec<Option<u8>>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    hex.as_bytes()
        .chunks(2)
        .map(|chunk| {
            let chunk = std::str::from_utf8(chunk).ok()?;
            if chunk == "??" {
                Some(None)
            } else {
                u8::from_str_radix(chunk, 16).ok().map(Some)
            }
        })
        .collect()
}

pub fn parse_signatures(text: &str) -> Vec<SignatureEntry> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = columns(line);
        let [label, category, extensions, offset, hex] = cols[..] else {
            warn!(
                "file_type_signatures.tsv:{}: expected 5 columns, skipped",
                i + 1
            );
            continue;
        };
        // `4` or a window `0-400`.
        let (first, last) = offset.split_once('-').unwrap_or((offset, offset));
        let (Ok(offset), Ok(last)) = (first.parse::<usize>(), last.parse::<usize>()) else {
            warn!(
                "file_type_signatures.tsv:{}: bad offset {offset:?}, skipped",
                i + 1
            );
            continue;
        };
        let Some(pattern) = parse_pattern(hex) else {
            warn!(
                "file_type_signatures.tsv:{}: bad hex pattern {hex:?}, skipped",
                i + 1
            );
            continue;
        };
        out.push(SignatureEntry {
            label: label.to_string(),
            category: category.to_string(),
            extensions: extensions
                .split(';')
                .filter(|e| !e.is_empty())
                .map(|e| e.to_lowercase())
                .collect(),
            offset,
            window: last.saturating_sub(offset),
            pattern,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_plain_extension_row() {
        let (ext, names) = parse_extensions("jpg\tJPEG image\timages\n");
        assert_eq!(
            ext["jpg"],
            ExtensionEntry {
                label: "JPEG image".to_string(),
                category: "images".to_string()
            }
        );
        assert!(names.is_empty());
    }

    #[test]
    fn parses_an_exact_filename_row_case_insensitively() {
        let (_, names) = parse_extensions("=NTUSER.DAT\tRegistry hive (user)\tregistry\n");
        assert!(names.contains_key("ntuser.dat"));
    }

    #[test]
    fn skips_a_malformed_extension_row_without_panicking() {
        let (ext, _) = parse_extensions("jpg\tJPEG image\n#comment\n\npng\tPNG image\timages\n");
        assert!(!ext.contains_key("jpg"));
        assert!(ext.contains_key("png"));
    }

    #[test]
    fn matches_a_fixed_pattern_at_an_offset() {
        let sigs = parse_signatures("PNG\timages\tpng\t0\t89504E470D0A1A0A\n");
        assert!(sigs[0].matches(b"\x89PNG\x0d\x0a\x1a\x0a"));
        assert!(!sigs[0].matches(b"not a png"));
    }

    #[test]
    fn matches_wildcards_and_respects_offset() {
        let sigs = parse_signatures("WEBP\timages\twebp\t0\t52494646????????57454250\n");
        let mut header = b"RIFF".to_vec();
        header.extend_from_slice(&[0, 0, 0, 0]); // wildcard size field
        header.extend_from_slice(b"WEBP");
        assert!(sigs[0].matches(&header));
        header[8] = b'X'; // corrupt the literal part past the wildcard
        assert!(!sigs[0].matches(&header));
    }

    #[test]
    fn a_short_header_never_matches_never_panics() {
        let sigs = parse_signatures("TAR\tarchives\ttar\t257\t7573746172\n");
        assert!(!sigs[0].matches(b"short"));
    }

    #[test]
    fn skips_malformed_signature_rows() {
        let sigs = parse_signatures(
            "PNG\timages\tpng\t0\t89504E47\nBAD\tother\tx\tnotanumber\tAA\nBAD2\tother\tx\t0\tZZ\nBAD3\tother\tx\t0\tAAA\n",
        );
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].label, "PNG");
    }
}
