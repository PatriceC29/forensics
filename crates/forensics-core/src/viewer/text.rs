//! Text, and what's readable in anything else (§12): the last viewer, it
//! takes whatever the others don't.
//!
//! **The encoding is detected, and can be forced**: a byte order mark
//! first (UTF-8, UTF-16 LE/BE); UTF-16 without one from where its zero
//! bytes fall; valid UTF-8; otherwise Windows-1252, the usual single-byte
//! text of a Windows machine (Mac OS Roman, Cyrillic, Shift_JIS... are one
//! choice away, [`ViewOptions::encoding`], any WHATWG label `encoding_rs`
//! knows). What doesn't read as text -- too many control characters or
//! undecodable bytes once decoded -- is shown as its **strings** instead
//! (ASCII and UTF-16LE runs of four or more characters, with their offset,
//! the way `strings` and X-Ways' text extraction do), unless an encoding
//! was asked for.
//!
//! JSON and XML are recognized for the view to color; a JSON document
//! written on one line is laid out again (said so: `reformatted`). At most
//! [`MAX_TEXT`] bytes are read (the "Texte" tab shows the whole file).

use std::sync::Arc;

use super::{
    read_range_tolerant, read_tolerant, FoundString, ViewOptions, ViewerContent, ViewerNote,
    ViewerOutput, ViewerProvider,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Bytes read for the view.
const MAX_TEXT: u64 = 4 << 20;
/// The size of a piece of a long text file read for the index.
pub(crate) const PIECE: u64 = MAX_TEXT;
/// Characters of a piece repeated at the start of the next one (from a
/// word's start): a word or a phrase cut between two pieces is whole in one.
pub const SEAM: usize = 1024;
/// Strings listed at most.
const MAX_STRINGS: usize = 50_000;
/// A string's characters at most (the rest cut).
const MAX_STRING_LEN: usize = 2_000;
/// A string's characters at least.
const MIN_STRING_LEN: usize = 4;

pub struct TextViewer;

impl ViewerProvider for TextViewer {
    fn name(&self) -> &'static str {
        "text"
    }

    fn accepts(&self, _head: &[u8], _name: &str) -> bool {
        true
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        if source.is_empty() {
            return Ok(None);
        }
        let (bytes, unreadable, truncated) = read_tolerant(source.as_ref(), MAX_TEXT);
        let mut notes = Vec::new();
        if unreadable {
            notes.push(ViewerNote::Unreadable);
        }
        if truncated {
            notes.push(ViewerNote::Truncated);
        }
        let forced = options
            .encoding
            .as_deref()
            .and_then(|l| encoding_rs::Encoding::for_label(l.as_bytes()));
        let (text, encoding) = match forced {
            Some(enc) => (decode_with(&bytes, enc), enc),
            None => {
                let enc = detect(&bytes);
                let text = decode_with(&bytes, enc);
                if !looks_like_text(&text) {
                    let content = ViewerContent::Strings {
                        strings: strings(&bytes),
                    };
                    return Ok(Some(ViewerOutput::content("text", content, 0, 1, notes)));
                }
                (text, enc)
            }
        };
        let syntax = syntax_of(name, &text);
        let (text, reformatted) = match syntax {
            Some("json") if !truncated => reformat_json(text),
            _ => (text, false),
        };
        let content = ViewerContent::Text {
            text,
            encoding: encoding.name().to_string(),
            detected: forced.is_none(),
            syntax,
            reformatted,
        };
        Ok(Some(ViewerOutput::content("text", content, 0, 1, notes)))
    }
}

/// The encoding of `bytes`, from their content.
pub(crate) fn detect(bytes: &[u8]) -> &'static encoding_rs::Encoding {
    if let Some((enc, _)) = encoding_rs::Encoding::for_bom(bytes) {
        return enc;
    }
    // UTF-16 without a mark: one zero byte in two, always on the same side
    // (text in Latin script), over the first 4 KiB.
    let sample = &bytes[..bytes.len().min(4096) & !1];
    if sample.len() >= 8 {
        let pairs = sample.len() / 2;
        let zero_even = sample.iter().step_by(2).filter(|&&b| b == 0).count();
        let zero_odd = sample
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        if zero_odd * 10 > pairs * 3 && zero_even * 20 < pairs {
            return encoding_rs::UTF_16LE;
        }
        if zero_even * 10 > pairs * 3 && zero_odd * 20 < pairs {
            return encoding_rs::UTF_16BE;
        }
    }
    match std::str::from_utf8(bytes) {
        Ok(_) => encoding_rs::UTF_8,
        // Cut in the middle of a character at the end (a truncated read):
        // still UTF-8.
        Err(e) if e.error_len().is_none() => encoding_rs::UTF_8,
        Err(_) => encoding_rs::WINDOWS_1252,
    }
}

fn decode_with(bytes: &[u8], enc: &'static encoding_rs::Encoding) -> String {
    // Decodes past a mark of its own encoding, replaces what doesn't decode.
    let (text, _, _) = enc.decode(bytes);
    text.into_owned()
}

/// The encoding of a text file, told from its first bytes -- `None` when
/// they don't read as text (a binary).
pub(crate) fn plain_encoding(source: &dyn DataSource) -> Option<&'static encoding_rs::Encoding> {
    let (bytes, _, _) = read_tolerant(source, MAX_TEXT);
    let enc = detect(&bytes);
    looks_like_text(&decode_with(&bytes, enc)).then_some(enc)
}

/// Reads `source` as text in pieces of `PIECE` bytes, each handed to `f`
/// with the offset its own text starts at and how many characters at its
/// start repeat the end of the piece before (`SEAM` at most, from a word's
/// start; 0 for the first): a word or a phrase cut between two pieces is
/// whole in one. One decoder runs through the whole file, so a character
/// split between two pieces is not lost. `f` returns `false` to stop. A
/// stretch that can't be read is skipped as zeros.
pub(crate) fn stream_text(
    source: &dyn DataSource,
    enc: &'static encoding_rs::Encoding,
    f: &mut dyn FnMut(u64, &str, usize) -> bool,
) {
    let mut decoder = enc.new_decoder_with_bom_removal();
    let len = source.len();
    let mut at = 0u64;
    let mut carried = String::new();
    while at < len {
        let end = (at + PIECE).min(len);
        // Whole code units: the pieces of UTF-16 start on even offsets.
        let end = if end < len { end & !1 } else { end };
        let (bytes, _, _) = read_range_tolerant(source, at, end);
        let mut out = String::with_capacity(
            carried.len() + decoder.max_utf8_buffer_length(bytes.len()).unwrap_or(0),
        );
        out.push_str(&carried);
        let seam = carried.chars().count();
        let _ = decoder.decode_to_string(&bytes, &mut out, end >= len);
        if !f(at, &out, seam) {
            return;
        }
        carried = seam_of(&out[carried.len()..]).to_string();
        at = end;
    }
}

/// The end of a piece's own text the next piece starts with: its last `SEAM`
/// characters, from the first word that starts in them (the whole of them
/// when none does: one very long word).
pub(crate) fn seam_of(text: &str) -> &str {
    let from = text
        .char_indices()
        .rev()
        .nth(SEAM - 1)
        .map_or(0, |(i, _)| i);
    let tail = &text[from..];
    // A word cut at the tail's start is left out: the next piece starts at a
    // word's start.
    match tail.char_indices().find(|(_, c)| !c.is_alphanumeric()) {
        Some((i, c)) if from > 0 => &tail[i + c.len_utf8()..],
        _ => tail,
    }
}

/// The text of the piece of `source` starting at `offset`, decoded by itself.
pub(crate) fn text_piece(
    source: &dyn DataSource,
    enc: &'static encoding_rs::Encoding,
    offset: u64,
) -> String {
    let end = (offset + PIECE).min(source.len());
    let (bytes, _, _) = read_range_tolerant(source, offset, end);
    let mut decoder = if offset == 0 {
        enc.new_decoder_with_bom_removal()
    } else {
        enc.new_decoder_without_bom_handling()
    };
    let mut out = String::with_capacity(decoder.max_utf8_buffer_length(bytes.len()).unwrap_or(0));
    let _ = decoder.decode_to_string(&bytes, &mut out, true);
    out
}

/// Whether decoded text reads as text: control characters (but tab, line
/// ends, form feed, escape), NULs and replacement characters at most 2 %.
/// Bytes of each sample [`clearly_binary`] looks at past the head.
const SAMPLE: u64 = 64 * 1024;

/// Whether `source` is clearly not text: its start (`head`, already read), and a
/// sample from its middle and one from its end, each with more than one character in
/// ten a control character or undecodable -- five times [`looks_like_text`]'s
/// threshold: a picture, a video, a program, an encrypted file, binary all through. A
/// file with text after a binary header (Chrome's `.pak`: a table, then the
/// interface's strings) has a sample that is not, and is read as before; so is what
/// is between the two thresholds.
pub(crate) fn clearly_binary(source: &dyn DataSource, head: &[u8]) -> bool {
    if !binary_sample(head) {
        return false;
    }
    let len = source.len();
    let seen = head.len() as u64;
    if len <= seen {
        return true;
    }
    [len / 2, len.saturating_sub(SAMPLE)]
        .into_iter()
        .filter(|&at| at >= seen)
        .all(|at| {
            let sample = source
                .read_range(at..(at + SAMPLE).min(len))
                .unwrap_or_default();
            sample.is_empty() || binary_sample(&sample)
        })
}

/// Whether `bytes` are more than one character in ten a control character or
/// undecodable.
fn binary_sample(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let text = decode_with(bytes, detect(bytes));
    let (mut total, mut bad) = (0usize, 0usize);
    for c in text.chars() {
        total += 1;
        let control = (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r' | '\x0c' | '\x1b');
        if control || c == '\u{7f}' || c == '\u{fffd}' {
            bad += 1;
        }
    }
    total > 0 && bad * 10 > total
}

fn looks_like_text(text: &str) -> bool {
    let mut total = 0usize;
    let mut bad = 0usize;
    for c in text.chars().take(1 << 20) {
        total += 1;
        let control = (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r' | '\x0c' | '\x1b');
        if control || c == '\u{7f}' || c == '\u{fffd}' {
            bad += 1;
        }
    }
    total > 0 && bad * 50 <= total
}

/// The format to color, from the name first, else the content's start.
fn syntax_of(name: &str, text: &str) -> Option<&'static str> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "json" | "jsonl" | "geojson" | "har" => return Some("json"),
        "xml" | "plist" | "xhtml" | "html" | "htm" | "svg" | "xaml" | "manifest" | "config"
        | "csproj" | "vbproj" | "xsd" | "xsl" | "kml" | "gpx" | "rss" | "atom" => {
            return Some("xml")
        }
        _ => {}
    }
    let start = text.trim_start_matches('\u{feff}').trim_start();
    if start.starts_with("<?xml") || start.starts_with("<!DOCTYPE") || start.starts_with("<plist") {
        return Some("xml");
    }
    if (start.starts_with('{') || start.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(start).is_ok()
    {
        return Some("json");
    }
    None
}

/// A JSON document on (nearly) one line, laid out again; anything else as
/// it is.
fn reformat_json(text: String) -> (String, bool) {
    let lines = text.lines().count();
    if lines > 3 || text.len() < 200 {
        return (text, false);
    }
    match serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}')) {
        Ok(v) => match serde_json::to_string_pretty(&v) {
            Ok(pretty) => (pretty, true),
            Err(_) => (text, false),
        },
        Err(_) => (text, false),
    }
}

/// ASCII and UTF-16LE strings of `bytes`, by offset.
pub(crate) fn strings(bytes: &[u8]) -> Vec<FoundString> {
    let printable = |b: u8| (0x20..0x7f).contains(&b) || b == b'\t';
    let mut out = Vec::new();
    // ASCII runs.
    let mut start = None;
    for (i, &b) in bytes.iter().chain(std::iter::once(&0u8)).enumerate() {
        match (printable(b) && i < bytes.len(), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= MIN_STRING_LEN {
                    out.push(found(s, &bytes[s..i], false));
                }
                start = None;
            }
            _ => {}
        }
    }
    // UTF-16LE runs: printable byte then zero, at either alignment.
    for align in 0..2 {
        let mut start = None;
        let mut i = align;
        while i + 1 < bytes.len() + 2 {
            let ok = i + 1 < bytes.len() && printable(bytes[i]) && bytes[i + 1] == 0;
            match (ok, start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    if (i - s) / 2 >= MIN_STRING_LEN {
                        let ascii: Vec<u8> = bytes[s..i].iter().step_by(2).copied().collect();
                        out.push(found(s, &ascii, true));
                    }
                    start = None;
                }
                _ => {}
            }
            i += 2;
        }
    }
    out.sort_by_key(|s| s.offset);
    out.truncate(MAX_STRINGS);
    out
}

fn found(offset: usize, ascii: &[u8], wide: bool) -> FoundString {
    let mut text = String::from_utf8_lossy(&ascii[..ascii.len().min(MAX_STRING_LEN)]).into_owned();
    if ascii.len() > MAX_STRING_LEN {
        text.push('…');
    }
    FoundString {
        offset: offset as u64,
        text,
        wide,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word cut where one piece ends is whole at the start of the next,
    /// which repeats the end of the one before from a word's start.
    #[test]
    fn a_word_cut_between_two_pieces_is_whole_in_the_next() {
        use crate::datasource::memory::BytesSource;
        let mut text = "mot ".repeat(PIECE as usize / 4 + 10);
        // "contrat de bail" across the first edge, "contrat" itself cut.
        let at = PIECE as usize - 3;
        text.replace_range(at..at + 15, "contrat de bail");
        let source = BytesSource::new(text.into_bytes());
        let mut pieces = Vec::new();
        stream_text(&source, encoding_rs::UTF_8, &mut |_, piece, seam| {
            pieces.push((piece.to_string(), seam));
            true
        });
        assert_eq!(pieces[0].1, 0);
        let (second, seam) = &pieces[1];
        assert!(*seam > 0 && *seam <= SEAM);
        assert!(second.contains("contrat de bail"), "whole in the second");
        // The repeated part starts at a word's start, and is the end of the
        // first piece.
        let repeated: String = second.chars().take(*seam).collect();
        assert!(repeated.starts_with("mot") || repeated.starts_with("contrat"));
        assert!(pieces[0].0.ends_with(&repeated));
    }

    #[test]
    fn encodings_are_detected() {
        assert_eq!(detect("héllo".as_bytes()), encoding_rs::UTF_8);
        assert_eq!(detect(b"\xef\xbb\xbfhi"), encoding_rs::UTF_8);
        let le: Vec<u8> = "plain text here"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(detect(&le), encoding_rs::UTF_16LE);
        let be: Vec<u8> = "plain text here"
            .encode_utf16()
            .flat_map(|u| u.to_be_bytes())
            .collect();
        assert_eq!(detect(&be), encoding_rs::UTF_16BE);
        assert_eq!(detect(b"caf\xe9 cr\xe8me"), encoding_rs::WINDOWS_1252);
        assert_eq!(decode_with(b"caf\xe9", encoding_rs::WINDOWS_1252), "café");
        // Cut inside a character: still UTF-8.
        assert_eq!(detect(&"é".as_bytes()[..1]), encoding_rs::UTF_8);
    }

    #[test]
    fn binary_shows_its_strings() {
        let mut bin = vec![0u8, 1, 2, 3, 0xff];
        bin.extend_from_slice(b"Hello world");
        bin.extend_from_slice(&[0, 0, 9, 0x80]);
        bin.extend("WIDE".encode_utf16().flat_map(|u| u.to_le_bytes()));
        bin.extend_from_slice(&[0, 0, 0xfe, b'a', b'b']);
        assert!(!looks_like_text(&decode_with(&bin, detect(&bin))));
        let s = strings(&bin);
        assert_eq!(
            s.iter()
                .map(|s| (s.offset, s.text.as_str(), s.wide))
                .collect::<Vec<_>>(),
            [(5, "Hello world", false), (20, "WIDE", true)]
        );
    }

    #[test]
    fn json_and_xml_are_recognized() {
        assert_eq!(syntax_of("a.txt", "{\"a\": 1}"), Some("json"));
        assert_eq!(
            syntax_of("a.txt", "<?xml version=\"1.0\"?><a/>"),
            Some("xml")
        );
        assert_eq!(syntax_of("Info.plist", "x"), Some("xml"));
        assert_eq!(syntax_of("a.txt", "{not json"), None);
        let one_line = format!("{{\"k\":[{}]}}", vec!["1"; 100].join(","));
        let (pretty, changed) = reformat_json(one_line);
        assert!(changed && pretty.lines().count() > 100);
    }

    #[test]
    fn a_long_text_file_is_read_in_pieces_that_join_back_whole() {
        use crate::datasource::memory::BytesSource;
        // 9 MiB of lines with multi-byte characters across the piece edges.
        let line = "ligne de log avec des accents é è à ü et une fin\n";
        let mut text = String::new();
        while text.len() < 9 << 20 {
            text.push_str(line);
        }
        text.push_str("needle at the very end\n");
        for enc in [encoding_rs::UTF_8, encoding_rs::UTF_16LE] {
            let bytes: Vec<u8> = if enc == encoding_rs::UTF_8 {
                text.as_bytes().to_vec()
            } else {
                let mut v = vec![0xFF, 0xFE];
                v.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
                v
            };
            let source = BytesSource::new(bytes);
            assert_eq!(plain_encoding(&source), Some(enc));
            let (mut joined, mut pieces, mut last_offset) = (String::new(), 0, 0);
            stream_text(&source, enc, &mut |at, piece, seam| {
                pieces += 1;
                last_offset = at;
                // Its own text: past what repeats the piece before.
                let own = piece
                    .char_indices()
                    .nth(seam)
                    .map_or(piece.len(), |(i, _)| i);
                assert!(seam == 0 || pieces > 1);
                joined.push_str(&piece[own..]);
                true
            });
            assert!(pieces >= 3, "{pieces} pieces");
            assert_eq!(joined, text, "{enc:?}");
            // A piece alone, decoded by itself, ends with the needle.
            assert!(text_piece(&source, enc, last_offset).contains("needle at the very end"));
            // Stopping stops.
            let mut n = 0;
            stream_text(&source, enc, &mut |_, _, _| {
                n += 1;
                false
            });
            assert_eq!(n, 1);
        }
        // A binary file is not text.
        let binary = BytesSource::new((0..=255u8).cycle().take(100_000).collect());
        assert_eq!(plain_encoding(&binary), None);
    }
}
