//! WordPerfect documents 5.x and 6 or later (`.wpd`, `.wp`, `.doc`... begin
//! with `FF 'WPC'`), text first: the paragraphs of the document area, its
//! accented and special characters, page breaks. **Text WordPerfect 6+ marks
//! as deleted (undo) is kept and flagged**, like Word's tracked deletions.
//! Formatting (fonts, styles, tables' layout), headers, footers and footnote
//! bodies, and pictures are not read. An encrypted document says so.
//!
//! Read from the format's published description (the prefix area, then the
//! document area, where a byte is a character, a one-byte function, a
//! fixed-length function, or a variable-length one) and checked on sample
//! documents against LibreOffice's import. The extended character sets are
//! `assets/wordperfect_charsets.tsv`. Older documents (WordPerfect 4.2 and
//! earlier, WordPerfect for Macintosh) are another format and not read.
//!
//! Every length in the document area is checked against what is left, so a
//! damaged function ends the walk, never the program.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use super::{Block, Run, ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{le16, le32};

/// Bytes of the document area read at most.
const MAX_INPUT: u64 = 256 << 20;
/// Blocks shown at most.
const MAX_BLOCKS: usize = 100_000;

pub struct WordPerfectViewer;

impl ViewerProvider for WordPerfectViewer {
    fn name(&self) -> &'static str {
        "wordperfect"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(b"\xFFWPC") || head.starts_with(WP42_PREFIX)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let (bytes, unreadable, cut) = super::read_tolerant(source.as_ref(), MAX_INPUT);
        Ok(read(&bytes, unreadable, cut))
    }
}

/// The charset tables, `(family, set)` -> code points.
fn charsets() -> &'static HashMap<(u8, u8), Vec<char>> {
    static TABLES: OnceLock<HashMap<(u8, u8), Vec<char>>> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut map = HashMap::new();
        for line in include_str!("../../assets/wordperfect_charsets.tsv").lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let mut f = line.split('\t');
            let (Some(fam), Some(set), Some(list)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            let fam = match fam {
                "5" => 5,
                "6" => 6,
                _ => 0, // the default accented letters of WP 6 (control codes)
            };
            let chars = list
                .split(' ')
                .filter_map(|h| u32::from_str_radix(h, 16).ok())
                .map(|c| char::from_u32(c).unwrap_or(' '))
                .collect();
            map.insert((fam, set.parse().unwrap_or(0)), chars);
        }
        map
    })
}

/// A character of an extended set (`set`, `value`): WP 5 has its own tables for
/// some sets and shares WP 6's for the others. Unknown: a space.
fn extended(family: u8, set: u8, value: u8) -> char {
    if set == 0 && (0x20..0x7F).contains(&value) {
        return char::from(value);
    }
    let tables = charsets();
    let table = if family == 5 {
        tables.get(&(5, set))
    } else {
        None
    }
    .or_else(|| tables.get(&(6, set)));
    table
        .and_then(|t| t.get(usize::from(value)))
        .copied()
        .filter(|c| *c != '\0')
        .unwrap_or(' ')
}

/// Fixed sizes of WordPerfect 5.x's functions 0xC0-0xCF (the whole function).
const FIXED5: [usize; 16] = [4, 9, 11, 3, 3, 5, 6, 7, 4, 5, 6, 6, 8, 10, 10, 12];
/// And of WordPerfect 6's 0xF0-0xFE.
const FIXED6: [usize; 15] = [4, 5, 3, 3, 3, 3, 4, 4, 4, 5, 5, 6, 6, 8, 8];

/// WordPerfect 4.2 (and 4.1) has no magic number: every document begins with
/// this tab-ruler function, then 0x80 bytes of header.
const WP42_PREFIX: &[u8] = &[0xCB, 0x0A, 0x01, 0xF6, 0x01, 0xCB];
const WP42_HEADER: usize = 0x80;

fn read(data: &[u8], unreadable: bool, cut: bool) -> Option<ViewerOutput> {
    if data.starts_with(WP42_PREFIX) && data.len() > WP42_HEADER {
        let mut walker = Walker::new(4);
        walker.walk42(&data[WP42_HEADER..]);
        walker.finish();
        let mut notes = Vec::new();
        if walker.blocks.len() > MAX_BLOCKS {
            walker.blocks.truncate(MAX_BLOCKS);
            notes.push(ViewerNote::Truncated);
        }
        if unreadable {
            notes.push(ViewerNote::Partial);
        }
        let properties = vec![(
            "Format".to_string(),
            "WordPerfect 4.2 (text only: accented letters are not read)".to_string(),
        )];
        return Some(output(properties, walker.blocks, notes));
    }
    if !data.starts_with(b"\xFFWPC") || data.len() < 16 {
        return None;
    }
    let area = le32(data, 4)? as usize;
    let (product, file_type, major, minor) = (data[8], data[9], data[10], data[11]);
    let encrypted = le16(data, 12)? != 0;
    // Only documents: 5.x is major 0, 6 and later 2.
    if product != 1 || file_type != 10 || !matches!(major, 0 | 2) || area >= data.len() {
        return None;
    }
    let family = if major == 0 { 5 } else { 6 };
    let version = match (major, minor) {
        (0, 0) => "WordPerfect 5.0".to_string(),
        (0, _) => "WordPerfect 5.1/5.2".to_string(),
        (_, m) => format!("WordPerfect 6+ (minor {m})"),
    };
    let properties = vec![
        ("Format".to_string(), version),
        (
            "Encrypted".to_string(),
            if encrypted { "yes" } else { "no" }.to_string(),
        ),
    ];
    let mut notes = Vec::new();
    if encrypted {
        notes.push(ViewerNote::Encrypted);
        return Some(output(properties, Vec::new(), notes));
    }
    let body = &data[area..];
    let mut walker = Walker::new(family);
    if family == 5 {
        walker.walk5(body);
    } else {
        walker.walk6(body);
    }
    walker.finish();
    let mut blocks = walker.blocks;
    if blocks.len() > MAX_BLOCKS {
        blocks.truncate(MAX_BLOCKS);
        notes.push(ViewerNote::Truncated);
    }
    if unreadable {
        notes.push(ViewerNote::Partial);
    }
    if cut && !notes.contains(&ViewerNote::Truncated) {
        notes.push(ViewerNote::Truncated);
    }
    Some(output(properties, blocks, notes))
}

fn output(
    properties: Vec<(String, String)>,
    blocks: Vec<Block>,
    notes: Vec<ViewerNote>,
) -> ViewerOutput {
    ViewerOutput::content(
        "wordperfect",
        ViewerContent::Document {
            properties,
            blocks,
            page_labels: Vec::new(),
        },
        0,
        1,
        notes,
    )
}

/// The paragraphs being built, with the current deleted/inserted state.
struct Walker {
    family: u8,
    blocks: Vec<Block>,
    runs: Vec<Run>,
    text: String,
    deleted: bool,
    inserted: bool,
}

impl Walker {
    fn new(family: u8) -> Walker {
        Walker {
            family,
            blocks: Vec::new(),
            runs: Vec::new(),
            text: String::new(),
            deleted: false,
            inserted: false,
        }
    }

    fn push(&mut self, c: char) {
        self.text.push(c);
    }

    /// Closes the text so far as a run with the current state.
    fn close_run(&mut self) {
        if !self.text.is_empty() {
            self.runs.push(Run {
                text: std::mem::take(&mut self.text),
                deleted: self.deleted,
                inserted: self.inserted,
                ..Run::default()
            });
        }
    }

    fn end_paragraph(&mut self) {
        self.close_run();
        if !self.runs.is_empty() && self.blocks.len() < MAX_BLOCKS + 1 {
            self.blocks.push(Block::Paragraph {
                runs: std::mem::take(&mut self.runs),
            });
        }
    }

    fn finish(&mut self) {
        self.end_paragraph();
    }

    fn page_break(&mut self) {
        self.end_paragraph();
        if !matches!(self.blocks.last(), Some(Block::PageBreak)) {
            self.blocks.push(Block::PageBreak);
        }
    }

    /// WordPerfect 5.x: the document area is a stream of characters and
    /// functions; 0xC0-0xCF are fixed-length (first and last byte alike),
    /// 0xD0-0xFF variable-length (`code, subcode, u16 size, data..., code`).
    fn walk5(&mut self, b: &[u8]) {
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            i += 1;
            match c {
                0x0A => self.end_paragraph(),
                0x0B | 0x0D => self.push(' '),
                0x0C => self.page_break(),
                0x20..=0x7E => self.push(char::from(c)),
                140 | 153 => self.end_paragraph(),
                144..=149 => self.push(' '),
                160 => self.push('\u{A0}'),
                169..=171 => self.push('-'),
                0xC0 => {
                    // extended character: value, set, closing code
                    if let (Some(&v), Some(&s)) = (b.get(i), b.get(i + 1)) {
                        self.push(extended(self.family, s, v));
                    }
                    i += 3;
                }
                0xC1..=0xCF => i += FIXED5[usize::from(c - 0xC0)] - 1,
                0xD0..=0xFF => {
                    // subgroup byte, a u16 size of what follows
                    let size = le16(b, i + 1).map_or(0, usize::from);
                    i += 3 + size;
                }
                _ => {}
            }
        }
    }

    /// WordPerfect 4.2: ASCII text; `0x0A` hard return, `0x0D` soft return;
    /// the bytes from 0x80 on are one-byte codes (attributes, hyphens), and
    /// from 0xC0 a function that runs to the next byte of the same value.
    fn walk42(&mut self, b: &[u8]) {
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            i += 1;
            match c {
                0x0A => self.end_paragraph(),
                0x0C => self.page_break(),
                0x0D => self.push(' '),
                0x20..=0x7E => self.push(char::from(c)),
                0xC0..=0xFF => {
                    let end = b[i..b.len().min(i + 24)].iter().position(|x| *x == c);
                    if let Some(n) = end {
                        i += n + 1;
                    }
                }
                _ => {}
            }
        }
    }

    /// WordPerfect 6 and later: the same idea with other code ranges; a
    /// variable-length function's size counts its whole length.
    fn walk6(&mut self, b: &[u8]) {
        let mut i = 0;
        // A soft hyphen (0x85) just before: the line end joins the word.
        let mut hyphenated = false;
        while i < b.len() {
            let c = b[i];
            i += 1;
            let after_hyphen = std::mem::replace(&mut hyphenated, c == 0x85);
            match c {
                241 => {
                    // undo / insert marker: the second byte says which
                    match b.get(i) {
                        Some(0) => {
                            self.close_run();
                            self.deleted = true;
                        }
                        Some(1) => {
                            self.close_run();
                            self.deleted = false;
                        }
                        _ => {}
                    }
                    i += FIXED6[1] - 1;
                }
                1..=32 => {
                    if let Some(ch) = charsets().get(&(0, 0)).and_then(|t| t.get(usize::from(c))) {
                        self.push(*ch);
                    }
                }
                33..=126 => self.push(char::from(c)),
                128 => self.push(' '),
                129 => self.push('\u{A0}'),
                132 => self.push('-'),
                135 | 137 => self.end_paragraph(),
                138 => {
                    // up to the closing code around a page number
                    while i < b.len() && b[i] != 139 {
                        i += 1;
                    }
                    i += 1;
                }
                198 => self.push('\t'),
                // A soft end of line: a space, or nothing after a hyphen.
                0xCF if !after_hyphen => self.push(' '),
                // The gap a paragraph's first sentence leaves before the next.
                0xCC if self.text.ends_with(['.', '!', '?', ':']) => self.push(' '),
                0xBC | 0xCF => {}
                208..=239 => {
                    let subgroup = b.get(i).copied().unwrap_or(0);
                    let size = le16(b, i + 1).map_or(4, usize::from).max(4);
                    i += size - 1;
                    match (c, subgroup) {
                        (208, 20..=22) if after_hyphen => {}
                        (208, 1..=3) | (208, 20..=22) | (213, _) => self.push(' '),
                        (208, 10) | (224, _) => self.push('\t'),
                        (208, 4..=19) | (208, 23..=28) => self.end_paragraph(),
                        _ => {}
                    }
                }
                240 => {
                    if let (Some(&v), Some(&s)) = (b.get(i), b.get(i + 1)) {
                        self.push(extended(self.family, s, v));
                    }
                    i += 3;
                }
                242..=254 => i += FIXED6[usize::from(c - 240)] - 1,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
