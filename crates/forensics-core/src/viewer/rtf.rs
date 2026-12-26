//! Rich Text Format (`.rtf`, and the Word documents saved in it under a
//! `.doc` name): the text, its bold / italic / underline, the tables, the
//! headers, footers and footnotes, and the properties of the `\info` group.
//!
//! RTF is a stream of groups (`{ ... }`) holding control words (`\par`,
//! `\b`, `\u233`) and text. Each group inherits its parent's character
//! formatting and code page and gives them back when it closes. A group that
//! is a destination -- the font and color tables, the style sheet, a
//! picture, a field's instruction, anything marked `\*` that is not known --
//! is skipped whole. Bytes written `\'e9` (and raw bytes above 0x7F) are in
//! the code page of the current font (`\fcharset`) or of the document
//! (`\ansicpg`); `\uN` is a UTF-16 unit followed by the `\ucN` characters a
//! reader without Unicode would show, which are skipped.
//!
//! Written from the specification's public description (RTF 1.9.1); checked
//! against LibreOffice's text of 77 real files (a few hundred words each).
//! Everything is bounded: groups deep at most [`MAX_DEPTH`], text and blocks
//! capped, `\binN` skips only what the file holds, a damaged file shows what
//! was read.

use std::collections::HashMap;
use std::sync::Arc;

use super::codepage;
use super::office::merge_runs;
use super::{Block, Run, ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Bytes read at most.
const MAX_BYTES: u64 = 256 << 20;
/// Groups open at once at most.
const MAX_DEPTH: usize = 512;
/// Blocks kept at most.
const MAX_BLOCKS: usize = 200_000;
/// Characters of text kept at most.
const MAX_CHARS: usize = 64 << 20;

pub struct RtfViewer;

impl ViewerProvider for RtfViewer {
    fn name(&self) -> &'static str {
        "rtf"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        is_rtf(head)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let (bytes, unreadable, cut) = super::read_tolerant(source.as_ref(), MAX_BYTES);
        if !is_rtf(&bytes) {
            return Ok(None);
        }
        let parsed = parse(&bytes);
        let mut notes = Vec::new();
        if unreadable || cut || parsed.damaged {
            notes.push(ViewerNote::Partial);
        }
        if parsed.truncated {
            notes.push(ViewerNote::Truncated);
        }
        Ok(Some(ViewerOutput::content(
            "rtf",
            ViewerContent::Document {
                properties: parsed.properties,
                blocks: parsed.blocks,
                page_labels: Vec::new(),
            },
            0,
            1,
            notes,
        )))
    }
}

/// `{\rtf`, after the white space and byte order mark a writer may put first.
fn is_rtf(head: &[u8]) -> bool {
    let head = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    let start = head
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(head.len());
    head.get(start..start + 5) == Some(b"{\\rtf")
}

/// What a group is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dest {
    /// Body text.
    Text,
    /// Skipped, with everything in it.
    Skip,
    /// The font table: only `\fN` and `\fcharsetN` are read.
    Fonts,
    /// The `\info` group.
    Info,
    /// A property of `\info`: its text is kept under that key.
    Prop(&'static str),
    /// A date of `\info`: `\yr \mo \dy \hr \min`.
    Date(&'static str),
    /// A header, a footer: text kept apart.
    HeaderFooter,
    /// A footnote or endnote.
    Footnote,
}

#[derive(Clone)]
struct State {
    bold: bool,
    italic: bool,
    underline: bool,
    /// `\ucN`: characters to skip after a `\u`.
    uc: usize,
    /// Characters still to skip.
    skip: usize,
    dest: Dest,
    /// The code page of `\'hh` and raw bytes.
    cp: u16,
    /// The font number set in this group (`\fN`).
    font: Option<i32>,
}

struct Parsed {
    properties: Vec<(String, String)>,
    blocks: Vec<Block>,
    damaged: bool,
    truncated: bool,
}

#[derive(Default)]
struct Out {
    blocks: Vec<Block>,
    /// The paragraph being written.
    runs: Vec<Run>,
    /// Table rows done, the row being written, the cells' text.
    rows: Vec<Vec<String>>,
    cells: Vec<String>,
    /// Header/footer and footnote text, apart.
    headers: Vec<String>,
    notes: Vec<String>,
    /// The side text being written (a header, a footnote).
    side: Option<String>,
    chars: usize,
    truncated: bool,
}

impl Out {
    fn text(&mut self, s: &str, st: &State) {
        if self.chars >= MAX_CHARS {
            self.truncated = true;
            return;
        }
        self.chars += s.len();
        if let Some(side) = &mut self.side {
            side.push_str(s);
            return;
        }
        match self.runs.last_mut() {
            Some(r)
                if r.bold == st.bold && r.italic == st.italic && r.underline == st.underline =>
            {
                r.text.push_str(s)
            }
            _ => self.runs.push(Run {
                text: s.to_string(),
                bold: st.bold,
                italic: st.italic,
                underline: st.underline,
                ..Run::default()
            }),
        }
    }

    fn push_block(&mut self, b: Block) {
        if self.blocks.len() >= MAX_BLOCKS {
            self.truncated = true;
            return;
        }
        self.blocks.push(b);
    }

    /// The rows written so far, as a table block.
    fn flush_table(&mut self) {
        if !self.rows.is_empty() {
            let rows = std::mem::take(&mut self.rows);
            self.push_block(Block::Table { rows });
        }
    }

    /// `\par`: the paragraph ends.
    fn paragraph(&mut self) {
        if let Some(side) = &mut self.side {
            side.push('\n');
            return;
        }
        let runs = merge_runs(std::mem::take(&mut self.runs));
        if runs.iter().all(|r| r.text.trim().is_empty()) {
            return;
        }
        self.flush_table();
        self.push_block(Block::Paragraph { runs });
    }

    /// `\cell`: the paragraph's text is a cell.
    fn cell(&mut self) {
        let runs = std::mem::take(&mut self.runs);
        let text: String = runs.iter().map(|r| r.text.as_str()).collect();
        self.cells.push(text.trim().to_string());
    }

    /// `\row`.
    fn row(&mut self) {
        if !self.runs.is_empty() {
            self.cell();
        }
        let cells = std::mem::take(&mut self.cells);
        if cells.iter().any(|c| !c.is_empty()) {
            self.rows.push(cells);
        }
    }
}

/// The code page of a font's `\fcharset`; `None` for the document's.
fn charset_cp(n: i32) -> Option<u16> {
    Some(match n {
        77 => 10000,
        128 => 932,
        129 => 949,
        134 => 936,
        136 => 950,
        161 => 1253,
        162 => 1254,
        163 => 1258,
        177 => 1255,
        178 => 1256,
        186 => 1257,
        204 => 1251,
        222 => 874,
        238 => 1250,
        255 => 437,
        _ => return None,
    })
}

/// Destinations skipped whole, by control word.
fn skipped(word: &str) -> bool {
    matches!(
        word,
        "colortbl"
            | "stylesheet"
            | "listtable"
            | "listoverridetable"
            | "rsidtbl"
            | "generator"
            | "pict"
            | "object"
            | "objdata"
            | "fldinst"
            | "datafield"
            | "themedata"
            | "colorschememapping"
            | "latentstyles"
            | "datastore"
            | "xmlnstbl"
            | "revtbl"
            | "pgptbl"
            | "nonshppict"
            | "shpinst"
            | "mmathPr"
            | "wgrffmtfilter"
            | "template"
            | "private"
            | "falt"
            | "panose"
            | "fontemb"
            | "fontfile"
            | "bkmkstart"
            | "bkmkend"
            | "xe"
            | "tc"
            | "txe"
            | "ftnsep"
            | "ftnsepc"
            | "aftnsep"
            | "aftnsepc"
            | "ftncn"
            | "aftncn"
            | "userprops"
            | "pnseclvl"
            | "pntext"
            | "pntxta"
            | "pntxtb"
    )
}

/// Characters a control word stands for.
fn symbol(word: &str) -> Option<&'static str> {
    Some(match word {
        "tab" => "\t",
        "line" | "lbr" => "\n",
        "lquote" => "\u{2018}",
        "rquote" => "\u{2019}",
        "ldblquote" => "\u{201C}",
        "rdblquote" => "\u{201D}",
        "bullet" => "\u{2022}",
        "endash" => "\u{2013}",
        "emdash" => "\u{2014}",
        "enspace" | "qmspace" => "\u{2002}",
        "emspace" => "\u{2003}",
        "~" => "\u{00A0}",
        "_" => "-",
        "chdate" | "chtime" | "chpgn" | "chftn" => "",
        _ => return None,
    })
}

fn parse(data: &[u8]) -> Parsed {
    let mut out = Out::default();
    let mut properties: Vec<(String, String)> = Vec::new();
    let mut damaged = false;
    let mut doc_cp: u16 = 1252;
    let mut font_cp: HashMap<i32, u16> = HashMap::new();
    let mut stack: Vec<State> = Vec::new();
    let mut st = State {
        bold: false,
        italic: false,
        underline: false,
        uc: 1,
        skip: 0,
        dest: Dest::Text,
        cp: doc_cp,
        font: None,
    };
    // `\'hh` bytes waiting to be decoded together (East Asian pages take two).
    let mut pending: Vec<u8> = Vec::new();
    // A high surrogate from a `\u`, waiting for its low half.
    let mut high: Option<u16> = None;
    // The text of the property or date being read.
    let mut prop = String::new();
    let mut date: [i32; 5] = [0; 5];
    let mut i = 0usize;
    // The start of the first group: the document must open with `{\rtf`.
    while data.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
        i += 1;
    }
    if data.get(i..i + 3) == Some(&[0xEF, 0xBB, 0xBF]) {
        i += 3;
    }

    macro_rules! flush_bytes {
        () => {
            if !pending.is_empty() {
                if st.dest != Dest::Skip && st.dest != Dest::Fonts {
                    let s = codepage::decode(&pending, st.cp);
                    emit(&mut out, &mut prop, &st, &s);
                }
                pending.clear();
            }
        };
    }

    while i < data.len() {
        let b = data[i];
        match b {
            b'{' => {
                flush_bytes!();
                if stack.len() >= MAX_DEPTH {
                    damaged = true;
                    i += 1;
                    continue;
                }
                stack.push(st.clone());
                // `{\*\word ...}`: an unknown destination is skipped; a known
                // one is read by its own word below.
                i += 1;
            }
            b'}' => {
                flush_bytes!();
                i += 1;
                // The close of a special group.
                match st.dest {
                    Dest::Prop(key) => {
                        let v = prop.trim().to_string();
                        if !v.is_empty() {
                            properties.push((key.to_string(), v));
                        }
                        prop.clear();
                    }
                    Dest::Date(key) => {
                        if date[0] > 0 {
                            properties.push((
                                key.to_string(),
                                format!(
                                    "{:04}-{:02}-{:02} {:02}:{:02}",
                                    date[0], date[1], date[2], date[3], date[4]
                                ),
                            ));
                        }
                        date = [0; 5];
                    }
                    Dest::HeaderFooter | Dest::Footnote => {
                        if let Some(text) = out.side.take() {
                            let text = text.trim().to_string();
                            if !text.is_empty() {
                                if st.dest == Dest::Footnote {
                                    out.notes.push(text);
                                } else {
                                    out.headers.push(text);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                match stack.pop() {
                    Some(prev) => st = prev,
                    None => {
                        // More closes than opens: the rest is not part of it.
                        damaged = true;
                        break;
                    }
                }
            }
            b'\\' => {
                i += 1;
                let Some(&c) = data.get(i) else {
                    damaged = true;
                    break;
                };
                if c.is_ascii_alphabetic() {
                    flush_bytes!();
                    let start = i;
                    while data.get(i).is_some_and(u8::is_ascii_alphabetic) {
                        i += 1;
                    }
                    let word = std::str::from_utf8(&data[start..i]).unwrap_or("");
                    // A signed number, then one optional space.
                    let neg = data.get(i) == Some(&b'-');
                    let num_start = if neg { i + 1 } else { i };
                    let mut j = num_start;
                    while data.get(j).is_some_and(u8::is_ascii_digit) {
                        j += 1;
                    }
                    let num: Option<i32> = (j > num_start)
                        .then(|| {
                            std::str::from_utf8(&data[num_start..j])
                                .ok()
                                .and_then(|s| s.parse::<i64>().ok())
                                .map(|n| n.clamp(-1_000_000, 1_000_000) as i32)
                        })
                        .flatten()
                        .map(|n| if neg { -n } else { n });
                    if j > num_start || neg {
                        i = j;
                    }
                    if data.get(i) == Some(&b' ') {
                        i += 1;
                    }
                    control(
                        word,
                        num,
                        &mut st,
                        &mut out,
                        &mut prop,
                        &mut date,
                        &mut doc_cp,
                        &mut font_cp,
                        &mut high,
                    );
                    if word == "bin" {
                        i = i.saturating_add(num.unwrap_or(0).max(0) as usize);
                    }
                } else {
                    i += 1;
                    match c {
                        b'\'' => {
                            let hex = data
                                .get(i..i + 2)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u8::from_str_radix(h, 16).ok());
                            i += 2;
                            if let Some(v) = hex {
                                if st.skip > 0 {
                                    st.skip -= 1;
                                } else {
                                    pending.push(v);
                                }
                            }
                        }
                        b'*' => {
                            flush_bytes!();
                            // The word after it names the destination.
                            let mut j = i;
                            if data.get(j) == Some(&b'\\') {
                                j += 1;
                                let s = j;
                                while data.get(j).is_some_and(u8::is_ascii_alphabetic) {
                                    j += 1;
                                }
                                let w = std::str::from_utf8(&data[s..j]).unwrap_or("");
                                if !known_destination(w) {
                                    st.dest = Dest::Skip;
                                }
                            }
                        }
                        b'\\' | b'{' | b'}' => {
                            flush_bytes!();
                            let s = (c as char).to_string();
                            emit(&mut out, &mut prop, &st, &s);
                        }
                        b'~' | b'_' => {
                            flush_bytes!();
                            if let Some(s) = symbol(if c == b'~' { "~" } else { "_" }) {
                                emit(&mut out, &mut prop, &st, s);
                            }
                        }
                        b'\n' | b'\r' => {
                            flush_bytes!();
                            if st.dest == Dest::Text || out.side.is_some() {
                                out.paragraph();
                            }
                        }
                        _ => {}
                    }
                }
            }
            b'\r' | b'\n' | 0 => {
                i += 1;
            }
            0x80..=0xFF => {
                i += 1;
                if st.skip > 0 {
                    st.skip -= 1;
                } else {
                    pending.push(b);
                }
            }
            _ => {
                flush_bytes!();
                i += 1;
                if st.skip > 0 {
                    st.skip -= 1;
                } else if st.dest != Dest::Skip && st.dest != Dest::Fonts {
                    let s = (b as char).to_string();
                    emit(&mut out, &mut prop, &st, &s);
                }
            }
        }
        if out.truncated {
            break;
        }
    }
    flush_bytes!();
    if !stack.is_empty() {
        // Cut short: the groups still open were never closed.
        damaged = true;
    }
    out.row();
    out.flush_table();
    out.paragraph();
    let mut blocks = out.blocks;
    if !out.headers.is_empty() {
        blocks.push(Block::Section {
            title: "headersFooters".into(),
        });
        for h in out.headers {
            blocks.push(plain(h));
        }
    }
    if !out.notes.is_empty() {
        blocks.push(Block::Section {
            title: "notes".into(),
        });
        for n in out.notes {
            blocks.push(plain(n));
        }
    }
    properties.insert(0, ("Format".to_string(), "RTF".to_string()));
    Parsed {
        properties,
        blocks,
        damaged,
        truncated: out.truncated,
    }
}

/// The words of an RTF document, a paragraph a line (a table's cells apart by tabs); its headers, footers
/// and notes left out. For readers that keep text, not layout (Sticky Notes of Windows 7).
pub(crate) fn plain_text(data: &[u8]) -> String {
    let runs = |runs: &[Run]| runs.iter().map(|r| r.text.as_str()).collect::<String>();
    let mut lines = Vec::new();
    for b in parse(data).blocks {
        match b {
            Block::Paragraph { runs: r } | Block::Heading { runs: r, .. } => lines.push(runs(&r)),
            Block::Table { rows } => lines.extend(rows.into_iter().map(|cells| cells.join("\t"))),
            // Headers, footers and notes come after a section mark: not the note's text.
            Block::Section { .. } => break,
            _ => {}
        }
    }
    lines.join("\n")
}

fn plain(text: String) -> Block {
    Block::Paragraph {
        runs: vec![Run {
            text,
            ..Run::default()
        }],
    }
}

/// Writes `s` where the current destination wants it: the body, a property.
fn emit(out: &mut Out, prop: &mut String, st: &State, s: &str) {
    match st.dest {
        Dest::Skip | Dest::Fonts | Dest::Info | Dest::Date(_) => {}
        Dest::Prop(_) => prop.push_str(s),
        Dest::Text | Dest::HeaderFooter | Dest::Footnote => out.text(s, st),
    }
}

/// Destinations marked `\*` that are read (the rest is skipped).
fn known_destination(word: &str) -> bool {
    matches!(
        word,
        "fldrslt"
            | "header"
            | "footer"
            | "headerl"
            | "headerr"
            | "headerf"
            | "footerl"
            | "footerr"
            | "footerf"
            | "footnote"
            | "ftnsep"
            | "ftnsepc"
    ) && !skipped(word)
}

#[allow(clippy::too_many_arguments)]
fn control(
    word: &str,
    num: Option<i32>,
    st: &mut State,
    out: &mut Out,
    prop: &mut String,
    date: &mut [i32; 5],
    doc_cp: &mut u16,
    font_cp: &mut HashMap<i32, u16>,
    high: &mut Option<u16>,
) {
    let on = num != Some(0);
    // Inside a skipped group only the structure matters.
    if st.dest == Dest::Skip {
        return;
    }
    // The font table: which code page each font writes in.
    if st.dest == Dest::Fonts {
        match word {
            "f" => st.font = num,
            "fcharset" => {
                if let (Some(f), Some(cp)) = (st.font, num.and_then(charset_cp)) {
                    font_cp.insert(f, cp);
                }
            }
            _ => {}
        }
        return;
    }
    // A date of `\info`.
    if let Dest::Date(_) = st.dest {
        let slot = match word {
            "yr" => Some(0),
            "mo" => Some(1),
            "dy" => Some(2),
            "hr" => Some(3),
            "min" => Some(4),
            _ => None,
        };
        if let (Some(k), Some(n)) = (slot, num) {
            date[k] = n;
        }
        return;
    }
    if skipped(word) {
        st.dest = Dest::Skip;
        return;
    }
    match word {
        "fonttbl" => st.dest = Dest::Fonts,
        "info" => st.dest = Dest::Info,
        "title" if st.dest == Dest::Info => st.dest = Dest::Prop("title"),
        "subject" if st.dest == Dest::Info => st.dest = Dest::Prop("subject"),
        "author" if st.dest == Dest::Info => st.dest = Dest::Prop("creator"),
        "operator" if st.dest == Dest::Info => st.dest = Dest::Prop("lastModifiedBy"),
        "company" if st.dest == Dest::Info => st.dest = Dest::Prop("company"),
        "manager" if st.dest == Dest::Info => st.dest = Dest::Prop("manager"),
        "category" if st.dest == Dest::Info => st.dest = Dest::Prop("category"),
        "keywords" if st.dest == Dest::Info => st.dest = Dest::Prop("keywords"),
        "doccomm" if st.dest == Dest::Info => st.dest = Dest::Prop("description"),
        "creatim" if st.dest == Dest::Info => st.dest = Dest::Date("created"),
        "revtim" if st.dest == Dest::Info => st.dest = Dest::Date("modified"),
        "printim" if st.dest == Dest::Info => st.dest = Dest::Date("lastPrinted"),
        "header" | "headerl" | "headerr" | "headerf" | "footer" | "footerl" | "footerr"
        | "footerf"
            if out.side.is_none() =>
        {
            st.dest = Dest::HeaderFooter;
            out.side = Some(String::new());
        }
        "footnote" if out.side.is_none() => {
            st.dest = Dest::Footnote;
            out.side = Some(String::new());
        }
        // Properties inside `\info` we do not keep.
        _ if st.dest == Dest::Info => st.dest = Dest::Skip,
        "ansicpg" => {
            if let Some(n) = num.filter(|n| (1..=65535).contains(n)) {
                *doc_cp = n as u16;
                st.cp = n as u16;
            }
        }
        "mac" => {
            *doc_cp = 10000;
            st.cp = 10000;
        }
        "pc" => {
            *doc_cp = 437;
            st.cp = 437;
        }
        "pca" => {
            *doc_cp = 850;
            st.cp = 850;
        }
        "f" => {
            st.font = num;
            st.cp = num
                .and_then(|n| font_cp.get(&n).copied())
                .unwrap_or(*doc_cp);
        }
        "uc" => st.uc = num.unwrap_or(1).clamp(0, 16) as usize,
        "u" => {
            let Some(n) = num else { return };
            // A negative number is a unit over 0x7FFF.
            let unit = (n as i64).rem_euclid(65536) as u16;
            let s = match (unit, high.take()) {
                (0xDC00..=0xDFFF, Some(h)) => {
                    char::decode_utf16([h, unit]).next().and_then(Result::ok)
                }
                (0xD800..=0xDBFF, _) => {
                    *high = Some(unit);
                    None
                }
                _ => char::from_u32(u32::from(unit)),
            };
            if let Some(c) = s {
                let t = c.to_string();
                emit(out, prop, st, &t);
            }
            st.skip = st.uc;
        }
        "b" => st.bold = on,
        "i" => st.italic = on,
        "ul" | "uld" | "uldb" | "ulw" | "ulth" | "ulwave" => st.underline = on,
        "ulnone" => st.underline = false,
        "plain" => {
            st.bold = false;
            st.italic = false;
            st.underline = false;
        }
        "par" | "sect" => out.paragraph(),
        "page" => {
            out.paragraph();
            out.push_block(Block::PageBreak);
        }
        "cell" | "nestcell" => out.cell(),
        "row" | "nestrow" => out.row(),
        _ => {
            if let Some(s) = symbol(word) {
                emit(out, prop, st, s);
            }
        }
    }
}

#[cfg(test)]
mod tests;
