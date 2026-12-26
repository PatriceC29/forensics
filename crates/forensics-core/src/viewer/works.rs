//! Microsoft Works word processor documents (`.wps`), text first: the text of
//! the document, its header and footer, its footnotes' marks and page breaks,
//! with the document's properties. Formatting (fonts, styles, layout) and
//! embedded pictures are not read.
//!
//! Three families, told apart as Works did over the years:
//! * **Works 2 for DOS and 3/4 for Windows** (one layout): the file (or, from
//!   Works 3 on, the `MN0` stream of an OLE2 container) begins with a 0x100-byte
//!   header; the text follows it, 8-bit in the code page recorded at `0x10` (437 when it says
//!   nothing in a DOS file), `0D 0A` ending a paragraph.
//! * **Works 2000, 7 and 8** (`CONTENTS` stream, `CHNKINK` / `CHNKWKS`): an
//!   index of named entries (`TEXT` among them) over UTF-16LE text.
//! * Works for Macintosh and the database/spreadsheet files are other formats.
//!
//! Written from the files themselves and the published descriptions of the
//! format (libwps, as a reference only); every offset and length is checked
//! against the data, and the amount of text is capped.

use std::sync::Arc;

use super::codepage;
use super::{Block, Run, ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{le16, le32};
use crate::filesystem::ole::{self, Cfb};

/// Blocks shown at most.
const MAX_BLOCKS: usize = 50_000;
/// Bytes of text read at most.
const MAX_TEXT: usize = 64 << 20;
/// Entries of the Works 8 index at most.
const MAX_ENTRIES: usize = 4_096;

pub struct WorksViewer;

impl ViewerProvider for WorksViewer {
    fn name(&self) -> &'static str {
        "works"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        let wps = name.to_ascii_lowercase().ends_with(".wps");
        // The non-OLE layout has a weak signature: its extension too.
        (wps && head.len() >= 2 && head[0] < 8 && head[1] == 0xFE)
            || head.starts_with(&ole::SIGNATURE)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let head = source
            .read_range(0..source.len().min(2))
            .unwrap_or_default();
        if head.first() != Some(&0xD0) {
            // Not OLE2: Works 2 for DOS.
            let (bytes, _, cut) = super::read_tolerant(source.as_ref(), MAX_TEXT as u64);
            return Ok(layout4(&bytes, Vec::new(), cut));
        }
        let Ok(cfb) = Cfb::open(Arc::clone(source)) else {
            return Ok(None);
        };
        let properties = cfb.properties();
        if let Some(mn0) = cfb.read("/MN0") {
            // Works 3 and 4. (A database starts with 0x54FF: not text.)
            if le16(&mn0, 0) == Some(0x54FF) {
                return Ok(None);
            }
            return Ok(layout4(&mn0, properties, false));
        }
        if let Some(contents) = cfb.read("/CONTENTS") {
            if contents.starts_with(b"CHNKWKS") || contents.starts_with(b"CHNKINK") {
                return Ok(layout8(&contents, properties));
            }
        }
        Ok(None)
    }
}

// ----------------------------------------------------- Works 2 to 4

fn layout4(data: &[u8], mut properties: Vec<(String, String)>, cut: bool) -> Option<ViewerOutput> {
    if data.len() < 0x100 || data[0] > 7 || data[1] != 0xFE {
        return None;
    }
    // A DOS file's text is in the OEM code page it records at 0x10 (437 when
    // it records none); a Windows file's is ANSI, whatever that field says
    // (it is the page of the OEM-flagged fonts).
    let cp = if data[0] == 1 {
        le16(data, 0x10)
            .map_or(0, |v| (v >> 4) & 0x7FF)
            .clamp(1, 10000)
    } else {
        1252
    };
    let cp = if cp == 1 { 437 } else { cp };
    // The text starts at 0x100 and is followed by NUL padding up to the page
    // boundary, then the formatting tables: it ends at the first NUL. (The
    // limits recorded at 0x1E mean different things in DOS and Windows files,
    // and the header and footer are kept elsewhere: only the document's text
    // is read.)
    let zone = &data[0x100..];
    let zone = &zone[..zone.iter().position(|b| *b == 0).unwrap_or(zone.len())];
    let mut blocks = Vec::new();
    text_blocks(&codepage::decode(zone, cp), &mut blocks);

    properties.insert(
        0,
        (
            "Format".to_string(),
            match data[0] {
                1..=3 => "Microsoft Works 2 (DOS)",
                4 | 5 => "Microsoft Works 3 (Windows)",
                _ => "Microsoft Works 4 (Windows)",
            }
            .to_string(),
        ),
    );
    properties.push(("Code page".to_string(), cp.to_string()));
    Some(document(properties, blocks, cut))
}

// ----------------------------------------------- Works 2000, 7 and 8

fn layout8(data: &[u8], properties: Vec<(String, String)>) -> Option<ViewerOutput> {
    // Index tables from 0x18: `u16 unknown, u16 count, u32 next table`, then
    // that many entries, each `u16 length, name[4], u16 id, i16 x2, type[4],
    // u32 begin, u32 length`.
    let total = usize::from(le16(data, 0x0C)?);
    let mut at = 0x18usize;
    let mut left = total;
    let mut texts: Vec<(u16, usize, usize)> = Vec::new();
    let mut seen_tables = 0;
    'tables: while left > 0 && seen_tables < MAX_ENTRIES {
        seen_tables += 1;
        let count = usize::from(le16(data, at + 2)?);
        let next = le32(data, at + 4)?;
        if count > 0x20 {
            break;
        }
        let mut p = at + 8;
        for _ in 0..count.min(left) {
            let cch = usize::from(le16(data, p)?);
            if cch < 0x18 || p + cch > data.len() {
                break 'tables;
            }
            if &data[p + 2..p + 6] == b"TEXT" {
                let id = le16(data, p + 6)?;
                let (begin, len) = (le32(data, p + 16)? as usize, le32(data, p + 20)? as usize);
                if begin <= data.len() && len <= data.len() - begin {
                    texts.push((id, begin, len));
                }
            }
            p += cch;
            left -= 1;
        }
        if next == 0xFFFF_FFFF || (next as usize) <= at {
            break;
        }
        at = next as usize;
    }
    if texts.is_empty() {
        return None;
    }
    // The main text is entry 1; the others (headers, footers, notes) after.
    texts.sort_by_key(|(id, begin, _)| (*id != 1, *id, *begin));

    let mut blocks = Vec::new();
    for (n, (id, begin, len)) in texts.iter().enumerate() {
        let units: Vec<u16> = data[*begin..*begin + *len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        if n > 0 && text.chars().any(|c| !c.is_control() && !c.is_whitespace()) {
            blocks.push(Block::Section {
                title: format!("Text {id}"),
            });
        }
        text_blocks(&text, &mut blocks);
    }
    let mut props = vec![(
        "Format".to_string(),
        if data.starts_with(b"CHNKWKS") {
            "Microsoft Works 7/8"
        } else {
            "Microsoft Works 2000"
        }
        .to_string(),
    )];
    props.extend(properties);
    Some(document(props, blocks, false))
}

// -------------------------------------------------------------- shared

fn document(properties: Vec<(String, String)>, mut blocks: Vec<Block>, cut: bool) -> ViewerOutput {
    let mut notes = Vec::new();
    if blocks.len() > MAX_BLOCKS {
        blocks.truncate(MAX_BLOCKS);
        notes.push(ViewerNote::Truncated);
    } else if cut {
        notes.push(ViewerNote::Truncated);
    }
    ViewerOutput::content(
        "works",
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

/// Paragraphs out of Works text: `0D 0A` (or a lone `0A`/`0D`) ends one, `0C`
/// is a page break; the control characters standing for fields and objects
/// are shown as a bracketed word.
fn text_blocks(text: &str, blocks: &mut Vec<Block>) {
    let mut line = String::new();
    let flush = |line: &mut String, blocks: &mut Vec<Block>| {
        blocks.push(Block::Paragraph {
            runs: vec![Run {
                text: std::mem::take(line),
                ..Run::default()
            }],
        });
    };
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                flush(&mut line, blocks);
            }
            '\n' => flush(&mut line, blocks),
            '\u{0C}' => {
                if !line.is_empty() {
                    flush(&mut line, blocks);
                }
                blocks.push(Block::PageBreak);
            }
            '\t' => line.push('\t'),
            '\u{0B}' => line.push('\n'),
            '\u{02}' => line.push_str("[page]"),
            '\u{03}' => line.push_str("[date]"),
            '\u{04}' => line.push_str("[time]"),
            '\u{05}' => line.push_str("[title]"),
            '\u{06}' => line.push_str("[note]"),
            '\u{01}' | '\u{07}' | '\u{08}' | '\u{0E}' => line.push_str("[object]"),
            '\u{11}' | '\u{1E}' => line.push('\u{2011}'),
            '\u{12}' | '\u{1F}' => line.push('\u{A0}'),
            '\0' => {}
            c if c.is_control() => {}
            c => line.push(c),
        }
    }
    if !line.is_empty() {
        flush(&mut line, blocks);
    }
}

#[cfg(test)]
mod tests;
