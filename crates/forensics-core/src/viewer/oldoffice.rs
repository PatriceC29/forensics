//! The old binary Office formats (§12): Word 97-2003 (`.doc`), Excel
//! 97-2003 (`.xls`, BIFF8) and PowerPoint 97-2003 (`.ppt`), all OLE2
//! compound files ([`crate::filesystem::ole`]), read from the published formats
//! (MS-DOC, MS-XLS, MS-PPT) and shown like their modern counterparts.
//!
//! Kept for the examiner, as in `office.rs`: **tracked deletions and
//! insertions** (Word keeps deleted text in its text stream, flagged in the
//! character properties), **comments** with their author, footnotes,
//! endnotes, headers and footers, **hidden sheets**, speaker notes, and the
//! document's properties. Not shown: embedded pictures and objects (a
//! treatment of their own), layout, styles inherited from a style sheet
//! (only direct bold/italic/underline). An encrypted document says so.
//!
//! Word's text is a list of *pieces* (the clx in the table stream), each
//! stored as 8-bit or UTF-16 text somewhere in the `WordDocument` stream;
//! character formatting is looked up by file position in the CHPX pages
//! (FKPs), so a piece is split wherever its formatting changes.

use std::collections::HashMap;
use std::sync::Arc;

use super::office::{collapse, merge_runs, prefix_first, runs_text};
use super::{Block, Run, ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::dates::{days_of, DAY};
use crate::error::ForensicsError;
use crate::filesystem::archive::{le16, le32};
use crate::filesystem::ole::{self, Cfb};

/// Characters of text read at most.
const MAX_CHARS: usize = 64 << 20;
/// Blocks shown at most.
const MAX_BLOCKS: usize = 50_000;
/// Rows of a sheet shown at most.
const MAX_ROWS: usize = 5_000;
/// Columns of a sheet shown at most.
const MAX_COLS: usize = 256;
/// Sheets or slides at most.
const MAX_PAGES: usize = 2_000;

pub struct OldOfficeViewer;

impl ViewerProvider for OldOfficeViewer {
    fn name(&self) -> &'static str {
        "oldoffice"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(&ole::SIGNATURE)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        // A damaged container, or one that isn't Office (Thumbs.db, .msg):
        // left to the next viewer.
        let Ok(mut cfb) = Cfb::open(Arc::clone(source)) else {
            return Ok(None);
        };
        // A document saved with a password (Office 2007 and later): the real
        // document, once a password of the case opens it.
        if let (Some(info), Some(package)) =
            (cfb.read("/EncryptionInfo"), cfb.read("/EncryptedPackage"))
        {
            let note = |n| document(cfb.properties(), Vec::new(), Vec::new(), 0, 1, vec![n]);
            return Ok(Some(
                match crate::crypto::office::decrypt(&info, &package) {
                    Ok(plain) => {
                        let plain: Arc<dyn DataSource> =
                            Arc::new(crate::datasource::memory::BytesSource::new(plain));
                        match super::office::OfficeViewer.render(&plain, name, options) {
                            Ok(Some(mut out)) => {
                                out.notes.insert(0, ViewerNote::Decrypted);
                                out
                            }
                            _ => note(ViewerNote::Partial),
                        }
                    }
                    Err(_) => note(ViewerNote::Encrypted),
                },
            ));
        }
        // A Word or Excel 97-2003 document saved with a password: read
        // decrypted when a password of the case opens it.
        let decrypted = decrypt_binary(&mut cfb);
        let said = |out: Option<ViewerOutput>| {
            out.map(|mut o| {
                if decrypted {
                    o.notes.insert(0, ViewerNote::Decrypted);
                }
                o
            })
        };
        if cfb.find("/WordDocument").is_some() {
            return Ok(said(word(&cfb)));
        }
        if cfb.find("/Workbook").is_some() {
            return Ok(said(excel(&cfb, options.page)));
        }
        if cfb.find("/PowerPoint Document").is_some() {
            return Ok(powerpoint(&cfb, options.page));
        }
        Ok(None)
    }
}

/// Replaces a Word or Excel document's encrypted streams with their
/// decrypted copies (`crypto::office_binary`): whether it did.
fn decrypt_binary(cfb: &mut Cfb) -> bool {
    use crate::crypto::office_binary;
    if let Some(wd) = cfb.read("/WordDocument") {
        let table = if le16(&wd, 0x0A).unwrap_or(0) & 0x0200 != 0 {
            "/1Table"
        } else {
            "/0Table"
        };
        let Some(t) = cfb.read(table) else {
            return false;
        };
        let data = cfb.read("/Data");
        let Some((wd, t, data)) = office_binary::word(&wd, &t, data.as_deref()) else {
            return false;
        };
        cfb.replace("/WordDocument", wd);
        cfb.replace(table, t);
        if let Some(d) = data {
            cfb.replace("/Data", d);
        }
        return true;
    }
    if let Some(wb) = cfb.read("/Workbook") {
        if let Some(plain) = office_binary::workbook(&wb) {
            cfb.replace("/Workbook", plain);
            return true;
        }
    }
    false
}

fn document(
    properties: Vec<(String, String)>,
    blocks: Vec<Block>,
    page_labels: Vec<String>,
    page: u32,
    pages: u32,
    mut notes: Vec<ViewerNote>,
) -> ViewerOutput {
    let mut blocks = blocks;
    if blocks.len() > MAX_BLOCKS {
        blocks.truncate(MAX_BLOCKS);
        notes.push(ViewerNote::Truncated);
    }
    ViewerOutput::content(
        "oldoffice",
        ViewerContent::Document {
            properties,
            blocks,
            page_labels,
        },
        page,
        pages,
        notes,
    )
}

// ---------------------------------------------------------------- Word

/// What the FIB says where.
struct Fib<'a> {
    wd: &'a [u8],
    /// Start of FibRgLw97.
    lw: usize,
    /// Start of FibRgFcLcb97 and its pair count.
    fc0: usize,
    pairs: usize,
}

impl Fib<'_> {
    fn parse(wd: &[u8]) -> Option<Fib<'_>> {
        if le16(wd, 0)? != 0xA5EC {
            return None;
        }
        let csw = le16(wd, 32)? as usize;
        let p = 34 + csw * 2;
        let cslw = le16(wd, p)? as usize;
        let lw = p + 2;
        let q = lw + cslw * 4;
        Some(Fib {
            wd,
            lw,
            fc0: q + 2,
            pairs: le16(wd, q)? as usize,
        })
    }

    /// Characters of story `i`: 0 main text, 1 footnotes, 2 headers and
    /// footers, 3 (reserved), 4 comments, 5 endnotes, 6 and 7 text boxes.
    fn ccp(&self, i: usize) -> usize {
        le32(self.wd, self.lw + 12 + i * 4).unwrap_or(0) as usize
    }

    /// `(offset, length)` of the structure at `idx` in the table stream.
    fn table(&self, idx: usize) -> Option<(usize, usize)> {
        if idx >= self.pairs {
            return None;
        }
        let at = self.fc0 + idx * 8;
        Some((le32(self.wd, at)? as usize, le32(self.wd, at + 4)? as usize))
    }
}

// FibRgFcLcb97 indexes.
const FC_PLCFAND_REF: usize = 4;
const FC_PLCFAND_TXT: usize = 5;
const FC_STSHF: usize = 1;
const FC_PLCF_BTE_CHPX: usize = 12;
const FC_PLCF_BTE_PAPX: usize = 13;
const FC_CLX: usize = 33;
const FC_GRP_XST_ATN_OWNERS: usize = 36;

const BOLD: u8 = 1;
const ITALIC: u8 = 2;
const UNDERLINE: u8 = 4;
const DELETED: u8 = 8;
const INSERTED: u8 = 16;

/// One piece of the text: characters `cp0..cp1` at byte `at` of the
/// `WordDocument` stream, 8-bit (`compressed`) or UTF-16.
struct Piece {
    cp0: usize,
    cp1: usize,
    at: usize,
    compressed: bool,
}

fn pieces(table: &[u8], offset: usize, len: usize) -> Vec<Piece> {
    let Some(clx) = table.get(offset..offset.saturating_add(len).min(table.len())) else {
        return Vec::new();
    };
    let mut i = 0;
    while i < clx.len() {
        match clx[i] {
            // A Prc (property modifiers): skipped.
            1 => i += 3 + le16(clx, i + 1).unwrap_or(0) as usize,
            2 => {
                let size = le32(clx, i + 1).unwrap_or(0) as usize;
                let Some(plc) = clx.get(i + 5..i + 5 + size) else {
                    break;
                };
                let n = size.saturating_sub(4) / 12;
                let mut out = Vec::with_capacity(n);
                for k in 0..n {
                    let (Some(cp0), Some(cp1), Some(fc)) = (
                        le32(plc, k * 4),
                        le32(plc, (k + 1) * 4),
                        le32(plc, (n + 1) * 4 + k * 8 + 2),
                    ) else {
                        break;
                    };
                    let compressed = fc & 0x4000_0000 != 0;
                    let fc = (fc & 0x3FFF_FFFF) as usize;
                    out.push(Piece {
                        cp0: cp0 as usize,
                        cp1: cp1 as usize,
                        at: if compressed { fc / 2 } else { fc },
                        compressed,
                    });
                }
                return out;
            }
            _ => break,
        }
    }
    Vec::new()
}

/// The character formatting runs `(first byte, last byte + 1, flags)` of
/// the CHPX pages, by file position.
fn char_runs(wd: &[u8], table: &[u8], offset: usize, len: usize) -> Vec<(u32, u32, u8)> {
    let mut out = Vec::new();
    let Some(plc) = table.get(offset..offset.saturating_add(len).min(table.len())) else {
        return out;
    };
    let n = plc.len().saturating_sub(4) / 8;
    for k in 0..n {
        let Some(pn) = le32(plc, (n + 1) * 4 + k * 4) else {
            break;
        };
        let Some(page) = wd
            .get(((pn & 0x3F_FFFF) as usize) * 512..)
            .and_then(|p| p.get(..512))
        else {
            continue;
        };
        let crun = page[511] as usize;
        for r in 0..crun {
            let (Some(start), Some(end)) = (le32(page, r * 4), le32(page, (r + 1) * 4)) else {
                break;
            };
            let off = page.get((crun + 1) * 4 + r).map_or(0, |&b| b as usize * 2);
            let flags = (off != 0)
                .then(|| {
                    let cb = *page.get(off)? as usize;
                    page.get(off + 1..off + 1 + cb)
                })
                .flatten()
                .map_or(0, chp_flags);
            if flags != 0 {
                out.push((start, end, flags));
            }
        }
    }
    out.sort_by_key(|r| r.0);
    out
}

/// Direct character formatting of a CHPX's property modifiers.
fn chp_flags(grpprl: &[u8]) -> u8 {
    let mut flags = 0u8;
    let mut i = 0;
    while let Some(op) = le16(grpprl, i) {
        // The operand's size follows from the opcode's top three bits.
        let size = match op >> 13 {
            0 | 1 => 1,
            2 | 4 | 5 => 2,
            3 => 4,
            6 => 1 + grpprl.get(i + 2).map_or(0, |&b| b as usize),
            _ => 3,
        };
        let on = |bit: u8, flags: &mut u8| {
            // 1 on, 0x81 the opposite of the style's; 0 and 0x80 leave it.
            if matches!(grpprl.get(i + 2), Some(1 | 0x81)) {
                *flags |= bit;
            }
        };
        match op {
            0x0835 => on(BOLD, &mut flags),
            0x0836 => on(ITALIC, &mut flags),
            0x2A3E if grpprl.get(i + 2).is_some_and(|&b| b != 0) => flags |= UNDERLINE,
            0x0800 => on(DELETED, &mut flags),
            0x0801 => on(INSERTED, &mut flags),
            _ => {}
        }
        i += 2 + size;
    }
    flags
}

/// The text of every story as UTF-16 units by character position, with
/// each unit's formatting flags.
fn word_text(wd: &[u8], table: &[u8], fib: &Fib, pieces: &[Piece]) -> (Vec<u16>, Vec<u8>) {
    let total = pieces
        .iter()
        .map(|p| p.cp1)
        .max()
        .unwrap_or(0)
        .min(MAX_CHARS);
    let mut text = vec![0u16; total];
    let mut flags = vec![0u8; total];
    for p in pieces {
        let (cp0, cp1) = (p.cp0.min(total), p.cp1.min(total));
        if cp1 <= cp0 {
            continue;
        }
        let n = cp1 - cp0;
        if p.compressed {
            let Some(bytes) = wd.get(p.at..p.at.saturating_add(n)) else {
                continue;
            };
            let (s, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
            for (k, c) in s.chars().take(n).enumerate() {
                text[cp0 + k] = c as u32 as u16;
            }
        } else if let Some(bytes) = wd.get(p.at..p.at.saturating_add(n * 2)) {
            for k in 0..n {
                text[cp0 + k] = le16(bytes, k * 2).unwrap_or(0);
            }
        }
    }
    // Formatting: each run's bytes mapped back to characters.
    if let Some((fc, lcb)) = fib.table(FC_PLCF_BTE_CHPX) {
        let runs = char_runs(wd, table, fc, lcb);
        for p in pieces {
            let (cp0, cp1) = (p.cp0.min(total), p.cp1.min(total));
            let per = if p.compressed { 1 } else { 2 };
            let (b0, b1) = (p.at, p.at + (cp1.saturating_sub(cp0)) * per);
            let first = runs.partition_point(|r| (r.1 as usize) <= b0);
            for &(s, e, f) in &runs[first..] {
                if s as usize >= b1 {
                    break;
                }
                let from = cp0 + (s as usize).saturating_sub(b0) / per;
                let to = (cp0 + ((e as usize).min(b1) - b0).div_ceil(per)).min(cp1);
                for x in &mut flags[from.min(to)..to] {
                    *x |= f;
                }
            }
        }
    }
    (text, flags)
}

/// Heading level (1-9) by style index, from the style sheet: Word's
/// built-in style identifiers 1-9 are "Heading 1" to "Heading 9" (names
/// are localized, the identifier isn't), 62 is "Title".
fn heading_styles(table: &[u8], fib: &Fib) -> Vec<u8> {
    let mut out = Vec::new();
    let Some((fc, len)) = fib.table(FC_STSHF) else {
        return out;
    };
    let Some(sheet) = table.get(fc..fc.saturating_add(len).min(table.len())) else {
        return out;
    };
    let cb_stshi = le16(sheet, 0).unwrap_or(0) as usize;
    let count = le16(sheet, 2).unwrap_or(0) as usize;
    let mut at = 2 + cb_stshi;
    for _ in 0..count.min(4096) {
        let Some(cb) = le16(sheet, at) else { break };
        let cb = cb as usize;
        let sti = le16(sheet, at + 2).unwrap_or(0) & 0x0FFF;
        out.push(match sti {
            1..=9 if cb > 0 => sti as u8,
            62 if cb > 0 => 1,
            _ => 0,
        });
        at += 2 + cb;
    }
    out
}

/// Character ranges `(first, last + 1, heading level)` of the headings,
/// from the paragraph pages (PAPX): each paragraph run's style index.
fn heading_runs(
    wd: &[u8],
    table: &[u8],
    fib: &Fib,
    pieces: &[Piece],
    styles: &[u8],
) -> Vec<(usize, usize, u8)> {
    let mut runs: Vec<(u32, u32, u8)> = Vec::new();
    if let Some((fc, len)) = fib.table(FC_PLCF_BTE_PAPX) {
        if let Some(plc) = table.get(fc..fc.saturating_add(len).min(table.len())) {
            let n = plc.len().saturating_sub(4) / 8;
            for k in 0..n {
                let Some(pn) = le32(plc, (n + 1) * 4 + k * 4) else {
                    break;
                };
                let Some(page) = wd
                    .get(((pn & 0x3F_FFFF) as usize) * 512..)
                    .and_then(|p| p.get(..512))
                else {
                    continue;
                };
                let cpara = page[511] as usize;
                for r in 0..cpara {
                    let (Some(start), Some(end)) = (le32(page, r * 4), le32(page, (r + 1) * 4))
                    else {
                        break;
                    };
                    let off = page
                        .get((cpara + 1) * 4 + r * 13)
                        .map_or(0, |&b| b as usize * 2);
                    // The PAPX: a length byte (two if it is 0), the style index.
                    let istd = (off != 0)
                        .then(|| {
                            let first = *page.get(off)? as usize;
                            le16(page, off + if first == 0 { 2 } else { 1 })
                        })
                        .flatten();
                    let level = istd
                        .and_then(|i| styles.get(i as usize))
                        .copied()
                        .unwrap_or(0);
                    if level != 0 {
                        runs.push((start, end, level));
                    }
                }
            }
        }
    }
    runs.sort_by_key(|r| r.0);
    let mut out = Vec::new();
    for p in pieces {
        let per = if p.compressed { 1 } else { 2 };
        let (b0, b1) = (p.at, p.at + p.cp1.saturating_sub(p.cp0) * per);
        let first = runs.partition_point(|r| (r.1 as usize) <= b0);
        for &(s, e, level) in &runs[first..] {
            if s as usize >= b1 {
                break;
            }
            let from = p.cp0 + (s as usize).saturating_sub(b0) / per;
            let to = (p.cp0 + ((e as usize).min(b1) - b0).div_ceil(per)).min(p.cp1);
            out.push((from, to, level));
        }
    }
    out.sort_by_key(|r| r.0);
    out
}

/// A story's blocks: paragraphs ending at `\r`, table cells at `\x07`,
/// field instructions left out (their result kept).
struct Story {
    blocks: Vec<Block>,
    runs: Vec<Run>,
    /// Fields open: `true` once past the separator (the result).
    fields: Vec<bool>,
    row: Vec<String>,
    table: Vec<Vec<String>>,
    // The previous character was a cell mark.
    after_cell: bool,
}

impl Story {
    fn new() -> Story {
        Story {
            blocks: Vec::new(),
            runs: Vec::new(),
            fields: Vec::new(),
            row: Vec::new(),
            table: Vec::new(),
            after_cell: false,
        }
    }

    fn flush_table(&mut self) {
        if !self.table.is_empty() {
            self.blocks.push(Block::Table {
                rows: std::mem::take(&mut self.table),
            });
        }
    }

    fn push(&mut self, c: char, flags: u8) {
        if self.fields.iter().any(|&in_result| !in_result) {
            return;
        }
        self.after_cell = false;
        let look = (
            flags & BOLD != 0,
            flags & ITALIC != 0,
            flags & UNDERLINE != 0,
            flags & DELETED != 0,
            flags & INSERTED != 0,
        );
        match self.runs.last_mut() {
            Some(r) if (r.bold, r.italic, r.underline, r.deleted, r.inserted) == look => {
                r.text.push(c)
            }
            _ => self.runs.push(Run {
                text: c.to_string(),
                bold: look.0,
                italic: look.1,
                underline: look.2,
                deleted: look.3,
                inserted: look.4,
            }),
        }
    }

    fn paragraph(&mut self, level: u8) {
        let runs = merge_runs(std::mem::take(&mut self.runs));
        if runs.iter().any(|r| !r.text.trim().is_empty()) {
            self.blocks.push(if level > 0 {
                Block::Heading { level, runs }
            } else {
                Block::Paragraph { runs }
            });
        }
    }

    /// A cell mark. Word writes the end of a row as one more mark right
    /// after the last cell's: an empty cell straight after a cell is
    /// taken for it (an empty cell in a row's middle ends it early -- the
    /// paragraph properties that tell them apart aren't read).
    fn cell(&mut self) {
        let runs = merge_runs(std::mem::take(&mut self.runs));
        let text = collapse(runs_text(&runs).trim());
        if text.is_empty() && self.after_cell {
            if !self.row.is_empty() {
                self.table.push(std::mem::take(&mut self.row));
            }
        } else {
            self.row.push(text);
        }
        self.after_cell = true;
    }

    fn finish(mut self) -> Vec<Block> {
        if !self.row.is_empty() {
            self.table.push(std::mem::take(&mut self.row));
        }
        self.flush_table();
        self.paragraph(0);
        self.blocks
    }
}

/// `levels`: heading ranges by character position (sorted).
fn story(
    text: &[u16],
    flags: &[u8],
    levels: &[(usize, usize, u8)],
    from: usize,
    to: usize,
) -> Vec<Block> {
    let mut s = Story::new();
    let to = to.min(text.len());
    let mut cp = from.min(to);
    while cp < to {
        let c = text[cp];
        match c {
            // A table's cells end at their own marks, never at a paragraph
            // mark: a paragraph with text ends the table, an empty one
            // (right after a row) doesn't.
            0x0D if s.runs.is_empty() && !s.table.is_empty() => {}
            0x0D => {
                s.flush_table();
                let at = levels.partition_point(|l| l.1 <= cp);
                let level = levels.get(at).filter(|l| l.0 <= cp).map_or(0, |l| l.2);
                s.paragraph(level);
            }
            0x07 => s.cell(),
            0x0C => {
                s.flush_table();
                s.paragraph(0);
                s.blocks.push(Block::PageBreak);
            }
            0x0B => s.push('\n', flags[cp]),
            0x13 => s.fields.push(false),
            0x14 => {
                if let Some(f) = s.fields.last_mut() {
                    *f = true;
                }
            }
            0x15 => {
                s.fields.pop();
            }
            0x1E => s.push('-', flags[cp]),
            // Picture and note markers, hyphens, other controls.
            0x00..=0x1F => {}
            // A surrogate pair is one character.
            0xD800..=0xDBFF if cp + 1 < to && (0xDC00..0xE000).contains(&text[cp + 1]) => {
                let pair = [c, text[cp + 1]];
                s.push(
                    char::decode_utf16(pair)
                        .next()
                        .and_then(Result::ok)
                        .unwrap_or('\u{FFFD}'),
                    flags[cp],
                );
                cp += 1;
            }
            _ => s.push(char::from_u32(c as u32).unwrap_or('\u{FFFD}'), flags[cp]),
        }
        cp += 1;
    }
    s.finish()
}

fn word(cfb: &Cfb) -> Option<ViewerOutput> {
    let wd = cfb.read("/WordDocument")?;
    // Word 6.0 and Word 95 (`nFib` 101 to 104): another, simpler layout.
    if le16(&wd, 0)? == 0xA5DC {
        return word6(&wd, cfb.properties());
    }
    let fib = Fib::parse(&wd)?;
    let properties = cfb.properties();
    // fEncrypted.
    if le16(&wd, 0x0A)? & 0x0100 != 0 {
        return Some(document(
            properties,
            Vec::new(),
            Vec::new(),
            0,
            1,
            vec![ViewerNote::Encrypted],
        ));
    }
    let table = cfb
        .read(if le16(&wd, 0x0A)? & 0x0200 != 0 {
            "/1Table"
        } else {
            "/0Table"
        })
        .unwrap_or_default();
    let pieces = fib
        .table(FC_CLX)
        .map(|(fc, lcb)| pieces(&table, fc, lcb))
        .unwrap_or_default();
    let (text, flags) = word_text(&wd, &table, &fib, &pieces);
    let levels = heading_runs(&wd, &table, &fib, &pieces, &heading_styles(&table, &fib));
    let ccp: Vec<usize> = (0..8).map(|i| fib.ccp(i)).collect();
    let mut start = vec![0usize];
    for c in &ccp {
        start.push(start.last().copied().unwrap_or(0) + c);
    }
    let mut blocks = story(&text, &flags, &levels, start[0], start[1]);
    let mut section = |title: &str, mut part: Vec<Block>| {
        if !part.is_empty() {
            blocks.push(Block::Section {
                title: title.into(),
            });
            blocks.append(&mut part);
        }
    };
    section(
        "headersFooters",
        story(&text, &flags, &levels, start[2], start[3]),
    );
    section(
        "footnotes",
        story(&text, &flags, &levels, start[1], start[2]),
    );
    section(
        "endnotes",
        story(&text, &flags, &levels, start[5], start[6]),
    );
    section(
        "comments",
        comments(&text, &flags, &levels, &table, &fib, start[4]),
    );
    Some(document(properties, blocks, Vec::new(), 0, 1, Vec::new()))
}

/// Word 6.0 / Word 95 (`wIdent` 0xA5DC): the stories lie one after the other
/// in the `WordDocument` stream from `fcMin`, one byte a character, in the
/// code page of the document's language; paragraphs end at 0x0D, cells at
/// 0x07. Formatting (bold, italic, headings), the fast-saved layout (pieces)
/// and the comments' authors are not read.
fn word6(wd: &[u8], properties: Vec<(String, String)>) -> Option<ViewerOutput> {
    let flags = le16(wd, 0x0A)?;
    if flags & 0x0100 != 0 {
        return Some(document(
            properties,
            Vec::new(),
            Vec::new(),
            0,
            1,
            vec![ViewerNote::Encrypted],
        ));
    }
    // fComplex: the text is in pieces, not in one run.
    if flags & 0x0004 != 0 {
        return None;
    }
    let fc_min = le32(wd, 0x18)? as usize;
    let ccp: Vec<usize> = (0..8)
        .map(|i| le32(wd, 0x34 + i * 4).unwrap_or(0) as usize)
        .collect();
    let mut start = vec![0usize];
    for c in &ccp {
        start.push(start.last().copied().unwrap_or(0) + c.min(&MAX_CHARS));
    }
    let total = start.last().copied().unwrap_or(0).min(MAX_CHARS);
    let bytes = wd.get(fc_min..)?;
    let cut = bytes.len() < total;
    let bytes = &bytes[..total.min(bytes.len())];
    // The language says the code page; one byte a character in all of them
    // used here.
    let cp = match le16(wd, 6)? & 0xFF {
        0x08 => 1253,
        0x02 | 0x19 | 0x22 | 0x23 | 0x2F => 1251,
        0x05 | 0x0E | 0x15 | 0x18 | 0x1B | 0x24 | 0x1A | 0x1C => 1250,
        0x1F => 1254,
        0x0D => 1255,
        0x01 | 0x29 | 0x20 => 1256,
        0x25..=0x27 => 1257,
        _ => 1252,
    };
    let table: Vec<u16> = (0..=255u8)
        .map(|b| {
            super::codepage::decode(&[b], cp)
                .encode_utf16()
                .next()
                .unwrap_or(0xFFFD)
        })
        .collect();
    let text: Vec<u16> = bytes.iter().map(|&b| table[usize::from(b)]).collect();
    let flags = vec![0u8; text.len()];
    let mut blocks = story(&text, &flags, &[], start[0], start[1]);
    let mut section = |title: &str, mut part: Vec<Block>| {
        if !part.is_empty() {
            blocks.push(Block::Section {
                title: title.into(),
            });
            blocks.append(&mut part);
        }
    };
    section(
        "headersFooters",
        story(&text, &flags, &[], start[2], start[3]),
    );
    section("footnotes", story(&text, &flags, &[], start[1], start[2]));
    section("endnotes", story(&text, &flags, &[], start[5], start[6]));
    section("comments", story(&text, &flags, &[], start[4], start[5]));
    let notes = if cut {
        vec![ViewerNote::Partial]
    } else {
        Vec::new()
    };
    Some(document(properties, blocks, Vec::new(), 0, 1, notes))
}

/// The comments with their author and initials: the annotation
/// reference table (`ATRD`: initials, index of the author) and the
/// author list, against the comments story split at its own table.
fn comments(
    text: &[u16],
    flags: &[u8],
    levels: &[(usize, usize, u8)],
    table: &[u8],
    fib: &Fib,
    base: usize,
) -> Vec<Block> {
    let mut out = Vec::new();
    let (Some((rfc, rlen)), Some((tfc, tlen))) =
        (fib.table(FC_PLCFAND_REF), fib.table(FC_PLCFAND_TXT))
    else {
        return out;
    };
    let get = |fc: usize, len: usize| table.get(fc..fc.saturating_add(len).min(table.len()));
    let (Some(refs), Some(txt)) = (get(rfc, rlen), get(tfc, tlen)) else {
        return out;
    };
    // Authors: a list of length-prefixed UTF-16 names.
    let mut authors = Vec::new();
    if let Some((fc, len)) = fib.table(FC_GRP_XST_ATN_OWNERS) {
        if let Some(raw) = get(fc, len) {
            let mut i = 0;
            while let Some(n) = le16(raw, i) {
                let n = n as usize;
                let units: Vec<u16> = (0..n).filter_map(|k| le16(raw, i + 2 + k * 2)).collect();
                authors.push(String::from_utf16_lossy(&units));
                i += 2 + n * 2;
            }
        }
    }
    let n = refs.len().saturating_sub(4) / 34;
    for k in 0..n {
        let rec = 4 * (n + 1) + k * 30;
        let (Some(from), Some(to)) = (le32(txt, k * 4), le32(txt, (k + 1) * 4)) else {
            break;
        };
        let initials = {
            let len = (le16(refs, rec).unwrap_or(0) as usize).min(9);
            let units: Vec<u16> = (0..len)
                .filter_map(|j| le16(refs, rec + 2 + j * 2))
                .collect();
            String::from_utf16_lossy(&units)
        };
        let author = le16(refs, rec + 20)
            .and_then(|i| authors.get(i as usize))
            .cloned()
            .unwrap_or_default();
        let mut part = story(
            text,
            flags,
            levels,
            base + from as usize,
            base + to as usize,
        );
        let who = match (author.is_empty(), initials.is_empty()) {
            (false, false) => format!("{author} ({initials}) : "),
            (false, true) => format!("{author} : "),
            (true, false) => format!("{initials} : "),
            (true, true) => String::new(),
        };
        if !who.is_empty() {
            prefix_first(&mut part, &who);
        }
        out.append(&mut part);
    }
    out
}

// --------------------------------------------------------------- Excel

/// An Excel serial date as `YYYY-MM-DD HH:MM:SS` (the time alone below 1).
pub(super) fn excel_date(serial: f64, date1904: bool) -> Option<String> {
    if !serial.is_finite() || !(0.0..2_958_466.0).contains(&serial) {
        return None;
    }
    let days = serial.floor() as i64;
    let secs = ((serial - serial.floor()) * 86_400.0).round() as i64;
    let (days, secs) = if secs >= 86_400 {
        (days + 1, 0)
    } else {
        (days, secs)
    };
    if days == 0 {
        return Some(crate::dates::text(secs)?.split_off("1970-01-01 ".len()));
    }
    // 1900 system: serial 1 is 1900-01-01 and a fake 1900-02-29 sits at
    // 60, so later serials count from 1899-12-30.
    let base = if date1904 {
        days_of(1904, 1, 1)
    } else if days < 60 {
        days_of(1899, 12, 31)
    } else {
        days_of(1899, 12, 30)
    };
    let mut date = crate::dates::text((base + days) * DAY + secs)?;
    if secs == 0 {
        date.truncate(date.find(' ')?);
    }
    Some(date)
}

/// Whether a number format shows a date or a time: one of the built-in
/// date ids, or a code with a date/time letter outside quotes, brackets
/// and escapes.
pub(super) fn is_date_format(id: u32, code: Option<&str>) -> bool {
    if let Some(code) = code {
        let mut quoted = false;
        let mut bracket = false;
        let mut escaped = false;
        for c in code.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' | '_' | '*' => escaped = true,
                '"' => quoted = !quoted,
                '[' if !quoted => bracket = true,
                ']' if !quoted => bracket = false,
                'd' | 'D' | 'm' | 'M' | 'y' | 'Y' | 'h' | 'H' | 's' | 'S'
                    if !quoted && !bracket =>
                {
                    return true
                }
                _ => {}
            }
        }
        return false;
    }
    matches!(id, 14..=22 | 27..=36 | 45..=47 | 50..=58)
}

/// A number as a spreadsheet shows it under the General format: integers
/// whole, otherwise 15 significant digits.
pub(super) fn general_number(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        return format!("{}", v as i64);
    }
    let rounded = format!("{v:.14e}").parse::<f64>().unwrap_or(v);
    format!("{rounded}")
}

/// A BIFF record stream: `(id, data)`.
fn records(data: &[u8], mut at: usize) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let id = le16(data, at)?;
        let len = le16(data, at + 2)? as usize;
        let body = data.get(at + 4..at + 4 + len)?;
        at += 4 + len;
        Some((id, body))
    })
}

/// Bytes read across the CONTINUE records of one big record (the shared
/// string table).
struct Segments<'a> {
    segs: Vec<&'a [u8]>,
    seg: usize,
    pos: usize,
}

impl Segments<'_> {
    fn byte(&mut self) -> Option<u8> {
        while self.pos >= self.segs.get(self.seg)?.len() {
            self.seg += 1;
            self.pos = 0;
        }
        let b = self.segs[self.seg][self.pos];
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(self.byte()? as u16 | (self.byte()? as u16) << 8)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(self.u16()? as u32 | (self.u16()? as u32) << 16)
    }

    fn skip(&mut self, mut n: usize) {
        while n > 0 {
            let Some(seg) = self.segs.get(self.seg) else {
                return;
            };
            let take = (seg.len() - self.pos).min(n);
            self.pos += take;
            n -= take;
            if n > 0 {
                self.seg += 1;
                self.pos = 0;
            }
        }
    }

    /// `n` characters, 8-bit or UTF-16; a CONTINUE record repeats the
    /// width flag before the characters it carries on with.
    fn chars(&mut self, mut n: usize, mut wide: bool) -> Option<String> {
        let mut units: Vec<u16> = Vec::new();
        while n > 0 {
            let seg = self.segs.get(self.seg)?;
            if self.pos >= seg.len() {
                self.seg += 1;
                self.pos = 0;
                wide = self.segs.get(self.seg)?.first()? & 1 == 1;
                self.pos = 1;
                continue;
            }
            let avail = seg.len() - self.pos;
            let take = n.min(if wide { avail / 2 } else { avail });
            if take == 0 {
                // An odd byte left: the next segment carries on.
                self.pos = seg.len();
                continue;
            }
            let bytes = &seg[self.pos..self.pos + take * if wide { 2 } else { 1 }];
            if wide {
                units.extend((0..take).filter_map(|k| le16(bytes, k * 2)));
            } else {
                units.extend(bytes.iter().map(|&b| b as u16));
            }
            self.pos += bytes.len();
            n -= take;
        }
        Some(String::from_utf16_lossy(&units))
    }
}

/// The shared string table: `cstUnique` strings, each with optional rich
/// text and phonetic parts to skip.
fn shared_strings(segs: Vec<&[u8]>) -> Vec<String> {
    let mut r = Segments {
        segs,
        seg: 0,
        pos: 0,
    };
    let mut out = Vec::new();
    r.skip(4);
    let unique = r.u32().unwrap_or(0) as usize;
    for _ in 0..unique.min(1 << 22) {
        let (Some(cch), Some(flags)) = (r.u16(), r.byte()) else {
            break;
        };
        let runs = if flags & 8 != 0 {
            r.u16().unwrap_or(0) as usize
        } else {
            0
        };
        let ext = if flags & 4 != 0 {
            r.u32().unwrap_or(0) as usize
        } else {
            0
        };
        let Some(s) = r.chars(cch as usize, flags & 1 == 1) else {
            break;
        };
        r.skip(runs * 4 + ext);
        out.push(s);
    }
    out
}

/// A short string: `cch` (one byte), flags, characters.
fn short_string(b: &[u8]) -> String {
    let cch = b.first().copied().unwrap_or(0) as usize;
    let wide = b.get(1).is_some_and(|f| f & 1 == 1);
    let raw = b.get(2..).unwrap_or(&[]);
    if wide {
        let units: Vec<u16> = (0..cch).filter_map(|k| le16(raw, k * 2)).collect();
        String::from_utf16_lossy(&units)
    } else {
        raw.iter().take(cch).map(|&c| c as char).collect()
    }
}

/// A string with a two-byte length (a LABEL's, a FORMAT's, STRING's).
fn long_string(b: &[u8]) -> String {
    let cch = le16(b, 0).unwrap_or(0) as usize;
    let wide = b.get(2).is_some_and(|f| f & 1 == 1);
    let raw = b.get(3..).unwrap_or(&[]);
    if wide {
        let units: Vec<u16> = (0..cch).filter_map(|k| le16(raw, k * 2)).collect();
        String::from_utf16_lossy(&units)
    } else {
        raw.iter().take(cch).map(|&c| c as char).collect()
    }
}

fn rk(v: u32) -> f64 {
    let n = if v & 2 != 0 {
        (v as i32 >> 2) as f64
    } else {
        f64::from_bits(((v & 0xFFFF_FFFC) as u64) << 32)
    };
    if v & 1 != 0 {
        n / 100.0
    } else {
        n
    }
}

fn excel_error(code: u8) -> &'static str {
    match code {
        0x00 => "#NULL!",
        0x07 => "#DIV/0!",
        0x0F => "#VALUE!",
        0x17 => "#REF!",
        0x1D => "#NAME?",
        0x24 => "#NUM!",
        0x2A => "#N/A",
        _ => "#ERROR",
    }
}

struct Sheet {
    name: String,
    at: usize,
}

fn excel(cfb: &Cfb, page: u32) -> Option<ViewerOutput> {
    let wb = cfb.read("/Workbook")?;
    let properties = cfb.properties();
    let mut sheets: Vec<Sheet> = Vec::new();
    let mut shared: Vec<String> = Vec::new();
    let mut xf: Vec<u32> = Vec::new();
    let mut formats: HashMap<u32, String> = HashMap::new();
    let mut date1904 = false;
    let mut recs = records(&wb, 0).peekable();
    // Workbook globals: up to the first EOF.
    while let Some((id, body)) = recs.next() {
        match id {
            // FILEPASS.
            0x002F => {
                return Some(document(
                    properties,
                    Vec::new(),
                    Vec::new(),
                    0,
                    1,
                    vec![ViewerNote::Encrypted],
                ))
            }
            0x0022 => date1904 = le16(body, 0) == Some(1),
            0x0085 => {
                if sheets.len() < MAX_PAGES {
                    let state = body.get(4).copied().unwrap_or(0) & 3;
                    let mut name = short_string(body.get(6..).unwrap_or(&[]));
                    if state != 0 {
                        name.push_str(" [hidden]");
                    }
                    sheets.push(Sheet {
                        name,
                        at: le32(body, 0).unwrap_or(0) as usize,
                    });
                }
            }
            0x00E0 => xf.push(le16(body, 2).unwrap_or(0) as u32),
            0x041E => {
                formats.insert(
                    le16(body, 0).unwrap_or(0) as u32,
                    long_string(body.get(2..)?),
                );
            }
            0x00FC => {
                let mut segs = vec![body];
                while let Some((0x003C, more)) = recs.peek().copied() {
                    segs.push(more);
                    recs.next();
                }
                shared = shared_strings(segs);
            }
            0x000A => break,
            _ => {}
        }
    }
    if sheets.is_empty() {
        return None;
    }
    let page = (page as usize).min(sheets.len() - 1);
    let is_date = |ixfe: usize, v: f64| -> Option<String> {
        let id = *xf.get(ixfe)?;
        let code = formats.get(&id).map(String::as_str);
        if is_date_format(id, code) {
            excel_date(v, date1904)
        } else {
            None
        }
    };
    let number = |ixfe: usize, v: f64| is_date(ixfe, v).unwrap_or_else(|| general_number(v));
    let mut grid: Vec<Vec<String>> = Vec::new();
    let mut truncated = false;
    let mut set = |r: usize, c: usize, v: String| {
        if r >= MAX_ROWS || c >= MAX_COLS {
            truncated = true;
            return;
        }
        if grid.len() <= r {
            grid.resize(r + 1, Vec::new());
        }
        if grid[r].len() <= c {
            grid[r].resize(c + 1, String::new());
        }
        grid[r][c] = v;
    };
    let mut depth = 0usize;
    // A formula's cached text arrives in the next STRING record.
    let mut pending: Option<(usize, usize)> = None;
    for (id, body) in records(&wb, sheets[page].at) {
        match id {
            0x0809 => {
                depth += 1;
                continue;
            }
            0x000A => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
                continue;
            }
            0x0207 => {
                if let Some((r, c)) = pending.take() {
                    set(r, c, long_string(body));
                }
                continue;
            }
            _ => {}
        }
        // Charts and other sub-streams nest their own records.
        if depth > 1 {
            continue;
        }
        let (Some(r), Some(c)) = (le16(body, 0), le16(body, 2)) else {
            continue;
        };
        let (r, c) = (r as usize, c as usize);
        let ixfe = le16(body, 4).unwrap_or(0) as usize;
        match id {
            0x00FD => {
                if let Some(s) = shared.get(le32(body, 6).unwrap_or(0) as usize) {
                    set(r, c, s.clone());
                }
            }
            0x0204 => set(r, c, long_string(body.get(6..).unwrap_or(&[]))),
            0x0203 => {
                if let Some(v) = body.get(6..14).and_then(|b| b.try_into().ok()) {
                    set(r, c, number(ixfe, f64::from_le_bytes(v)));
                }
            }
            0x027E => set(r, c, number(ixfe, rk(le32(body, 6).unwrap_or(0)))),
            0x00BD => {
                // MULRK: (xf, rk) pairs from column `c`, then the last column.
                let n = body.len().saturating_sub(6) / 6;
                for k in 0..n {
                    let at = 4 + k * 6;
                    let ixfe = le16(body, at).unwrap_or(0) as usize;
                    set(r, c + k, number(ixfe, rk(le32(body, at + 2).unwrap_or(0))));
                }
            }
            0x0205 => {
                let v = body.get(6).copied().unwrap_or(0);
                let text = if body.get(7) == Some(&0) {
                    if v == 0 { "FALSE" } else { "TRUE" }.to_string()
                } else {
                    excel_error(v).to_string()
                };
                set(r, c, text);
            }
            0x0006 => {
                let Some(res) = body.get(6..14) else { continue };
                if res[6] == 0xFF && res[7] == 0xFF {
                    match res[0] {
                        0 => pending = Some((r, c)),
                        1 => set(r, c, if res[2] == 0 { "FALSE" } else { "TRUE" }.into()),
                        2 => set(r, c, excel_error(res[2]).into()),
                        _ => {}
                    }
                } else if let Ok(v) = res.try_into() {
                    set(r, c, number(ixfe, f64::from_le_bytes(v)));
                }
            }
            _ => {}
        }
    }
    let mut notes = Vec::new();
    if truncated {
        notes.push(ViewerNote::Truncated);
    }
    let content = ViewerContent::Sheet {
        properties,
        sheet_names: sheets.iter().map(|s| s.name.clone()).collect(),
        rows: grid,
    };
    Some(ViewerOutput::content(
        "oldoffice",
        content,
        page as u32,
        sheets.len() as u32,
        notes,
    ))
}

// ---------------------------------------------------------- PowerPoint

struct Rec<'a> {
    /// Where its header starts in the stream.
    at: usize,
    ver: u8,
    inst: u16,
    ty: u16,
    body: &'a [u8],
}

/// The records of one level of the `PowerPoint Document` stream: an
/// 8-byte header (version, instance, type, length), then the body.
fn ppt_records(d: &[u8]) -> impl Iterator<Item = Rec<'_>> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let head = le16(d, at)?;
        let ty = le16(d, at + 2)?;
        let len = le32(d, at + 4)? as usize;
        let body = d.get(at + 8..at + 8 + len)?;
        let start = at;
        at += 8 + len;
        Some(Rec {
            at: start,
            ver: (head & 0xF) as u8,
            inst: head >> 4,
            ty,
            body,
        })
    })
}

/// The text atoms below `d`, in order, each with the kind of the text
/// header before it (0 title, 1 body, 2 notes, 4 other, 5 centered title;
/// LibreOffice files even a slide's notes as 4).
fn ppt_texts(d: &[u8], kind: &mut u32, out: &mut Vec<(u32, String)>, depth: usize) {
    for r in ppt_records(d) {
        match r.ty {
            _ if r.ver == 0xF && depth < 32 => ppt_texts(r.body, kind, out, depth + 1),
            3999 => *kind = le32(r.body, 0).unwrap_or(4),
            4000 | 4008 => {
                let text = if r.ty == 4000 {
                    let units: Vec<u16> = (0..r.body.len() / 2)
                        .filter_map(|k| le16(r.body, k * 2))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    encoding_rs::WINDOWS_1252.decode(r.body).0.into_owned()
                };
                out.push((*kind, text));
                *kind = 4;
            }
            _ => {}
        }
    }
}

/// Text as blocks: a title's paragraphs as headings (`headings`). A lone `*` is a
/// field placeholder (slide number, date), not text.
fn ppt_blocks(texts: &[(u32, String)], headings: bool) -> Vec<Block> {
    let mut out = Vec::new();
    for (kind, text) in texts {
        for line in text.split('\r') {
            let line = line.replace('\u{b}', "\n");
            if line.trim().is_empty() || line.trim() == "*" {
                continue;
            }
            let runs = vec![Run {
                text: line,
                ..Default::default()
            }];
            out.push(if headings && matches!(kind, 0 | 5) {
                Block::Heading { level: 1, runs }
            } else {
                Block::Paragraph { runs }
            });
        }
    }
    out
}

/// The live objects of a presentation saved more than once: each save
/// appends its changes and a `UserEditAtom` pointing to the previous one, so
/// the file still holds the older slides. The newest edit (`Current User`
/// names it), then those it chains to, give `persist id -> offset` -- the
/// first (newest) entry for an id wins -- and the document's own id.
/// `None` when it cannot be followed (an encrypted file, a damaged chain):
/// the caller then takes the records in file order.
fn ppt_persist(cfb: &Cfb, d: &[u8]) -> Option<(HashMap<u32, usize>, u32)> {
    let cu = cfb.read("/Current User")?;
    // CurrentUserAtom: header, size, header token (0xE391C05F: not
    // encrypted), offset of the current edit.
    if le32(&cu, 12)? != 0xE391_C05F {
        return None;
    }
    let mut edit = le32(&cu, 16)? as usize;
    let mut map: HashMap<u32, usize> = HashMap::new();
    let mut doc = None;
    let mut seen = std::collections::HashSet::new();
    while seen.insert(edit) && seen.len() <= 4096 {
        // UserEditAtom (0x0FF5): last slide id, version, offset of the
        // previous edit, of the persist directory, the document's id.
        if le16(d, edit + 2)? != 0x0FF5 {
            return None;
        }
        let body = edit + 8;
        let last = le32(d, body + 8)? as usize;
        let dir = le32(d, body + 12)? as usize;
        doc.get_or_insert(le32(d, body + 16)?);
        // PersistDirectoryAtom (0x1772): runs of `id | count << 20`, then
        // `count` offsets for ids from `id` on.
        if le16(d, dir + 2)? != 0x1772 {
            return None;
        }
        let len = le32(d, dir + 4)? as usize;
        let end = (dir + 8).checked_add(len)?.min(d.len());
        let mut at = dir + 8;
        while at + 4 <= end && map.len() < 1 << 20 {
            let head = le32(d, at)?;
            at += 4;
            let (id, count) = (head & 0xF_FFFF, (head >> 20) as usize);
            for k in 0..count {
                let off = le32(d, at + 4 * k)? as usize;
                map.entry(id + k as u32).or_insert(off);
            }
            at += 4 * count;
        }
        if last == 0 {
            break;
        }
        edit = last;
    }
    Some((map, doc?))
}

/// Slides are the `Slide` containers of the stream, in file order (which
/// is the presentation's order unless the file was saved incrementally:
/// the persist directory isn't read); each slide's notes are the `Notes`
/// container naming its slide id, taken from the slide list.
fn powerpoint(cfb: &Cfb, page: u32) -> Option<ViewerOutput> {
    let data = cfb.read("/PowerPoint Document")?;
    let properties = cfb.properties();
    let top: Vec<Rec> = ppt_records(&data).collect();
    // CryptSession10Container.
    if top.iter().any(|r| r.ty == 0x2F14) {
        return Some(document(
            properties,
            Vec::new(),
            Vec::new(),
            0,
            1,
            vec![ViewerNote::Encrypted],
        ));
    }
    // The live objects, when the saves can be followed.
    let persist = ppt_persist(cfb, &data);
    let live = |r: &Rec| {
        persist
            .as_ref()
            .is_none_or(|(m, _)| m.values().any(|&o| o == r.at))
    };
    let doc_record = top.iter().filter(|r| r.ty == 1000).find(|r| {
        persist
            .as_ref()
            .and_then(|(m, doc)| m.get(doc))
            .is_none_or(|&o| o == r.at)
    });
    // The slide persist atoms (1011) of the list with instance 0 inside the
    // document container (1000): `(persist id, slide id)`, in order.
    let listed: Vec<(u32, u32)> = doc_record
        .into_iter()
        .flat_map(|d| ppt_records(d.body))
        .filter(|l| l.ty == 4080 && l.inst == 0)
        .flat_map(|l| ppt_records(l.body).collect::<Vec<_>>())
        .filter(|p| p.ty == 1011)
        .filter_map(|p| Some((le32(p.body, 0)?, le32(p.body, 12)?)))
        .collect();
    let ids: Vec<u32> = listed.iter().map(|&(_, id)| id).collect();
    // The slides: in the presentation's order through the persist
    // directory, else every slide container of the file.
    let ordered: Vec<&Rec> = persist
        .as_ref()
        .map(|(m, _)| {
            listed
                .iter()
                .filter_map(|(p, _)| m.get(p))
                .filter_map(|&off| top.iter().find(|r| r.ty == 1006 && r.at == off))
                .collect()
        })
        .unwrap_or_default();
    let slides: Vec<&Rec> = if ordered.is_empty() {
        top.iter()
            .filter(|r| r.ty == 1006)
            .take(MAX_PAGES)
            .collect()
    } else {
        ordered
    };
    if slides.is_empty() {
        return None;
    }
    let page = (page as usize).min(slides.len() - 1);
    let slide = slides[page];
    let mut blocks = Vec::new();
    // SlideShowSlideInfoAtom: flag C is "hidden".
    let hidden = ppt_records(slide.body)
        .find(|r| r.ty == 1017)
        .and_then(|r| le16(r.body, 10))
        .is_some_and(|f| f & 0x4 != 0);
    if hidden {
        blocks.push(Block::Section {
            title: "hiddenSlide".into(),
        });
    }
    let mut texts = Vec::new();
    ppt_texts(slide.body, &mut 4, &mut texts, 0);
    blocks.extend(ppt_blocks(&texts, true));
    if let Some(id) = ids.get(page) {
        let notes = top.iter().filter(|r| r.ty == 1008 && live(r)).find(|n| {
            ppt_records(n.body)
                .find(|r| r.ty == 1009)
                .and_then(|r| le32(r.body, 0))
                == Some(*id)
        });
        if let Some(n) = notes {
            let mut texts = Vec::new();
            ppt_texts(n.body, &mut 4, &mut texts, 0);
            let mut inner = ppt_blocks(&texts, false);
            if !inner.is_empty() {
                blocks.push(Block::Section {
                    title: "notes".into(),
                });
                blocks.append(&mut inner);
            }
        }
    }
    Some(document(
        properties,
        blocks,
        Vec::new(),
        page as u32,
        slides.len() as u32,
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests;
