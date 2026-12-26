//! StarOffice / StarDivision 5.x documents (`.sdw`, `.sdc`, `.sdd`, `.sda`,
//! `.sds`, `.smf`, `.sgl`, `.vor`): an OLE2 container with one main stream
//! per application (`StarWriterDocument`, `StarCalcDocument`,
//! `StarDrawDocument3`, `StarImpressDocument`, `StarChartDocument`,
//! `StarMathDocument`) beside the usual summary streams.
//!
//! What is read:
//! * the application and the build that wrote the file (the header of the main
//!   stream), the summary properties, the internal streams;
//! * **StarWriter**: the text of every paragraph. The main stream is a flat
//!   sequence of records `type, u32 (flags << 24 | size)`; a text node is a
//!   `T` record whose content is `u16, u16, u16 length, text` (8-bit, then
//!   attribute records inside the record's size). The records are scanned for
//!   that shape rather than walked as a tree -- the nesting (tables, frames,
//!   footnotes) is not rebuilt, so the paragraphs come in file order;
//! * the other applications: the readable strings of the main stream, as
//!   such (their cell, shape and chart structures are not decoded).
//!
//! The text is read as Windows-1252: the writer's character set is not
//! recorded where this looks. Written from sample files and the public
//! descriptions of the format (libstaroffice, as a reference only); every
//! length is checked against the data and the amount of text is capped.

use std::sync::Arc;

use super::codepage;
use super::{Block, Run, ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::ole::{self, Cfb};

/// Blocks shown at most.
const MAX_BLOCKS: usize = 50_000;
/// Characters a strings run needs to count.
const MIN_STRING: usize = 5;

/// The main stream of each application: `(stream, label)`.
const APPLICATIONS: [(&str, &str); 6] = [
    ("/StarWriterDocument", "StarWriter 5.x document"),
    ("/StarCalcDocument", "StarCalc 5.x spreadsheet"),
    ("/StarImpressDocument", "StarImpress 5.x presentation"),
    ("/StarDrawDocument3", "StarDraw 5.x drawing"),
    ("/StarChartDocument", "StarChart 5.x chart"),
    ("/StarMathDocument", "StarMath 5.x formula"),
];

pub struct StarOfficeViewer;

impl ViewerProvider for StarOfficeViewer {
    fn name(&self) -> &'static str {
        "staroffice"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        // Told from the other OLE2 documents by their streams, in `render`.
        head.starts_with(&ole::SIGNATURE)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Ok(cfb) = Cfb::open(Arc::clone(source)) else {
            return Ok(None);
        };
        let Some((stream, label)) = APPLICATIONS
            .iter()
            .find(|(s, _)| cfb.find(s).is_some_and(|e| e.kind == ole::STREAM))
        else {
            return Ok(None);
        };
        let data = cfb.read(stream).unwrap_or_default();

        let mut properties = vec![("Format".to_string(), (*label).to_string())];
        if let Some(build) = build_of(&data) {
            properties.push(("Written by".to_string(), build));
        }
        // A date of 0 is the FILETIME epoch: nothing was recorded.
        properties.extend(
            cfb.properties()
                .into_iter()
                .filter(|(_, v)| !v.starts_with("1601-")),
        );

        let mut blocks = Vec::new();
        if *stream == "/StarWriterDocument" {
            for text in writer_paragraphs(&data) {
                blocks.push(paragraph(text));
            }
            if !blocks.is_empty() {
                properties.push(("Reading".to_string(), "paragraph text only".to_string()));
            }
        }
        if blocks.is_empty() {
            blocks.push(Block::Section {
                title: "Readable strings (the structure of this format is not decoded)".to_string(),
            });
            for text in strings(&data) {
                blocks.push(paragraph(text));
            }
        }
        blocks.push(Block::Section {
            title: "Internal streams".to_string(),
        });
        for e in cfb.entries.iter().filter(|e| e.kind == ole::STREAM) {
            blocks.push(paragraph(format!(
                "{} ({} bytes)",
                e.path.replace('\u{5}', ""),
                e.size
            )));
        }
        blocks.truncate(MAX_BLOCKS);
        Ok(Some(ViewerOutput::content(
            "staroffice",
            ViewerContent::Document {
                properties,
                blocks,
                page_labels: Vec::new(),
            },
            0,
            1,
            Vec::new(),
        )))
    }
}

fn paragraph(text: String) -> Block {
    Block::Paragraph {
        runs: vec![Run {
            text,
            ..Run::default()
        }],
    }
}

/// `Build 7796 (SV641)` out of the header's `(641n(Build:7796)(SV641)`.
fn build_of(data: &[u8]) -> Option<String> {
    let head = &data[..data.len().min(512)];
    let at = head.windows(7).position(|w| w == b"(Build:")?;
    let rest = &head[at + 7..];
    let end = rest.iter().position(|&b| b == b')')?;
    let build = String::from_utf8_lossy(&rest[..end.min(12)]).into_owned();
    if build.is_empty() || !build.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let sv = rest[end..]
        .strip_prefix(b")(SV")
        .and_then(|r| r.iter().position(|&b| b == b')').map(|n| &r[..n.min(8)]))
        .filter(|v| v.iter().all(u8::is_ascii_digit))
        .map(|v| format!(" (SV{})", String::from_utf8_lossy(v)));
    Some(format!("build {build}{}", sv.unwrap_or_default()))
}

/// The text of the `T` records of a StarWriter stream, in file order.
fn writer_paragraphs(d: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 11 <= d.len() && out.len() < MAX_BLOCKS {
        if d[i] == b'T' {
            let size = u32::from_le_bytes([d[i + 1], d[i + 2], d[i + 3], 0]) as usize;
            let len = usize::from(u16::from_le_bytes([d[i + 9], d[i + 10]]));
            let text = d.get(i + 11..i + 11 + len);
            if len > 0 && size >= 11 + len && i + size <= d.len() {
                if let Some(text) = text.filter(|t| looks_like_text(t)) {
                    out.push(codepage::decode(text, 1252).replace('\0', ""));
                    i += 11 + len;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Mostly printable, no NUL: the field marks inside a paragraph are control
/// characters, so a few are allowed.
fn looks_like_text(t: &[u8]) -> bool {
    !t.contains(&0)
        && t.iter()
            .filter(|&&b| b >= 0x20 && b != 0x7F || b == b'\t')
            .count()
            * 4
            >= t.len() * 3
}

/// Runs of printable characters of at least [`MIN_STRING`], one after the
/// other without repeating the previous one.
fn strings(d: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    let flush = |run: &mut Vec<u8>, out: &mut Vec<String>| {
        // Stray high bytes at the ends are record data, not text.
        let start = run.iter().position(u8::is_ascii).unwrap_or(run.len());
        let end = run.iter().rposition(u8::is_ascii).map_or(start, |p| p + 1);
        let run = &mut run[start..end.max(start)];
        if run.len() >= MIN_STRING && run.iter().any(u8::is_ascii_alphabetic) {
            let s = codepage::decode(run, 1252);
            if out.last() != Some(&s) {
                out.push(s);
            }
        }
    };
    for &b in d {
        if (0x20..0x7F).contains(&b) || b >= 0xA0 {
            run.push(b);
        } else {
            flush(&mut run, &mut out);
            run.clear();
        }
        if out.len() >= MAX_BLOCKS {
            break;
        }
    }
    flush(&mut run, &mut out);
    out
}

#[cfg(test)]
mod tests;
