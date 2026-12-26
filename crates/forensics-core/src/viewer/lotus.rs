//! Lotus 1-2-3 worksheets of the DOS era (`.wks` 1A, `.wk1` 2.x) and the
//! spreadsheets of Microsoft Works that share their record stream (Works for
//! DOS saves real `.wks`; Works for Windows writes the same records with its
//! own cell layout), shown as a sheet.
//!
//! The file is a stream of records, a `u16` type, a `u16` length and the
//! body, from a BOF (`0x0000`, or `0x00FF` in Works for Windows) to an EOF.
//! Only the cells are read: blank, integer, number, label, and a formula's
//! last result (the formula itself is not decompiled). The cell format byte of
//! the Lotus layout is applied (decimals, percent, scientific, dates and
//! times); Works for Windows keeps its formats in a style table that is not
//! read, so its dates show as day numbers. Worksheets of 1-2-3 3.x and later
//! (`.wk3`, `.wk4`, `.123`) are another format and not read.
//!
//! Labels are in the Lotus International Character Set, read here as code
//! page 850 (Works for Windows: Windows-1252).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::codepage;
use super::{ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::dates::{civil, days_of, MONTHS};
use crate::error::ForensicsError;
use crate::filesystem::archive::le16;

/// Rows shown at most.
const MAX_ROWS: usize = 5_000;
/// Columns shown at most.
const MAX_COLS: usize = 256;
/// Cells kept at most.
const MAX_CELLS: usize = 1_000_000;
/// Bytes read at most (a worksheet of this age is far smaller).
const MAX_INPUT: u64 = 64 << 20;

pub struct LotusViewer;

impl ViewerProvider for LotusViewer {
    fn name(&self) -> &'static str {
        "lotus"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        flavour(head).is_some()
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

#[derive(Clone, Copy, PartialEq)]
enum Flavour {
    /// 1-2-3 release 1A (and Works for DOS).
    Wks,
    /// 1-2-3 release 2.x.
    Wk1,
    /// Works for Windows: the same records, another cell layout.
    WorksWindows,
}

/// The file's BOF: type, length 2, version.
fn flavour(head: &[u8]) -> Option<Flavour> {
    let (ty, len, version) = (le16(head, 0)?, le16(head, 2)?, le16(head, 4)?);
    if len != 2 {
        return None;
    }
    match (ty, version) {
        (0x0000, 0x0404) => Some(Flavour::Wks),
        (0x0000, 0x0406) => Some(Flavour::Wk1),
        (0x00FF, 0x0404) => Some(Flavour::WorksWindows),
        _ => None,
    }
}

fn read(bytes: &[u8], unreadable: bool, cut: bool) -> Option<ViewerOutput> {
    let kind = flavour(bytes)?;
    let cp = if kind == Flavour::WorksWindows {
        1252
    } else {
        850
    };
    let mut cells: BTreeMap<(u32, u32), String> = BTreeMap::new();
    let put = |row: u32, col: u32, text: String, cells: &mut BTreeMap<(u32, u32), String>| {
        if cells.len() < MAX_CELLS {
            cells.insert((row, col), text);
        }
    };
    let mut dimension = None;
    let mut at = 0usize;
    let mut damaged = false;
    while at + 4 <= bytes.len() {
        let (ty, len) = (
            le16(bytes, at).unwrap_or(0),
            usize::from(le16(bytes, at + 2).unwrap_or(0)),
        );
        let Some(body) = bytes.get(at + 4..at + 4 + len) else {
            damaged = true;
            break;
        };
        at += 4 + len;
        if ty == 0x0001 {
            break; // EOF
        }
        if ty == 0x0006 && len >= 8 {
            dimension = Some((
                le16(body, 0)?,
                le16(body, 2)?,
                le16(body, 4)?,
                le16(body, 6)?,
            ));
            continue;
        }
        // Where the cell is, its format, and what follows.
        let (fmt, col, row, rest) = if kind == Flavour::WorksWindows {
            match (ty, le16(body, 0), le16(body, 2)) {
                (0x000D..=0x0010 | 0x545B, Some(c), Some(r)) if body.len() >= 6 => {
                    (None, u32::from(c), u32::from(r), &body[6..])
                }
                _ => continue,
            }
        } else {
            match (ty, le16(body, 1), le16(body, 3)) {
                (0x000C..=0x0010, Some(c), Some(r)) if body.len() >= 5 => {
                    (Some(body[0]), u32::from(c), u32::from(r), &body[5..])
                }
                _ => continue,
            }
        };
        if col as usize >= MAX_COLS || row as usize >= MAX_ROWS {
            continue;
        }
        let number = |v: f64| match fmt {
            Some(f) => format_number(f, v),
            None => plain(v),
        };
        match ty {
            0x000C => {}
            0x000D => {
                if let Some(b) = rest.get(..2) {
                    put(
                        row,
                        col,
                        number(f64::from(i16::from_le_bytes([b[0], b[1]]))),
                        &mut cells,
                    );
                }
            }
            0x000E | 0x0010 => {
                if let Some(b) = rest.get(..8) {
                    put(
                        row,
                        col,
                        number(f64::from_le_bytes(b.try_into().ok()?)),
                        &mut cells,
                    );
                }
            }
            0x545B => {
                // Works for Windows keeps the high four bytes of the double.
                if let Some(b) = rest.get(..4) {
                    let hi = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    put(
                        row,
                        col,
                        plain(f64::from_bits(u64::from(hi) << 32)),
                        &mut cells,
                    );
                }
            }
            0x000F => {
                let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
                let mut text = &rest[..end];
                // Lotus labels start with an alignment prefix.
                if kind != Flavour::WorksWindows {
                    if let Some((b'\'' | b'"' | b'^' | b'\\', tail)) = text.split_first() {
                        text = tail;
                    }
                }
                put(row, col, codepage::decode(text, cp), &mut cells);
            }
            _ => {}
        }
    }

    let last_row = cells.keys().map(|(r, _)| *r).max().unwrap_or(0) as usize;
    let last_col = cells.keys().map(|(_, c)| *c).max().unwrap_or(0) as usize;
    let mut grid =
        vec![vec![String::new(); last_col + 1]; if cells.is_empty() { 0 } else { last_row + 1 }];
    for ((r, c), text) in &cells {
        grid[*r as usize][*c as usize] = text.clone();
    }

    let mut properties = vec![(
        "Format".to_string(),
        match kind {
            Flavour::Wks => "Lotus 1-2-3 1A / Works for DOS (WKS)",
            Flavour::Wk1 => "Lotus 1-2-3 2.x (WK1)",
            Flavour::WorksWindows => "Microsoft Works for Windows spreadsheet",
        }
        .to_string(),
    )];
    if let Some((c0, r0, c1, r1)) = dimension.filter(|d| d.2 != 0xFFFF && d.3 != 0xFFFF) {
        properties.push((
            "Used range".to_string(),
            format!("{}{}:{}{}", col_name(c0), r0 + 1, col_name(c1), r1 + 1),
        ));
    }
    properties.push(("Cells".to_string(), cells.len().to_string()));
    properties.push(("Code page".to_string(), cp.to_string()));

    let mut notes = Vec::new();
    if damaged || unreadable {
        notes.push(ViewerNote::Partial);
    }
    if cut || cells.len() >= MAX_CELLS {
        notes.push(ViewerNote::Truncated);
    }
    Some(ViewerOutput::content(
        "lotus",
        ViewerContent::Sheet {
            properties,
            sheet_names: vec!["Sheet".to_string()],
            rows: grid,
        },
        0,
        1,
        notes,
    ))
}

/// `A`..`Z`, `AA`.. for a column index.
fn col_name(mut c: u16) -> String {
    let mut s = Vec::new();
    loop {
        s.push(b'A' + (c % 26) as u8);
        if c < 26 {
            break;
        }
        c = c / 26 - 1;
    }
    s.reverse();
    String::from_utf8(s).unwrap_or_default()
}

/// A number as stored, without a trailing `.0`.
fn plain(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        v.to_string()
    }
}

/// A number the way the cell's format byte shows it: bits 4-6 the kind (fixed,
/// scientific, currency, percent, comma, special), bits 0-3 the decimals or,
/// for the special kind, which date or time.
fn format_number(fmt: u8, v: f64) -> String {
    let (kind, low) = ((fmt >> 4) & 7, usize::from(fmt & 15));
    match kind {
        0 | 2 | 4 => format!("{v:.low$}"),
        1 => format!("{v:.low$e}"),
        3 => format!("{:.low$}%", v * 100.0),
        7 => match low {
            2 | 3 | 4 | 7 | 8 | 9 | 10 | 11 | 12 => date_time(low, v),
            _ => plain(v),
        },
        _ => plain(v),
    }
}

fn date_time(kind: usize, v: f64) -> String {
    if !v.is_finite() || !(0.0..3_000_000.0).contains(&v) {
        return plain(v);
    }
    let days = v.floor() as i64;
    // Day 1 is 1900-01-01; 1-2-3 counts 1900-02-29, which never existed.
    let base = days_of(1899, 12, if days < 61 { 31 } else { 30 });
    let (y, mo, da) = civil(base + days);
    let month = MONTHS[mo as usize - 1];
    let secs = ((v - v.floor()) * 86_400.0).round() as i64;
    let (h, m, s) = (secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match kind {
        2 => format!("{da:02}-{month}-{:02}", y % 100),
        3 => format!("{da:02}-{month}"),
        4 => format!("{month}-{:02}", y % 100),
        9 => format!("{mo:02}/{da:02}/{:02}", y % 100),
        10 => format!("{mo:02}/{da:02}"),
        7 => format!(
            "{:02}:{m:02}:{s:02} {}",
            (h + 11) % 12 + 1,
            if h < 12 { "AM" } else { "PM" }
        ),
        8 => format!(
            "{:02}:{m:02} {}",
            (h + 11) % 12 + 1,
            if h < 12 { "AM" } else { "PM" }
        ),
        11 => format!("{h:02}:{m:02}:{s:02}"),
        _ => format!("{h:02}:{m:02}"),
    }
}

#[cfg(test)]
mod tests;
