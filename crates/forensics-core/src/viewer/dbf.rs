//! dBase tables (`.dbf`: dBase III/IV/5, FoxBase, FoxPro, Visual FoxPro),
//! shown as a sheet: the header (version, last update, code page, the fields)
//! and the records, **deleted ones included and flagged** -- dBase only marks a
//! record deleted (`*`) until the table is packed, so it is still in the file.
//!
//! Read from the format's published description (the 32-byte header, 32-byte
//! field descriptors ending in `0x0D`, fixed-length records each starting with
//! a deletion flag). Memo fields (`.dbt`/`.fpt`, another file) show their block
//! number only. Nothing here sizes an allocation by the header: the record
//! count is clamped to what the file holds and at most [`MAX_ROWS`] records
//! are read.

use std::sync::Arc;

use super::codepage;
use super::{ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{le16, le32};

/// Records shown at most.
const MAX_ROWS: usize = 5_000;
/// Fields at most (dBase allows 255, Visual FoxPro 255 too).
const MAX_FIELDS: usize = 512;

pub struct DbfViewer;

impl ViewerProvider for DbfViewer {
    fn name(&self) -> &'static str {
        "dbf"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        name.to_ascii_lowercase().ends_with(".dbf")
            && head.first().is_some_and(|v| is_version(*v))
            && head.len() >= 32
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        Ok(read(source.as_ref()))
    }
}

/// The versions byte of the families listed above.
fn is_version(v: u8) -> bool {
    matches!(
        v,
        0x02 | 0x03
            | 0x04
            | 0x05
            | 0x30
            | 0x31
            | 0x32
            | 0x43
            | 0x63
            | 0x83
            | 0x8B
            | 0x8E
            | 0xCB
            | 0xF5
            | 0xFB
    )
}

fn version_name(v: u8) -> &'static str {
    match v {
        0x02 => "FoxBase",
        0x03 => "dBase III",
        0x04 => "dBase IV",
        0x05 => "dBase 5",
        0x30..=0x32 => "Visual FoxPro",
        0x43 => "dBase IV SQL table",
        0x63 => "dBase IV SQL system",
        0x83 => "dBase III with memo",
        0x8B => "dBase IV with memo",
        0x8E => "dBase IV with SQL table",
        0xCB => "dBase IV SQL table with memo",
        0xF5 => "FoxPro with memo",
        0xFB => "FoxBase",
        _ => "dBase",
    }
}

/// The code page a table's language driver byte stands for.
fn code_page(ldid: u8) -> Option<u16> {
    Some(match ldid {
        0x01 => 437,
        0x02 | 0x6A => 850,
        0x03 | 0x57..=0x59 => 1252,
        0x04 => 10000,
        0x64 => 852,
        0x65 => 866,
        0x66 => 865,
        0x67 => 861,
        0x6B => 857,
        0x78 | 0x4F => 950,
        0x79 | 0x4E => 949,
        0x7A | 0x4D => 936,
        0x7B => 932,
        0x7C => 874,
        0x7D => 1255,
        0x7E => 1256,
        0x96 => 10007,
        0xC8 => 1250,
        0xC9 => 1251,
        0xCA => 1254,
        0xCB => 1253,
        0xCC => 1257,
        _ => return None,
    })
}

struct Field {
    name: String,
    kind: u8,
    /// Offset in the record (the deletion flag is byte 0).
    at: usize,
    len: usize,
    decimals: u8,
}

fn read(source: &dyn DataSource) -> Option<ViewerOutput> {
    let len = source.len();
    let head = source.read_range(0..len.min(32)).ok()?;
    let version = *head.first()?;
    if head.len() < 32 || !is_version(version) {
        return None;
    }
    let declared = u64::from(le32(&head, 4)?);
    let header_len = usize::from(le16(&head, 8)?);
    let record_len = usize::from(le16(&head, 10)?);
    if header_len < 33 || record_len < 2 || header_len as u64 > len {
        return None;
    }
    let ldid = head[29];
    let (cp, assumed) = match code_page(ldid) {
        Some(cp) => (cp, false),
        None => (
            if matches!(version, 0x30..=0x32) {
                1252
            } else {
                437
            },
            true,
        ),
    };

    // The field descriptors, up to the 0x0D terminator.
    let table = source.read_range(32..header_len as u64).ok()?;
    let mut fields = Vec::new();
    let mut at = 1usize;
    for d in table.chunks_exact(32).take(MAX_FIELDS) {
        if d[0] == 0x0D {
            break;
        }
        let flen = usize::from(d[16]);
        if at + flen > record_len {
            break;
        }
        let name_bytes = &d[..11];
        let end = name_bytes.iter().position(|b| *b == 0).unwrap_or(11);
        fields.push(Field {
            name: codepage::decode(&name_bytes[..end], cp),
            kind: d[11].to_ascii_uppercase(),
            at,
            len: flen,
            decimals: d[17],
        });
        at += flen;
    }
    // Visual FoxPro's hidden null-flags column is not data.
    fields.retain(|f| f.kind != b'0');
    if fields.is_empty() {
        return None;
    }

    // The records the file really holds, whatever the header says.
    let held = (len - header_len as u64) / record_len as u64;
    let count = declared.min(held);
    let shown = (count as usize).min(MAX_ROWS);
    let mut rows = Vec::with_capacity(shown + 1);
    let mut titles = vec!["#".to_string(), "Deleted".to_string()];
    titles.extend(fields.iter().map(|f| f.name.clone()));
    rows.push(titles);
    let mut deleted = 0usize;
    let mut unreadable = false;
    // Read the records in blocks, not one call each.
    const BLOCK: usize = 256;
    let mut i = 0usize;
    while i < shown {
        let n = BLOCK.min(shown - i);
        let start = header_len as u64 + (i * record_len) as u64;
        let Ok(buf) = source.read_range(start..start + (n * record_len) as u64) else {
            unreadable = true;
            break;
        };
        for (k, rec) in buf.chunks_exact(record_len).enumerate() {
            let is_deleted = rec[0] == b'*';
            deleted += usize::from(is_deleted);
            let mut row = vec![
                (i + k + 1).to_string(),
                if is_deleted {
                    "deleted".into()
                } else {
                    String::new()
                },
            ];
            row.extend(
                fields
                    .iter()
                    .map(|f| value(f, &rec[f.at..f.at + f.len], cp)),
            );
            rows.push(row);
        }
        i += n;
    }

    let mut properties = vec![
        ("Format".to_string(), version_name(version).to_string()),
        ("Records".to_string(), declared.to_string()),
    ];
    if declared != count {
        properties.push(("Records in the file".to_string(), count.to_string()));
    }
    if shown > 0 {
        properties.push(("Deleted (shown)".to_string(), deleted.to_string()));
    }
    // YY is years since 1900 (100 and over after 1999), but many writers
    // keep only two digits: below 80 is read as 20YY.
    let (yy, mm, dd) = (head[1], head[2], head[3]);
    if mm != 0 || dd != 0 {
        let year = match yy {
            0..=79 => 2000 + u16::from(yy),
            _ => 1900 + u16::from(yy),
        };
        properties.push((
            "Last update".to_string(),
            format!("{year:04}-{mm:02}-{dd:02}"),
        ));
    }
    properties.push((
        "Code page".to_string(),
        if assumed {
            format!("{cp} (assumed: no language driver)")
        } else {
            cp.to_string()
        },
    ));
    for (n, f) in fields.iter().enumerate() {
        properties.push((
            format!("Field {}", n + 1),
            format!("{} {} {}.{}", f.name, f.kind as char, f.len, f.decimals),
        ));
    }

    let mut notes = Vec::new();
    if count as usize > MAX_ROWS {
        notes.push(ViewerNote::Truncated);
    }
    if declared > held || unreadable {
        notes.push(ViewerNote::Partial);
    }
    Some(ViewerOutput::content(
        "dbf",
        ViewerContent::Sheet {
            properties,
            sheet_names: vec!["Table".to_string()],
            rows,
        },
        0,
        1,
        notes,
    ))
}

/// A field's value as text.
fn value(f: &Field, raw: &[u8], cp: u16) -> String {
    let text = |b: &[u8]| codepage::decode(b, cp);
    match f.kind {
        b'C' => text(raw).trim_end_matches([' ', '\0']).to_string(),
        b'N' | b'F' => text(raw).trim().to_string(),
        b'D' => {
            let s = text(raw);
            let s = s.trim();
            if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
                format!("{}-{}-{}", &s[..4], &s[4..6], &s[6..])
            } else {
                s.to_string()
            }
        }
        b'L' => match raw.first().map(u8::to_ascii_uppercase) {
            Some(b'T' | b'Y') => "TRUE".into(),
            Some(b'F' | b'N') => "FALSE".into(),
            _ => String::new(),
        },
        b'M' | b'G' | b'P' | b'B' if raw.len() != 8 => {
            // The block number of the memo file: ASCII digits (dBase), or a
            // 32-bit integer (FoxPro) in a 4-byte field.
            let n = if raw.len() == 4 {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string()
            } else {
                text(raw).trim().trim_start_matches('0').to_string()
            };
            if n.is_empty() || n == "0" {
                String::new()
            } else {
                format!("[memo {n}]")
            }
        }
        b'I' | b'+' if raw.len() == 4 => {
            i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string()
        }
        b'Y' if raw.len() == 8 => {
            let v = i64::from_le_bytes(raw.try_into().unwrap_or([0; 8]));
            format!("{}.{:04}", v / 10_000, (v % 10_000).abs())
        }
        b'B' | b'O' if raw.len() == 8 => {
            f64::from_le_bytes(raw.try_into().unwrap_or([0; 8])).to_string()
        }
        b'T' | b'@' if raw.len() == 8 => {
            let day = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let ms = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            if day <= 0 {
                String::new()
            } else {
                let (y, m, d) = julian_to_civil(day);
                let s = ms.max(0) / 1000;
                format!(
                    "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
                    s / 3600,
                    s / 60 % 60,
                    s % 60
                )
            }
        }
        // Anything else: its bytes as text.
        _ => text(raw).trim_end_matches([' ', '\0']).to_string(),
    }
}

/// A Julian day number as a Gregorian date.
fn julian_to_civil(jd: i32) -> (i32, u32, u32) {
    // Fliegel & Van Flandern.
    let l = i64::from(jd) + 68_569;
    let n = 4 * l / 146_097;
    let l = l - (146_097 * n + 3) / 4;
    let i = 4_000 * (l + 1) / 1_461_001;
    let l = l - 1_461 * i / 4 + 31;
    let j = 80 * l / 2_447;
    let d = l - 2_447 * j / 80;
    let l = j / 11;
    let m = j + 2 - 12 * l;
    let y = 100 * (n - 49) + i + l;
    (y as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests;
