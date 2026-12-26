//! A read-only reader of Microsoft Access databases (`.mdb`, `.accdb`): the
//! Jet 3 format of Access 97 (2 KiB pages, 8-bit text), Jet 4 of Access
//! 2000-2003 and the ACE format of 2007 and later (4 KiB pages, UTF-16 text,
//! the same page layout). Written from the format's published descriptions
//! (the mdbtools and Jackcess documents, as references only) and checked
//! against real files. Never the Jet/ACE engine or ODBC: opening a database
//! that way can write to it.
//!
//! What is read: the catalog (`MSysObjects`, always the table defined on page
//! 2), the columns of each table, and its rows -- fixed and variable
//! columns, memo and OLE values (inline, on one page or chained), the
//! compressed UTF-16 text of Jet 4. **A table's data pages are found by
//! scanning the file for the pages that name its definition as their owner**,
//! not through its usage map: it keeps working on a damaged map and lists
//! rows whose slot is flagged deleted (Jet leaves their bytes in place),
//! which `Row::deleted` says. **Not read**: indexes, queries, forms and
//! macros (they are rows of the catalog), attachment and multi-value
//! columns' contents, numeric/decimal values (shown as the raw bytes),
//! databases encrypted or protected by a password beyond the header's own
//! obfuscation.
//!
//! Everything comes from evidence: each offset and length is checked against
//! its page, the scan, the overflow and memo chains carry a page or hop
//! budget, nothing is allocated from an on-disk size without a bound, and
//! nothing panics.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::datasource::DataSource;
use crate::error::ForensicsError;

#[cfg(test)]
pub(crate) mod tests;

/// Table definition pages followed at most (a definition rarely needs two).
const MAX_TDEF_PAGES: usize = 64;
/// Columns of a table at most (Access allows 255).
const MAX_COLUMNS: usize = 1_024;
/// Pages scanned for data at most (8 GiB of 4 KiB pages).
const MAX_PAGES: u64 = 2 << 20;
/// Bytes of a memo or OLE value read at most.
const MAX_LVAL: usize = 32 << 20;
/// Hops of an overflow row or a memo chain at most.
const MAX_HOPS: usize = 100_000;
/// Rows returned by [`Database::rows`] at most.
const MAX_ROWS: usize = 5_000_000;
/// Rows of the catalog (`MSysObjects`) read at most: a database has a few
/// hundred objects; a crafted one must not make millions of rows of values.
const MAX_CATALOG_ROWS: usize = 100_000;
/// The header's obfuscation key (RC4, little endian), public.
const HEADER_KEY: [u8; 4] = [0xC7, 0xDA, 0x39, 0x6B];

fn err(m: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("Access : {m}"))
}

fn le16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// Where the fields of a table definition and of a row are, per format.
struct Layout {
    jet4: bool,
    page_size: usize,
    /// Row count and offsets table in a data page.
    rows_at: usize,
    offsets_at: usize,
    tab_num_cols: usize,
    tab_num_rows: usize,
    tab_num_real_idx: usize,
    tab_cols_start: usize,
    real_idx_size: usize,
    col_entry: usize,
    col_num: usize,
    col_var: usize,
    col_flags: usize,
    col_fixed: usize,
    col_size: usize,
}

impl Layout {
    fn new(jet4: bool) -> Layout {
        if jet4 {
            Layout {
                jet4,
                page_size: 4096,
                rows_at: 12,
                offsets_at: 14,
                tab_num_cols: 45,
                tab_num_rows: 16,
                tab_num_real_idx: 51,
                tab_cols_start: 63,
                real_idx_size: 12,
                col_entry: 25,
                col_num: 5,
                col_var: 7,
                col_flags: 15,
                col_fixed: 21,
                col_size: 23,
            }
        } else {
            Layout {
                jet4,
                page_size: 2048,
                rows_at: 8,
                offsets_at: 10,
                tab_num_cols: 25,
                tab_num_rows: 12,
                tab_num_real_idx: 31,
                tab_cols_start: 43,
                real_idx_size: 8,
                col_entry: 18,
                col_num: 1,
                col_var: 3,
                col_flags: 13,
                col_fixed: 14,
                col_size: 16,
            }
        }
    }
}

/// A column of a table.
#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    /// 1 yes/no, 2 byte, 3 integer, 4 long, 5 currency, 6 single, 7 double,
    /// 8 date/time, 9 binary, 10 text, 11 OLE, 12 memo, 15 replication ID,
    /// 16 numeric, 18 complex, 19 big integer, 20 extended date/time.
    pub ctype: u8,
    num: u16,
    var_index: u16,
    fixed: bool,
    fixed_offset: u16,
    size: u16,
}

/// A table definition.
#[derive(Debug, Clone)]
pub struct Table {
    /// The page of its definition: what its data pages name as their owner.
    pub tdef: u32,
    pub name: String,
    /// The row count its definition records (rows deleted may still count).
    pub declared_rows: u32,
    pub columns: Vec<Column>,
    /// A system or hidden table (`MSys*`, flags in the catalog).
    pub system: bool,
}

/// A decoded value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// Currency: ten-thousandths.
    Money(i64),
    /// Days since 1899-12-30 (the fraction is the time of day).
    Date(f64),
    Text(String),
    Bytes(Vec<u8>),
    Guid(String),
}

#[derive(Debug, Clone)]
pub struct Row {
    pub values: Vec<Value>,
    /// The slot is flagged deleted: the bytes are still in the page.
    pub deleted: bool,
}

pub struct Database {
    src: Arc<dyn DataSource>,
    layout: Layout,
    codepage: u16,
    /// Format version byte of the header: 0 Jet 3, 1 Jet 4, 2 and more ACE.
    pub version: u8,
    pages: u64,
    /// Data pages by the table definition that owns them, built by one scan.
    owners: Mutex<Option<Arc<Owners>>>,
}

/// Data pages by the table definition that owns them.
pub type Owners = HashMap<u32, Vec<u32>>;

/// One data page's rows: `(start, end, deleted, overflow)` inside the page.
/// A page's slots by their own number (what a pointer names): `None` for a
/// damaged one, never left out (the next would take its number).
type Slots = Vec<Option<(usize, usize, bool, bool)>>;

impl Database {
    pub fn open(src: Arc<dyn DataSource>) -> Result<Database, ForensicsError> {
        let head = src
            .read_range(0..src.len().min(0x200))
            .map_err(|e| err(&e.to_string()))?;
        if head.len() < 0xA0
            || head.get(..4) != Some(&[0, 1, 0, 0][..])
            || !(head[4..].starts_with(b"Standard Jet DB")
                || head[4..].starts_with(b"Standard ACE DB"))
        {
            return Err(err("pas une base Access"));
        }
        let version = head[0x14];
        let layout = Layout::new(version != 0);
        // From 0x18 the header is XORed with an RC4 stream of a fixed key.
        let mut plain = head.clone();
        crate::crypto::rc4::apply(&HEADER_KEY, &mut plain[0x18..0x18 + 128]);
        let codepage = le16(&plain, 0x3C).filter(|&c| c != 0).unwrap_or(1252);
        let pages = src.len() / layout.page_size as u64;
        if pages < 3 {
            return Err(err("fichier trop court"));
        }
        Ok(Database {
            src,
            layout,
            codepage,
            version,
            pages,
            owners: Mutex::new(None),
        })
    }

    pub fn page_size(&self) -> usize {
        self.layout.page_size
    }

    pub fn codepage(&self) -> u16 {
        self.codepage
    }

    fn page(&self, n: u32) -> Option<Vec<u8>> {
        if u64::from(n) >= self.pages {
            return None;
        }
        let ps = self.layout.page_size as u64;
        let data = self
            .src
            .read_range(u64::from(n) * ps..(u64::from(n) + 1) * ps)
            .ok()?;
        (data.len() as u64 == ps).then_some(data)
    }

    /// The slots of a data page (type 1).
    fn slots(&self, page: &[u8]) -> Slots {
        let l = &self.layout;
        if page.first() != Some(&1) {
            return Vec::new();
        }
        let n = usize::from(le16(page, l.rows_at).unwrap_or(0));
        let mut out = Vec::new();
        let mut prev_start = page.len();
        for i in 0..n {
            let Some(raw) = le16(page, l.offsets_at + 2 * i) else {
                break;
            };
            let start = usize::from(raw & 0x1FFF);
            let (deleted, overflow) = (raw & 0x8000 != 0, raw & 0x4000 != 0);
            let valid =
                start >= l.offsets_at + 2 * n && start < prev_start && prev_start <= page.len();
            out.push(valid.then_some((start, prev_start, deleted, overflow)));
            // A bad offset leaves the previous end for the next row.
            if start >= l.offsets_at + 2 * n && start < prev_start {
                prev_start = start;
            }
        }
        out
    }

    /// The bytes of row `row` of page `page_no`, following an overflow pointer.
    fn row_bytes(&self, page_no: u32, row: usize) -> Option<Vec<u8>> {
        let (mut page_no, mut row) = (page_no, row);
        for _ in 0..8 {
            let page = self.page(page_no)?;
            let (start, end, _, overflow) = (*self.slots(&page).get(row)?)?;
            if !overflow {
                return Some(page[start..end].to_vec());
            }
            let ptr = le32(&page, start)?;
            (page_no, row) = (ptr >> 8, (ptr & 0xFF) as usize);
        }
        None
    }

    /// The table definition at `tdef`: its pages concatenated.
    pub fn table_at(&self, tdef: u32, name: &str) -> Result<Table, ForensicsError> {
        let l = &self.layout;
        let first = self
            .page(tdef)
            .ok_or_else(|| err("définition de table absente"))?;
        if first.first() != Some(&2) {
            return Err(err("définition de table invalide"));
        }
        let mut buf = first;
        let wanted = le32(&buf, 8).unwrap_or(0) as usize;
        let mut next = le32(&buf, 4).unwrap_or(0);
        let mut hops = 0;
        while next != 0 && buf.len() < wanted.saturating_add(8) && hops < MAX_TDEF_PAGES {
            let Some(p) = self.page(next) else { break };
            buf.extend_from_slice(&p[8..]);
            next = le32(&p, 4).unwrap_or(0);
            hops += 1;
        }
        let ncols = usize::from(le16(&buf, l.tab_num_cols).ok_or_else(|| err("colonnes"))?);
        if ncols > MAX_COLUMNS {
            return Err(err("trop de colonnes"));
        }
        let declared_rows = le32(&buf, l.tab_num_rows).unwrap_or(0);
        let ridx = le32(&buf, l.tab_num_real_idx).unwrap_or(0) as usize;
        let mut at = l
            .tab_cols_start
            .saturating_add(ridx.saturating_mul(l.real_idx_size));
        let mut columns = Vec::with_capacity(ncols);
        for _ in 0..ncols {
            let e = buf
                .get(at..at + l.col_entry)
                .ok_or_else(|| err("colonne tronquée"))?;
            columns.push(Column {
                name: String::new(),
                ctype: e[0],
                num: le16(e, l.col_num).unwrap_or(0),
                var_index: le16(e, l.col_var).unwrap_or(0),
                fixed: e[l.col_flags] & 1 != 0,
                fixed_offset: le16(e, l.col_fixed).unwrap_or(0),
                size: le16(e, l.col_size).unwrap_or(0),
            });
            at += l.col_entry;
        }
        for c in &mut columns {
            let (len, skip) = if l.jet4 {
                (
                    usize::from(le16(&buf, at).ok_or_else(|| err("nom tronqué"))?),
                    2,
                )
            } else {
                (
                    usize::from(*buf.get(at).ok_or_else(|| err("nom tronqué"))?),
                    1,
                )
            };
            let raw = buf
                .get(at + skip..at + skip + len)
                .ok_or_else(|| err("nom tronqué"))?;
            c.name = if l.jet4 {
                decode_utf16(raw)
            } else {
                crate::viewer::decode_codepage(raw, self.codepage)
            };
            at += skip + len;
        }
        columns.sort_by_key(|c| c.num);
        Ok(Table {
            tdef,
            name: name.to_string(),
            declared_rows,
            columns,
            system: name.starts_with("MSys"),
        })
    }

    /// The tables of the catalog, system ones flagged.
    pub fn tables(&self) -> Result<Vec<Table>, ForensicsError> {
        let catalog = self.table_at(2, "MSysObjects")?;
        let index = |n: &str| {
            catalog
                .columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(n))
        };
        let (Some(id), Some(name), Some(kind)) = (index("Id"), index("Name"), index("Type")) else {
            return Err(err("catalogue illisible"));
        };
        let flags = index("Flags");
        let mut out = Vec::new();
        for row in self
            .rows(&catalog, MAX_CATALOG_ROWS)?
            .into_iter()
            .filter(|r| !r.deleted)
        {
            let (Value::Int(id), Value::Text(name), Value::Int(1)) =
                (&row.values[id], &row.values[name], &row.values[kind])
            else {
                continue;
            };
            let hidden = flags
                .and_then(|f| match row.values[f] {
                    Value::Int(f) => Some(f as u32 & 0x8000_0002 != 0),
                    _ => None,
                })
                .unwrap_or(false);
            if let Ok(mut t) = self.table_at((*id as u32) & 0x00FF_FFFF, name) {
                t.system |= hidden;
                out.push(t);
            }
        }
        Ok(out)
    }

    /// The data pages of every table: one pass over the file, kept for the
    /// next table (and, through [`Self::set_owners`], the next opening).
    pub fn owners(&self) -> Arc<Owners> {
        let mut cache = self.owners.lock().unwrap_or_else(|p| p.into_inner());
        cache
            .get_or_insert_with(|| Arc::new(self.scan_owners()))
            .clone()
    }

    /// The map [`Self::owners`] gave for this same file before: no new pass.
    pub fn set_owners(&self, owners: Arc<Owners>) {
        *self.owners.lock().unwrap_or_else(|p| p.into_inner()) = Some(owners);
    }

    fn pages_of(&self, tdef: u32) -> Vec<u32> {
        self.owners().get(&tdef).cloned().unwrap_or_default()
    }

    fn scan_owners(&self) -> Owners {
        let ps = self.layout.page_size;
        let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
        let total = self.pages.min(MAX_PAGES);
        let chunk_pages = ((4 << 20) / ps) as u64;
        let mut first = 0u64;
        while first < total {
            let n = chunk_pages.min(total - first);
            let Ok(data) = self
                .src
                .read_range(first * ps as u64..(first + n) * ps as u64)
            else {
                break;
            };
            for (i, page) in data.chunks_exact(ps).enumerate() {
                if page[0] == 1 && page[1] == 1 {
                    if let Some(owner) = le32(page, 4) {
                        map.entry(owner)
                            .or_default()
                            .push((first + i as u64) as u32);
                    }
                }
            }
            first += n;
        }
        map
    }

    /// The rows of `table` (at most `limit`), in page order.
    pub fn rows(&self, table: &Table, limit: usize) -> Result<Vec<Row>, ForensicsError> {
        let pages = self.pages_of(table.tdef);
        let mut out = Vec::new();
        'pages: for p in pages {
            let Some(page) = self.page(p) else { continue };
            for (i, slot) in self.slots(&page).into_iter().enumerate() {
                let Some((start, end, deleted, overflow)) = slot else {
                    continue;
                };
                if out.len() >= limit.min(MAX_ROWS) {
                    break 'pages;
                }
                let bytes = if overflow {
                    match self.row_bytes(p, i) {
                        Some(b) => b,
                        None => continue,
                    }
                } else {
                    page[start..end].to_vec()
                };
                if let Some(values) = self.crack(table, &bytes) {
                    out.push(Row { values, deleted });
                }
            }
        }
        Ok(out)
    }

    /// The values of one row's bytes.
    fn crack(&self, table: &Table, row: &[u8]) -> Option<Vec<Value>> {
        let l = &self.layout;
        let e = row.len();
        let (cols, head) = if l.jet4 {
            (usize::from(le16(row, 0)?), 2)
        } else {
            (usize::from(*row.first()?), 1)
        };
        let mask_len = cols.div_ceil(8);
        if e < head + mask_len + 1 {
            return None;
        }
        let mask = &row[e - mask_len..];
        // Variable columns: their count, then the offsets table below it.
        let (var_count, offsets) = if l.jet4 {
            let n = usize::from(le16(row, e - mask_len - 2)?);
            if n.checked_mul(2)?.checked_add(mask_len + 4)? > e {
                return None;
            }
            let offs: Vec<usize> = (0..=n)
                .map(|i| le16(row, e - mask_len - 4 - 2 * i).map(usize::from))
                .collect::<Option<_>>()?;
            (n, offs)
        } else {
            let n = usize::from(*row.get(e - 1 - mask_len)?);
            let mut jumps = (e - 1) / 256;
            let col_ptr = (e - 1).checked_sub(mask_len + jumps + 1)?;
            if col_ptr < n {
                return None;
            }
            if (col_ptr.saturating_sub(n)) / 256 < jumps {
                jumps = jumps.saturating_sub(1);
            }
            let mut used = 0usize;
            let mut offs = Vec::with_capacity(n + 1);
            for i in 0..=n {
                while used < jumps && *row.get(e - 1 - mask_len - used - 1)? as usize == i {
                    used += 1;
                }
                offs.push(usize::from(*row.get(col_ptr - i)?) + used * 256);
            }
            (n, offs)
        };
        let mut values = Vec::with_capacity(table.columns.len());
        for c in &table.columns {
            let n = usize::from(c.num);
            let present = n < cols && mask.get(n / 8).is_some_and(|b| b >> (n % 8) & 1 == 1);
            if c.ctype == 1 {
                values.push(if n < cols {
                    Value::Bool(present)
                } else {
                    Value::Null
                });
                continue;
            }
            if !present {
                values.push(Value::Null);
                continue;
            }
            let bytes: Option<&[u8]> = if c.fixed {
                let at = head + usize::from(c.fixed_offset);
                row.get(at..at.saturating_add(fixed_size(c)))
            } else {
                let j = usize::from(c.var_index);
                if j < var_count {
                    match (offsets.get(j), offsets.get(j + 1)) {
                        (Some(&a), Some(&b)) if a <= b => row.get(a..b),
                        _ => None,
                    }
                } else {
                    None
                }
            };
            values.push(match bytes {
                Some(b) => self.value(c, b),
                None => Value::Null,
            });
        }
        Some(values)
    }

    fn text(&self, raw: &[u8]) -> String {
        if self.layout.jet4 {
            decode_jet4_text(raw)
        } else {
            crate::viewer::decode_codepage(raw, self.codepage)
                .trim_end_matches('\0')
                .to_string()
        }
    }

    fn value(&self, c: &Column, b: &[u8]) -> Value {
        match c.ctype {
            2 => b.first().map_or(Value::Null, |&v| Value::Int(i64::from(v))),
            3 => le16(b, 0).map_or(Value::Null, |v| Value::Int(i64::from(v as i16))),
            4 => le32(b, 0).map_or(Value::Null, |v| Value::Int(i64::from(v as i32))),
            5 => b
                .get(..8)
                .and_then(|x| x.try_into().ok())
                .map_or(Value::Null, |x| Value::Money(i64::from_le_bytes(x))),
            6 => le32(b, 0).map_or(Value::Null, |v| Value::Float(f64::from(f32::from_bits(v)))),
            7 => b
                .get(..8)
                .and_then(|x| x.try_into().ok())
                .map_or(Value::Null, |x| Value::Float(f64::from_le_bytes(x))),
            8 => b
                .get(..8)
                .and_then(|x| x.try_into().ok())
                .map_or(Value::Null, |x| Value::Date(f64::from_le_bytes(x))),
            9 => Value::Bytes(b.to_vec()),
            10 => Value::Text(self.text(b)),
            11 | 12 => match self.long_value(b) {
                Some(data) if c.ctype == 12 => Value::Text(self.text(&data)),
                Some(data) => Value::Bytes(data),
                None => Value::Null,
            },
            15 if b.len() >= 16 => Value::Guid(format!(
                "{{{:08X}-{:04X}-{:04X}-{}-{}}}",
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                u16::from_le_bytes([b[4], b[5]]),
                u16::from_le_bytes([b[6], b[7]]),
                hex(&b[8..10]),
                hex(&b[10..16]),
            )),
            18 => le32(b, 0).map_or(Value::Null, |v| Value::Int(i64::from(v))),
            19 => b
                .get(..8)
                .and_then(|x| x.try_into().ok())
                .map_or(Value::Null, |x| Value::Int(i64::from_le_bytes(x))),
            _ => Value::Bytes(b.to_vec()),
        }
    }

    /// A memo or OLE value: `u32 length (flags on top), u32 pointer, u32`,
    /// then the data inline, in one record or in a chain of records.
    fn long_value(&self, b: &[u8]) -> Option<Vec<u8>> {
        let len_flags = le32(b, 0)?;
        let len = (len_flags & 0x3FFF_FFFF) as usize;
        if len == 0 {
            return Some(Vec::new());
        }
        let len = len.min(MAX_LVAL);
        if len_flags & 0x8000_0000 != 0 {
            return Some(b.get(12..)?.iter().copied().take(len).collect());
        }
        let ptr = le32(b, 4)?;
        let mut out = Vec::new();
        if len_flags & 0x4000_0000 != 0 {
            let r = self.row_bytes(ptr >> 8, (ptr & 0xFF) as usize)?;
            out.extend_from_slice(&r);
            out.truncate(len);
            return Some(out);
        }
        let mut next = ptr;
        for _ in 0..MAX_HOPS {
            if next == 0 || out.len() >= len {
                break;
            }
            let r = self.row_bytes(next >> 8, (next & 0xFF) as usize)?;
            next = le32(&r, 0)?;
            out.extend_from_slice(r.get(4..)?);
        }
        out.truncate(len);
        Some(out)
    }
}

/// Bytes of a fixed column.
fn fixed_size(c: &Column) -> usize {
    match c.ctype {
        1 => 0,
        2 => 1,
        3 => 2,
        4 | 6 | 18 => 4,
        5 | 7 | 8 | 19 => 8,
        15 => 16,
        16 => 17,
        _ => usize::from(c.size),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn decode_utf16(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Jet 4 text: UTF-16LE, or -- when it begins `FF FE` -- "compressed":
/// single bytes (Windows-1252) where a `00` switches to UTF-16 pairs and
/// back.
pub(crate) fn decode_jet4_text(raw: &[u8]) -> String {
    if !raw.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(raw).trim_end_matches('\0').to_string();
    }
    let mut out = String::new();
    let mut compressed = true;
    // A run of single bytes, decoded at once when it ends.
    let mut run: Vec<u8> = Vec::new();
    let mut i = 2;
    while i < raw.len() {
        let b = raw[i];
        if compressed && b != 0 {
            run.push(b);
            i += 1;
            continue;
        }
        if !run.is_empty() {
            out.push_str(&crate::viewer::decode_codepage(&run, 1252));
            run.clear();
        }
        if b == 0 {
            compressed = !compressed;
            i += 1;
        } else if let Some(&hi) = raw.get(i + 1) {
            out.push(char::from_u32(u32::from(u16::from_le_bytes([b, hi]))).unwrap_or('\u{FFFD}'));
            i += 2;
        } else {
            break;
        }
    }
    if !run.is_empty() {
        out.push_str(&crate::viewer::decode_codepage(&run, 1252));
    }
    out
}
