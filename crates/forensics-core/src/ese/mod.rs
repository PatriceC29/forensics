//! A read-only reader of ESE databases (the Extensible Storage Engine, "JET
//! Blue": Windows 10's Mail and People store, SRUM, Windows Search's
//! `Windows.edb`, Windows Live Mail's `Mail.MSMessageStore`...), written here
//! from the format's published description (libyal's libesedb documents) and
//! checked against real databases. Never the Windows API: opening a database
//! that way replays its transaction logs -- a write to the evidence.
//!
//! What is read: the page tree of a table (branch and leaf pages, the
//! prefix-compressed keys), the catalog (`MSysObjects`, always at page 4) for
//! the tables and their columns, and each record: fixed, variable and tagged
//! columns. Pages of 4, 8, 16 and 32 KiB (the last two: the 80-byte header, the
//! flags moved into the nodes, a flag byte before each tagged value, 7-bit
//! compressed text decoded), long values (their own tree), compressed values
//! (7-bit, Xpress, LZ4) and multi-valued columns (`Value::List`). The
//! transaction logs (`.jtx`/`.log`) of a database that was not shut down
//! cleanly are replayed in memory by [`Database::open_with_logs`] (`redo`);
//! `Database::open` reads the file as it stands (`Database::clean` says).
//! A value this reader cannot decode comes back as the raw bytes.
//!
//! Everything comes from evidence: every offset and size is checked against
//! the page, the tree is walked with a depth and a page budget (a looping or
//! crafted tree ends, it doesn't hang), a damaged page ends that table's scan
//! with an error, nothing panics.

use std::collections::HashSet;
use std::sync::Arc;

use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// `0x89ABCDEF`, at +4 of the header page.
const SIGNATURE: u32 = 0x89AB_CDEF;
/// Tree depth at most.
const MAX_DEPTH: usize = 32;
/// Page header of pages of 4 or 8 KiB; pages of 16 or 32 KiB (Windows 7 and
/// later) have an extended one of 80 bytes.
const PAGE_HEADER: usize = 40;
const PAGE_HEADER_EXTENDED: usize = 80;
/// Catalog tables, columns... read at most.
const MAX_CATALOG: usize = 200_000;
/// Records a scan visits at most.
const MAX_ROWS: usize = 50_000_000;

const FLAG_LEAF: u32 = 0x02;

/// A column of a table.
#[derive(Debug, Clone)]
pub struct Column {
    pub id: u32,
    pub name: String,
    /// JET column type: 1 bit, 2 unsigned byte, 3 short, 4 long, 5 currency,
    /// 6 single, 7 double, 8 date-time, 9 binary, 10 text, 11 long binary,
    /// 12 long text, 14 unsigned long, 15 long long, 16 GUID, 17 unsigned short.
    pub ctype: u32,
    /// Offset in the record of a fixed-size column.
    pub(crate) offset: usize,
    /// Declared size (maximum length) of the column.
    pub(crate) length: usize,
    pub codepage: u32,
}

/// A table of the catalog.
#[derive(Debug, Clone)]
pub struct Table {
    pub name: String,
    /// Root page of its tree (its father data page).
    pub fdp: u32,
    pub columns: Vec<Column>,
    /// Root page of its long-value tree, when it has one (not read yet).
    pub long_values: Option<u32>,
}

impl Table {
    /// The index of a column by its name, in the rows `scan` gives.
    pub fn column(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }
}

/// A column's value. Dates stay what the file holds (a `Real` OLE date or an
/// `Int` FILETIME, by the column's type).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Real(f64),
    Text(String),
    Bytes(Vec<u8>),
    /// A multi-valued column: each value decoded by the column's type.
    List(Vec<Value>),
}

impl Value {
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

pub struct Database {
    src: Arc<dyn DataSource>,
    page_size: usize,
    pages: u64,
    clean: bool,
    replayed: Option<ReplaySummary>,
    tables: Vec<Table>,
    /// Long values by the root page of their tree, read whole on first use:
    /// `lid` to the value's bytes.
    long_values: std::sync::Mutex<std::collections::HashMap<u32, Arc<LongValues>>>,
}

/// One long-value tree, read whole: `lid` to (the size its header declares,
/// the bytes stored). A different size means the bytes are compressed.
type LongValues = std::collections::HashMap<u32, (usize, Vec<u8>)>;

/// A value decompressed, at most (bytes): a size in the data is never trusted
/// for an allocation.
const MAX_DECOMPRESSED: usize = 64 << 20;

/// Long values read at most (bytes, over a database).
const MAX_LONG_VALUES: usize = 256 << 20;

fn bad(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(format!("ESE: {}", msg.into()))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Fixed-size column types' sizes.
fn fixed_size(ctype: u32) -> Option<usize> {
    Some(match ctype {
        1 | 2 => 1,
        3 | 17 => 2,
        4 | 6 | 14 => 4,
        5 | 7 | 8 | 15 => 8,
        16 => 16,
        _ => return None,
    })
}

impl Database {
    /// Opens a database: header, then the catalog.
    pub fn open(src: Arc<dyn DataSource>) -> Result<Database, ForensicsError> {
        let head = src.read_range(0..src.len().min(0x100))?;
        if le32(&head, 4) != Some(SIGNATURE) {
            return Err(bad("not an ESE database"));
        }
        let page_size = le32(&head, 0xEC).ok_or_else(|| bad("short header"))? as usize;
        if !matches!(page_size, 4096 | 8192 | 16384 | 32768) {
            return Err(bad(format!("page size {page_size} not read yet")));
        }
        let clean = le32(&head, 0x34) == Some(3);
        let pages = (src.len() / page_size as u64).saturating_sub(2);
        let mut db = Database {
            src,
            page_size,
            pages,
            clean,
            replayed: None,
            tables: Vec::new(),
            long_values: Default::default(),
        };
        db.tables = db.read_catalog()?;
        Ok(db)
    }

    /// Opens a database, and when it was not shut down cleanly replays the
    /// transaction logs found beside it (`siblings`: a file of the same folder
    /// by name) *in memory*: the pages the log changes are rebuilt and read in
    /// place of the file's (`redo`'s doc says what is and is not replayed).
    /// With no usable log it is [`Database::open`].
    pub fn open_with_logs(
        src: Arc<dyn DataSource>,
        siblings: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
    ) -> Result<Database, ForensicsError> {
        let db = Database::open(src.clone())?;
        if db.clean {
            return Ok(db);
        }
        let Some((replayed, summary)) = redo::replay_beside(&src, siblings) else {
            return Ok(db);
        };
        tracing::info!(
            logs = summary.logs,
            applied = summary.applied,
            current = summary.current,
            uncommitted = summary.uncommitted,
            stale_pages = summary.stale_pages.len(),
            changed_pages = summary.changed_pages,
            complete = summary.complete,
            "ESE database replayed in memory from its transaction logs"
        );
        let mut out = Database::open(replayed)?;
        out.replayed = Some(summary);
        Ok(out)
    }

    /// What the replay of the logs did, when `open_with_logs` replayed any.
    pub fn replayed(&self) -> Option<&ReplaySummary> {
        self.replayed.as_ref()
    }

    /// The database was shut down cleanly (its pages are all there is).
    pub fn clean(&self) -> bool {
        self.clean
    }

    pub fn tables(&self) -> &[Table] {
        &self.tables
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name == name)
    }

    /// Long value `lid` of the tree rooted at `root`. The tree is read whole
    /// the first time (within [`MAX_LONG_VALUES`]); a key is the value's id
    /// and, for a segment, its offset -- both big-endian, ids with their top
    /// bit set -- after four bytes of the format's own.
    fn long_value(&self, root: u32, lid: u32) -> Option<Vec<u8>> {
        let tree = {
            let mut cache = self
                .long_values
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match cache.get(&root) {
                Some(t) => Arc::clone(t),
                None => {
                    let t = Arc::new(self.read_long_values(root));
                    cache.insert(root, Arc::clone(&t));
                    t
                }
            }
        };
        let (size, data) = tree.get(&(lid & 0x7fff_ffff))?;
        if *size == data.len() {
            return Some(data.clone());
        }
        // Stored smaller (or larger) than declared: compressed.
        decompress(data, Some(*size))
    }

    fn read_long_values(&self, root: u32) -> LongValues {
        let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut total = 0usize;
        let _ = self.walk(root, &mut |key, data| {
            total += data.len() + key.len();
            records.push((key.to_vec(), data.to_vec()));
            total < MAX_LONG_VALUES
        });
        // A header is the shortest key (the id, with four bytes of the format's
        // own in front on some versions); a segment's is four longer (the offset).
        let Some(header) = records
            .iter()
            .map(|(k, _)| k.len())
            .filter(|&l| l >= 4)
            .min()
        else {
            return LongValues::new();
        };
        let be = |k: &[u8], at: usize| {
            k.get(at..at + 4)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_be_bytes)
        };
        let mut sizes: std::collections::HashMap<u32, usize> = Default::default();
        let mut segments: std::collections::HashMap<u32, Vec<(u32, Vec<u8>)>> = Default::default();
        for (key, data) in records {
            if key.len() == header {
                if let (Some(id), Some(size)) = (
                    be(&key, header - 4),
                    data.get(4..8).and_then(|b| <[u8; 4]>::try_from(b).ok()),
                ) {
                    sizes.insert(id & 0x7fff_ffff, u32::from_le_bytes(size) as usize);
                }
            } else if key.len() == header + 4 {
                if let (Some(id), Some(offset)) = (be(&key, header - 4), be(&key, header)) {
                    segments
                        .entry(id & 0x7fff_ffff)
                        .or_default()
                        .push((offset, data));
                }
            }
        }
        segments
            .into_iter()
            .map(|(id, mut parts)| {
                parts.sort_by_key(|(offset, _)| *offset);
                let bytes: Vec<u8> = parts.into_iter().flat_map(|(_, d)| d).collect();
                (id, (sizes.get(&id).copied().unwrap_or(bytes.len()), bytes))
            })
            .collect()
    }

    fn page(&self, number: u32) -> Result<Vec<u8>, ForensicsError> {
        if u64::from(number) == 0 || u64::from(number) > self.pages {
            return Err(bad(format!("page {number} outside the file")));
        }
        let at = (u64::from(number) + 1) * self.page_size as u64;
        let page = self.src.read_range(at..at + self.page_size as u64)?;
        if page.len() != self.page_size {
            return Err(bad("short page"));
        }
        Ok(page)
    }

    /// Every record of the tree rooted at `root`, as (key, data); `visit`
    /// returns false to stop.
    fn walk(
        &self,
        root: u32,
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), ForensicsError> {
        let mut seen = HashSet::new();
        self.walk_page(root, 0, &mut seen, visit).map(|_| ())
    }

    fn walk_page(
        &self,
        number: u32,
        depth: usize,
        seen: &mut HashSet<u32>,
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<bool, ForensicsError> {
        if depth > MAX_DEPTH || !seen.insert(number) || seen.len() as u64 > self.pages + 1 {
            return Err(bad("tree too deep or looping"));
        }
        let page = self.page(number)?;
        let flags = le32(&page, 36).ok_or_else(|| bad("short page"))?;
        // Twelve bits count the tags: recent databases (Windows 11) set the
        // bits above them (a page of 5 tags reads 0x1005), and a page of 32 KiB
        // holds fewer than 4 096 tags anyway.
        let count = usize::from(le16(&page, 34).ok_or_else(|| bad("short page"))? & 0x0fff);
        if count > self.page_size / 4 {
            return Err(bad("too many tags"));
        }
        // The tags, from the end of the page: (offset, size, flags). Pages of
        // 16 and 32 KiB keep 15 bits for each of the offset and the size and
        // move the flags to the top three bits of the node's first 16-bit
        // word (what is left of that word is a size, masked below).
        let extended = self.page_size >= 16384;
        let header = if extended {
            PAGE_HEADER_EXTENDED
        } else {
            PAGE_HEADER
        };
        let size_mask = if extended { 0x1fff } else { 0x7fff };
        let tag = |i: usize| -> Option<(usize, usize, u8)> {
            let at = self.page_size.checked_sub(4 * (i + 1))?;
            let (a, b) = (le16(&page, at)?, le16(&page, at + 2)?);
            if extended {
                let (off, size) = (usize::from(b & 0x7fff), usize::from(a & 0x7fff));
                let flags = page.get(header + off + 1).map_or(0, |w| w >> 5);
                Some((off, size, flags))
            } else {
                Some((
                    usize::from(b & 0x1fff),
                    usize::from(a & 0x1fff),
                    (b >> 13) as u8,
                ))
            }
        };
        // A page that is not the root of its tree keeps its keys' common
        // prefix as its first tag; a node flagged 4 shares that many leading
        // bytes with it.
        let prefix: Vec<u8> = if flags & 1 == 0 {
            tag(0)
                .and_then(|(off, size, _)| page.get(header + off..header + off + size))
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let value = |i: usize| -> Option<(Vec<u8>, Vec<u8>, u8)> {
            let (off, size, fl) = tag(i)?;
            let v = page.get(header + off..header + off + size)?;
            let (mut at, mut common) = (0, Vec::new());
            if fl & 4 != 0 {
                let shared = usize::from(le16(v, 0)? & size_mask);
                at = 2;
                common = prefix.get(..shared).map(<[u8]>::to_vec).unwrap_or_default();
            }
            let ks = usize::from(le16(v, at)? & if at == 0 { size_mask } else { 0x7fff });
            let key = [common.as_slice(), v.get(at + 2..at + 2 + ks)?].concat();
            Some((key, v.get(at + 2 + ks..)?.to_vec(), fl))
        };
        for i in 1..count {
            let Some((key, data, fl)) = value(i) else {
                return Err(bad("damaged page entry"));
            };
            if fl & 2 != 0 {
                continue; // deleted
            }
            if flags & FLAG_LEAF != 0 {
                if !visit(&key, &data) {
                    return Ok(false);
                }
            } else {
                let child = le32(&data, 0).ok_or_else(|| bad("short branch entry"))?;
                if !self.walk_page(child, depth + 1, seen, visit)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn read_catalog(&self) -> Result<Vec<Table>, ForensicsError> {
        // MSysObjects' fixed columns, in order, and where each sits.
        const FIXED: [(u32, usize); 11] = [
            (1, 4),
            (2, 2),
            (3, 4),
            (4, 4),
            (5, 4),
            (6, 4),
            (7, 4),
            (8, 1),
            (9, 2),
            (10, 4),
            (11, 2),
        ];
        let mut fixed = Vec::new();
        let mut at = 4;
        for (id, size) in FIXED {
            fixed.push((id, at, size));
            at += size;
        }
        let mut rows: Vec<Raw> = Vec::new();
        self.walk(4, &mut |_, data| {
            if let Some(r) = Raw::parse(data, &fixed, self.page_size >= 16384) {
                rows.push(r);
            }
            rows.len() < MAX_CATALOG
        })?;
        let int = |r: &Raw, id: u32| -> Option<i64> {
            let b = r.get(id)?;
            Some(match b.len() {
                1 => i64::from(b[0]),
                2 => i64::from(u16::from_le_bytes(b.try_into().ok()?)),
                4 => i64::from(i32::from_le_bytes(b.try_into().ok()?)),
                _ => return None,
            })
        };
        let mut tables: Vec<(i64, Table)> = Vec::new();
        for r in &rows {
            if int(r, 2) == Some(1) {
                if let (Some(obj), Some(fdp)) = (int(r, 1), int(r, 4)) {
                    tables.push((
                        obj,
                        Table {
                            name: latin1(r.get(128).unwrap_or_default()),
                            fdp: fdp as u32,
                            columns: Vec::new(),
                            long_values: None,
                        },
                    ));
                }
            }
        }
        for r in &rows {
            let Some(obj) = int(r, 1) else { continue };
            let Some((_, table)) = tables.iter_mut().find(|(o, _)| *o == obj) else {
                continue;
            };
            match int(r, 2) {
                Some(2) => {
                    let (Some(id), Some(ctype)) = (int(r, 3), int(r, 4)) else {
                        continue;
                    };
                    table.columns.push(Column {
                        id: id as u32,
                        name: latin1(r.get(128).unwrap_or_default()),
                        ctype: ctype as u32,
                        offset: int(r, 9).unwrap_or(0) as usize,
                        length: int(r, 5).unwrap_or(0).max(0) as usize,
                        codepage: int(r, 7).unwrap_or(0) as u32,
                    });
                }
                Some(4) => table.long_values = int(r, 4).map(|p| p as u32),
                _ => {}
            }
        }
        let mut out: Vec<Table> = tables.into_iter().map(|(_, t)| t).collect();
        for t in &mut out {
            t.columns.sort_by_key(|c| c.id);
        }
        Ok(out)
    }

    /// Calls `visit` with every row of `table` (a value per column, in the
    /// table's column order, `None` when null); it returns false to stop.
    pub fn scan(
        &self,
        table: &Table,
        visit: &mut dyn FnMut(&[Option<Value>]) -> bool,
    ) -> Result<(), ForensicsError> {
        let fixed: Vec<(u32, usize, usize)> = table
            .columns
            .iter()
            .filter(|c| c.id < 128)
            .filter_map(|c| {
                // A binary or text column in the fixed range of ids (below 128)
                // is of the declared length.
                let size = fixed_size(c.ctype).or_else(|| {
                    (matches!(c.ctype, 9 | 10) && (1..=255).contains(&c.length)).then_some(c.length)
                });
                size.map(|s| (c.id, c.offset, s))
            })
            .collect();
        let mut seen = 0usize;
        self.walk(table.fdp, &mut |_, data| {
            seen += 1;
            if let Some(raw) = Raw::parse(data, &fixed, self.page_size >= 16384) {
                let long = |lid: u32| {
                    table
                        .long_values
                        .and_then(|root| self.long_value(root, lid))
                };
                let row: Vec<Option<Value>> =
                    table.columns.iter().map(|c| raw.value(c, &long)).collect();
                if !visit(&row) {
                    return false;
                }
            }
            crate::job::room(seen, MAX_ROWS, &table.name)
        })
    }

    /// [`scan`](Self::scan), for a reader that goes on with the rest of the base:
    /// a table that cannot be read to its end is said.
    pub fn read(&self, table: &Table, visit: &mut dyn FnMut(&[Option<Value>]) -> bool) {
        if let Err(e) = self.scan(table, visit) {
            crate::job::left_out(format!("{}: {e}", table.name));
        }
    }
}

impl Database {
    /// Over every table: (extended page format, column type, first byte, second
    /// byte of a value flagged compressed) -> count.
    #[cfg(test)]
    pub(crate) fn survey(&self) -> std::collections::BTreeMap<(bool, u32, u8, u8), usize> {
        let mut out = std::collections::BTreeMap::new();
        let ext = self.page_size >= 16384;
        for table in &self.tables {
            let _ = self.walk(table.fdp, &mut |_, data| {
                if let Some(raw) = Raw::parse(data, &[], ext) {
                    for (id, flags, v) in &raw.tagged {
                        let ctype = table
                            .columns
                            .iter()
                            .find(|c| c.id == *id)
                            .map_or(0, |c| c.ctype);
                        let first = if ext || flags & 1 != 0 {
                            v.first().copied().unwrap_or(255)
                        } else {
                            254
                        };
                        let second = if first & 2 != 0 && first != 254 {
                            v.get(1).copied().unwrap_or(255)
                        } else {
                            0
                        };
                        *out.entry((ext, ctype, first, second)).or_default() += 1;
                    }
                }
                true
            });
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn walk_for_test(&self, root: u32, visit: &mut dyn FnMut(&[u8], &[u8]) -> bool) {
        let _ = self.walk(root, visit);
    }

    /// Samples: the first few values (hex) of each (type, first byte).
    #[cfg(test)]
    pub(crate) fn tagged_samples(&self, table: &Table) -> Vec<String> {
        let mut seen: std::collections::BTreeMap<(u32, u8), usize> = Default::default();
        let mut out = Vec::new();
        let _ = self.walk(table.fdp, &mut |_, data| {
            if let Some(raw) = Raw::parse(data, &[], self.page_size >= 16384) {
                for (id, _, v) in &raw.tagged {
                    let ctype = table
                        .columns
                        .iter()
                        .find(|c| c.id == *id)
                        .map_or(0, |c| c.ctype);
                    let n = seen
                        .entry((ctype, v.first().copied().unwrap_or(255)))
                        .or_default();
                    *n += 1;
                    if *n <= 3 && (ctype == 11 || ctype == 12) {
                        let hex: String = v.iter().take(48).map(|b| format!("{b:02x}")).collect();
                        out.push(format!("type {ctype} len {} {hex}", v.len()));
                    }
                }
            }
            true
        });
        out
    }

    /// (column type, entry flags, first byte) -> count over a table's tagged values.
    #[cfg(test)]
    pub(crate) fn tagged_stats(
        &self,
        table: &Table,
    ) -> std::collections::BTreeMap<(u32, u8, u8), usize> {
        let mut out = std::collections::BTreeMap::new();
        let _ = self.walk(table.fdp, &mut |_, data| {
            if let Some(raw) = Raw::parse(data, &[], self.page_size >= 16384) {
                for (id, flags, v) in &raw.tagged {
                    let ctype = table
                        .columns
                        .iter()
                        .find(|c| c.id == *id)
                        .map_or(0, |c| c.ctype);
                    *out.entry((ctype, *flags, v.first().copied().unwrap_or(255)))
                        .or_default() += 1;
                }
            }
            true
        });
        out
    }
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// A record split into its columns' bytes.
struct Raw {
    /// Fixed and variable columns by id.
    columns: Vec<(u32, Option<Vec<u8>>)>,
    /// Tagged columns: id, flags (the two high bits of the offset), bytes.
    tagged: Vec<(u32, u8, Vec<u8>)>,
    /// Pages of 16 or 32 KiB: every tagged value starts with a flag byte
    /// (bit 1 compressed, 2... see `Raw::value`) and offsets have 15 bits.
    extended: bool,
}

impl Raw {
    /// `rec`: last fixed id, last variable id, offset of the variable-size
    /// array (`u16`), the fixed data, its null bitmap, the array of the
    /// variable columns' end offsets, their data, then the tagged columns.
    fn parse(rec: &[u8], fixed: &[(u32, usize, usize)], extended: bool) -> Option<Raw> {
        let mask: u16 = if extended { 0x7fff } else { 0x3fff };
        let last_fixed = u32::from(*rec.first()?);
        let last_var = u32::from(*rec.get(1)?);
        let var_off = usize::from(le16(rec, 2)?);
        let mut columns = Vec::new();
        let bitmap_len = (last_fixed as usize).div_ceil(8);
        let bitmap = rec.get(var_off.checked_sub(bitmap_len)?..var_off)?;
        for &(id, off, size) in fixed {
            if id > last_fixed {
                continue;
            }
            let null = bitmap.get((id as usize - 1) / 8)? & (1 << ((id - 1) % 8)) != 0;
            let value = (!null)
                .then(|| rec.get(off..off + size).map(<[u8]>::to_vec))
                .flatten();
            columns.push((id, value));
        }
        let nvar = last_var.saturating_sub(127) as usize;
        if nvar > 128 {
            return None;
        }
        let vstart = var_off + 2 * nvar;
        let mut prev = 0usize;
        let mut end_all = 0usize;
        for i in 0..nvar {
            let o = le16(rec, var_off + 2 * i)?;
            let end = usize::from(o & 0x7fff);
            let value = if o & 0x8000 != 0 {
                None
            } else {
                rec.get(vstart + prev..vstart + end).map(<[u8]>::to_vec)
            };
            columns.push((128 + i as u32, value));
            prev = end;
            end_all = end;
        }
        let mut tagged = Vec::new();
        if let Some(t) = rec.get(vstart + end_all..).filter(|t| t.len() >= 4) {
            let first = usize::from(le16(t, 2)? & mask);
            let n = first / 4;
            if n > 4096 {
                return None;
            }
            let entries: Vec<(u32, u16)> = (0..n)
                .map(|i| Some((u32::from(le16(t, 4 * i)?), le16(t, 4 * i + 2)?)))
                .collect::<Option<_>>()?;
            for (i, &(id, off)) in entries.iter().enumerate() {
                let start = usize::from(off & mask);
                let end = entries
                    .get(i + 1)
                    .map_or(t.len(), |&(_, o)| usize::from(o & mask));
                if let Some(v) = t.get(start..end.max(start)) {
                    tagged.push((id, if extended { 0 } else { (off >> 14) as u8 }, v.to_vec()));
                }
            }
        }
        Some(Raw {
            columns,
            tagged,
            extended,
        })
    }

    fn get(&self, id: u32) -> Option<&[u8]> {
        self.columns
            .iter()
            .find(|(c, _)| *c == id)
            .and_then(|(_, v)| v.as_deref())
    }

    fn value(&self, c: &Column, long: &dyn Fn(u32) -> Option<Vec<u8>>) -> Option<Value> {
        let bytes: Vec<u8> = if let Some((_, flags, v)) =
            self.tagged.iter().find(|(id, _, _)| *id == c.id)
        {
            if self.extended || flags & 1 != 0 {
                // A flag byte first: bit 0 plain, bit 1 compressed (7-bit
                // text), bit 2 the id of a long value (its bytes are in
                // the table's long-value tree), bit 3 several values --
                // those come back raw.
                let Some((&f, rest)) = v.split_first() else {
                    return Some(Value::Bytes(v.clone()));
                };
                if f & 0x0e == 0x08 {
                    return Some(multi_values(c, rest).unwrap_or_else(|| Value::Bytes(v.clone())));
                }
                if f & 0x08 != 0 || (!self.extended && f != 1) {
                    return Some(Value::Bytes(v.clone()));
                }
                let body = if f & 0x04 != 0 {
                    match rest
                        .get(..4)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .and_then(|b| long(u32::from_le_bytes(b)))
                    {
                        Some(data) => data,
                        None => return Some(Value::Bytes(v.clone())),
                    }
                } else {
                    rest.to_vec()
                };
                if f & 0x02 != 0 {
                    return match decompress(&body, None) {
                        Some(d) => Some(decode(c, &d)),
                        None => Some(Value::Bytes(v.clone())),
                    };
                }
                body
            } else {
                v.clone()
            }
        } else {
            self.get(c.id)?.to_vec()
        };
        Some(decode(c, &bytes))
    }
}

/// Values in a multi-valued column the most.
const MAX_MULTI: usize = 4096;

/// What follows a multi-value's flag byte: 16-bit offsets (the first, halved,
/// is how many there are; the top bit marks a compressed value), then the
/// values, each ending where the next begins. `None` for offsets that do not
/// add up.
fn multi_values(c: &Column, data: &[u8]) -> Option<Value> {
    let first = usize::from(le16(data, 0)? & 0x7fff);
    let n = first / 2;
    if n == 0 || first % 2 != 0 || n > MAX_MULTI || first > data.len() {
        return None;
    }
    let offsets: Vec<u16> = (0..n).map(|i| le16(data, 2 * i)).collect::<Option<_>>()?;
    let mut list = Vec::with_capacity(n);
    for (i, &o) in offsets.iter().enumerate() {
        let start = usize::from(o & 0x7fff);
        let end = offsets
            .get(i + 1)
            .map_or(data.len(), |&e| usize::from(e & 0x7fff));
        let bytes = data.get(start..end).filter(|_| start >= first)?;
        let bytes = if o & 0x8000 != 0 {
            decompress(bytes, None).unwrap_or_else(|| bytes.to_vec())
        } else {
            bytes.to_vec()
        };
        list.push(decode(c, &bytes));
    }
    Some(Value::List(list))
}

/// A compressed value: its header byte names the scheme in the top five
/// bits -- 1 and 2 the 7-bit text of ESE (ASCII; Unicode, which each 7-bit
/// character stands for in UTF-16), 3 Xpress (LZ77), 7 LZ4. `size`: what the data
/// should come to when known (a long value's header says); `None` for any
/// other scheme or an output that doesn't match it.
fn decompress(data: &[u8], size: Option<usize>) -> Option<Vec<u8>> {
    let (&header, rest) = data.split_first()?;
    match header >> 3 {
        scheme @ (1 | 2) => {
            let mut out = Vec::with_capacity(rest.len() * 8 / 7);
            let (mut acc, mut bits) = (0u32, 0u32);
            for &b in rest {
                acc |= u32::from(b) << bits;
                bits += 8;
                while bits >= 7 {
                    out.push((acc & 0x7f) as u8);
                    acc >>= 7;
                    bits -= 7;
                }
            }
            if scheme == 2 {
                out = out.into_iter().flat_map(|b| [b, 0]).collect();
            }
            // The last byte may have left a character's worth of padding.
            if let Some(n) = size {
                if n <= out.len() {
                    out.truncate(n);
                }
            }
            Some(out)
        }
        3 => {
            // Two bytes of uncompressed size, then the LZ77 stream.
            let declared = usize::from(le16(rest, 0)?);
            let expected = size.unwrap_or(declared);
            let out = xpress(rest.get(2..)?, expected.min(MAX_DECOMPRESSED))?;
            (out.len() == expected).then_some(out)
        }
        7 => {
            // Two bytes of uncompressed size, then an LZ4 block.
            let declared = usize::from(le16(rest, 0)?);
            let expected = size.unwrap_or(declared);
            let out = lz4_block(rest.get(2..)?, expected.min(MAX_DECOMPRESSED))?;
            (out.len() == expected).then_some(out)
        }
        _ => None,
    }
}

/// An LZ4 block: sequences of a token (literal count high, match length low,
/// 15 continued by bytes), the literals, a 16-bit distance and the match,
/// until `size` bytes are out. `None` for data that runs out inside a
/// sequence or a distance before the start.
fn lz4_block(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(size.min(1 << 20));
    let mut pos = 0usize;
    // A length continued by bytes: each 255 adds on, another byte ends it.
    let extend = |pos: &mut usize, mut n: usize| -> Option<usize> {
        if n == 15 {
            loop {
                let b = *data.get(*pos)?;
                *pos += 1;
                n += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    while out.len() < size {
        let token = *data.get(pos)?;
        pos += 1;
        let literals = extend(&mut pos, usize::from(token >> 4))?;
        let end = pos.checked_add(literals)?;
        out.extend_from_slice(data.get(pos..end)?);
        pos = end;
        if out.len() >= size {
            break;
        }
        let distance = usize::from(le16(data, pos)?);
        pos += 2;
        let length = extend(&mut pos, usize::from(token & 15))?.checked_add(4)?;
        if distance == 0 || distance > out.len() {
            return None;
        }
        for _ in 0..length {
            if out.len() >= size {
                break;
            }
            out.push(out[out.len() - distance]);
        }
    }
    out.truncate(size);
    Some(out)
}

/// Plain LZ77 Xpress ([MS-XCA] 2.3-2.4): 32-bit flag words read from their
/// top bit (0: a literal byte, 1: a match -- a 16-bit word of 13 bits of
/// distance and 3 of length, the length continued in a nibble, a byte, 16 or
/// 32 bits), until `size` bytes are out. `None` when the data runs out or a
/// match reaches before the start.
fn xpress(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(size.min(1 << 20));
    let (mut pos, mut flags, mut left, mut nibble) = (0usize, 0u32, 0u32, None::<usize>);
    while out.len() < size {
        if left == 0 {
            flags = u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            left = 32;
        }
        let is_match = flags & 0x8000_0000 != 0;
        flags <<= 1;
        left -= 1;
        if !is_match {
            out.push(*data.get(pos)?);
            pos += 1;
            continue;
        }
        let word = usize::from(le16(data, pos)?);
        pos += 2;
        let offset = (word >> 3) + 1;
        let mut length = word & 7;
        if length == 7 {
            length = match nibble.take() {
                Some(at) => usize::from(data.get(at)? >> 4),
                None => {
                    nibble = Some(pos);
                    pos += 1;
                    usize::from(data.get(pos - 1)? & 0x0f)
                }
            };
            if length == 15 {
                length = usize::from(*data.get(pos)?);
                pos += 1;
                if length == 255 {
                    length = usize::from(le16(data, pos)?);
                    pos += 2;
                    if length == 0 {
                        length = le32(data, pos)? as usize;
                        pos += 4;
                    }
                    length = length.checked_sub(15 + 7)?;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        if offset > out.len() || out.len() + length > size.saturating_add(length.min(1 << 16)) {
            return None;
        }
        for _ in 0..length {
            if out.len() >= size {
                break;
            }
            let byte = out[out.len() - offset];
            out.push(byte);
        }
    }
    Some(out)
}

fn decode(c: &Column, b: &[u8]) -> Value {
    fn arr<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
        b.get(..N)?.try_into().ok()
    }
    let value = match c.ctype {
        1 | 2 => b.first().map(|&x| Value::Int(i64::from(x))),
        3 => arr(b).map(|a| Value::Int(i64::from(i16::from_le_bytes(a)))),
        17 => arr(b).map(|a| Value::Int(i64::from(u16::from_le_bytes(a)))),
        4 => arr(b).map(|a| Value::Int(i64::from(i32::from_le_bytes(a)))),
        14 => arr(b).map(|a| Value::Int(i64::from(u32::from_le_bytes(a)))),
        5 | 15 => arr(b).map(|a| Value::Int(i64::from_le_bytes(a))),
        6 => arr(b).map(|a| Value::Real(f64::from(f32::from_le_bytes(a)))),
        7 | 8 => arr(b).map(|a| Value::Real(f64::from_le_bytes(a))),
        10 | 12 => Some(Value::Text(text(b, c.codepage))),
        _ => None,
    };
    value.unwrap_or_else(|| Value::Bytes(b.to_vec()))
}

/// UTF-16 for code page 1200, UTF-8 for 65001, otherwise one byte a character.
fn text(b: &[u8], codepage: u32) -> String {
    let t = match codepage {
        // Windows Update keeps UTF-8 XML and JSON in columns declared Unicode.
        1200 if [&b"<?"[..], b"{\"", b"[\""]
            .iter()
            .any(|p| b.starts_with(p)) =>
        {
            String::from_utf8_lossy(b).into_owned()
        }
        1200 => {
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        65001 => String::from_utf8_lossy(b).into_owned(),
        _ => latin1(b),
    };
    t.trim_end_matches('\0').to_string()
}

#[cfg(test)]
pub(crate) mod fixture;
mod log;
mod redo;
pub use redo::ReplaySummary;
#[cfg(test)]
mod redo_tests;
#[cfg(test)]
mod tests;
