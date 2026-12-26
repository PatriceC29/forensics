//! Deleted records of a database, read from what SQLite leaves behind: a
//! deleted row's cell is not erased, its bytes join the page's **free
//! blocks** (the first four bytes become the block's own link and size) or the
//! gap of **unallocated space**; a page emptied by deletions goes to the
//! **free list** with its cells untouched. Each is searched for byte runs that
//! parse as a table cell -- payload size, rowid, a record header whose serial
//! types add up to exactly the payload -- a test strict enough that chance
//! does not pass it.
//!
//! In a free block the first four bytes of its first cell are gone: that
//! cell's payload size, rowid, and often the header's length and first serial
//! type. The rest of the header is read from where it survives and what is
//! missing is rebuilt -- the header's length from the types, the first type
//! tried over the usual ones -- and kept only when the record then ends where
//! the block does (or where an intact cell follows). Its rowid is unknown.
//!
//! Nothing here is certain: a recovered row is evidence of what was once in
//! the file, not of what it said at any given time. `secure_delete` zeroes
//! the cells and leaves nothing to find.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use super::{be16, varint, Database, Object, Value};

/// How far a recovered row can be believed -- by how it was found, not by a score:
/// `High`: a cell whole -- its size, rowid and record agree to the byte -- in a free
/// block, unallocated space, with at least two columns and twelve bytes (a shorter
/// run could be chance); `Medium`: a cell whole in a free page whose table was
/// chosen by the columns, a short one, or a free block's first cell rebuilt from the
/// header that survived (its rowid is lost); `Low`: a free block's first cell
/// whose first column's type was **guessed** (the record fits the block, nothing
/// more).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

/// A recovered row.
#[derive(Debug, Clone)]
pub struct Recovered {
    pub page: u32,
    /// Where its cell (or what is left of it) starts in the page.
    pub offset: usize,
    /// `None` when the cell's start was overwritten.
    pub rowid: Option<i64>,
    pub values: Vec<Value>,
    /// `unallocated`, `freeblock`, `free page`.
    pub origin: &'static str,
    pub confidence: Confidence,
}

/// The longest text or blob tried as a lost first column.
const MAX_FIRST_LEN: u64 = 300;
/// Cells carved from one page at most.
const MAX_PER_PAGE: usize = 5_000;
/// Rows recovered at most from a database.
const MAX_RECOVERED: usize = 2_000_000;

/// Whether decoded values look like data and not like a misaligned read: text
/// that is valid and has no control characters (but tabs and line ends).
fn plausible(values: &[Value]) -> bool {
    values.iter().all(|v| match v {
        Value::Text(t) => t
            .chars()
            .all(|c| c != '\u{FFFD}' && (!c.is_control() || matches!(c, '\t' | '\n' | '\r'))),
        Value::Real(r) => r.is_finite(),
        _ => true,
    })
}

/// A hash of a row's values, to tell a stale copy of a live row from a row
/// that is gone.
fn row_key(values: &[Value]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for v in values {
        match v {
            Value::Null => 0u8.hash(&mut h),
            Value::Int(i) => (1u8, i).hash(&mut h),
            Value::Real(r) => (2u8, r.to_bits()).hash(&mut h),
            Value::Text(t) => (3u8, t).hash(&mut h),
            Value::Blob(b) => (4u8, b).hash(&mut h),
        }
    }
    h.finish()
}

/// Whether the table's first column has TEXT affinity (declared with CHAR, CLOB
/// or TEXT, and not INT), the one a lost first value is then a text, a blob or
/// NULL, never a number.
pub(super) fn first_is_text(table: &Object) -> bool {
    super::column_definitions(&table.sql)
        .first()
        .is_some_and(|(_, ty)| {
            let t = ty.to_ascii_uppercase();
            !t.contains("INT") && (t.contains("CHAR") || t.contains("CLOB") || t.contains("TEXT"))
        })
}

/// A row with something in it: zeroed free space parses as a cell of NULLs and
/// zeros, which says nothing.
fn meaningful(values: &[Value]) -> bool {
    values.iter().any(|v| match v {
        Value::Null => false,
        Value::Int(i) => *i != 0,
        Value::Real(r) => *r != 0.0,
        Value::Text(t) => t.chars().any(|c| c != '\0'),
        Value::Blob(b) => b.iter().any(|&x| x != 0),
    })
}

/// Whether a row can have been stored in `table`: a column of TEXT affinity
/// (declared with CHAR, CLOB or TEXT) never holds a number, SQLite having
/// turned it into text.
fn fits_schema(table: &Object, values: &[Value]) -> bool {
    let defs = super::column_definitions(&table.sql);
    defs.iter().zip(values).all(|((_, ty), v)| {
        let t = ty.to_ascii_uppercase();
        let text =
            !t.contains("INT") && (t.contains("CHAR") || t.contains("CLOB") || t.contains("TEXT"));
        !(text && matches!(v, Value::Int(_) | Value::Real(_)))
    })
}

/// A leaf page of old schema rows (`sqlite_master`'s: kind, name, table, root
/// page, SQL): theirs, not any table's.
fn looks_like_schema(rows: &[(i64, Vec<Value>)]) -> bool {
    let schema = |v: &[Value]| {
        matches!(v.first(), Some(Value::Text(k)) if matches!(k.as_str(), "table" | "index" | "view" | "trigger"))
            && matches!(v.get(3), Some(Value::Int(_)))
            && matches!(v.get(4), Some(Value::Text(s)) if s.starts_with("CREATE"))
            || matches!(v.get(4), Some(Value::Null))
    };
    !rows.is_empty() && rows.iter().all(|(_, v)| v.len() == 5 && schema(v))
}

/// Appends the varint of `v`.
fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.extend_from_slice(&[(v >> 7) as u8 | 0x80, (v & 0x7F) as u8]);
    } else {
        // Larger values are not needed here: a header's types are small.
        let mut bytes = Vec::new();
        let mut x = v;
        while x > 0 && bytes.len() < 8 {
            bytes.push((x & 0x7F) as u8);
            x >>= 7;
        }
        for (i, b) in bytes.iter().enumerate().rev() {
            out.push(if i > 0 { b | 0x80 } else { *b });
        }
    }
}

/// The bytes a serial type takes in the record's body; `None` for a type that
/// does not exist.
fn body_len(t: u64) -> Option<usize> {
    Some(match t {
        0 | 8 | 9 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => return None,
        n if n % 2 == 0 => ((n - 12) / 2) as usize,
        n => ((n - 13) / 2) as usize,
    })
}

impl Database {
    /// `(interior, leaf)` pages of the table B-tree at `root`.
    pub(super) fn tree_pages(&self, root: u32) -> (Vec<u32>, Vec<u32>) {
        let (mut interior, mut leaves) = (Vec::new(), Vec::new());
        let mut stack = vec![root];
        let mut seen: HashSet<u32> = HashSet::new();
        while let Some(n) = stack.pop() {
            if !seen.insert(n) || seen.len() > self.pages as usize + 8 {
                continue;
            }
            let Ok(page) = self.page(n) else { continue };
            let base = if n == 1 { 100 } else { 0 };
            match page.get(base).copied() {
                Some(0x05) => {
                    interior.push(n);
                    let cells = be16(&page, base + 3).unwrap_or(0) as usize;
                    for i in 0..cells {
                        if let Some(c) = be16(&page, base + 12 + i * 2) {
                            if let Some(child) = super::be32(&page, c as usize) {
                                stack.push(child);
                            }
                        }
                    }
                    if let Some(right) = super::be32(&page, base + 8) {
                        stack.push(right);
                    }
                }
                Some(0x0D) => leaves.push(n),
                // An index tree (0x02, 0x0A) or anything else: its pages are
                // in use, not free.
                Some(0x02) => {
                    interior.push(n);
                    let cells = be16(&page, base + 3).unwrap_or(0) as usize;
                    for i in 0..cells {
                        if let Some(c) = be16(&page, base + 12 + i * 2) {
                            if let Some(child) = super::be32(&page, c as usize) {
                                stack.push(child);
                            }
                        }
                    }
                    if let Some(right) = super::be32(&page, base + 8) {
                        stack.push(right);
                    }
                }
                Some(0x0A) => leaves.push(n),
                _ => {}
            }
        }
        (interior, leaves)
    }

    /// The pages in some B-tree (tables and indexes alike).
    fn in_use(&self) -> HashSet<u32> {
        let mut used = HashSet::new();
        used.insert(1);
        for o in self.objects().unwrap_or_default() {
            if o.root > 0 && (o.kind == "table" || o.kind == "index") {
                let (interior, leaves) = self.tree_pages(o.root);
                used.extend(interior);
                used.extend(leaves);
            }
        }
        used
    }

    /// A table leaf cell parsed at `at`, strictly: `(rowid, values, size of the
    /// cell)`. `max_cols`: the table's columns (a table that gained columns
    /// has older rows with fewer, never more).
    pub(super) fn intact_cell(
        &self,
        page: &[u8],
        at: usize,
        max_cols: usize,
    ) -> Option<(i64, Vec<Value>, usize)> {
        let (size, a) = varint(page, at)?;
        let size = usize::try_from(size).ok()?;
        if size < 2 || size > self.usable.saturating_sub(35) {
            return None;
        }
        let (rowid, b) = varint(page, at + a)?;
        if rowid > (1 << 48) {
            return None;
        }
        let start = at + a + b;
        let payload = page.get(start..start.checked_add(size)?)?;
        let (hl, mut p) = varint(payload, 0)?;
        let hl = usize::try_from(hl).ok()?;
        if hl < 1 || hl > size || hl > 2 + 9 * max_cols.max(1) {
            return None;
        }
        let mut total = hl;
        let mut cols = 0usize;
        while p < hl {
            let (t, n) = varint(payload, p)?;
            total = total.checked_add(body_len(t)?)?;
            p += n;
            cols += 1;
            if cols > max_cols {
                return None;
            }
        }
        if p != hl || total != size || cols == 0 {
            return None;
        }
        let values = self.record(payload).ok()?;
        Some((rowid as i64, values, a + b + size))
    }

    /// The cells of a leaf page that are gone, in its free blocks and its
    /// unallocated space.
    pub(super) fn carve_page(
        &self,
        n: u32,
        ncols: usize,
        text_first: bool,
        origin_page: bool,
    ) -> Vec<Recovered> {
        let Ok(page) = self.page(n) else {
            return Vec::new();
        };
        self.carve_image(&page, n, ncols, text_first, origin_page)
    }

    /// [`carve_page`](Self::carve_page) of an image of page `n` taken from elsewhere (a
    /// frame of a write-ahead log, a page of a journal).
    pub(super) fn carve_image(
        &self,
        page: &[u8],
        n: u32,
        ncols: usize,
        text_first: bool,
        origin_page: bool,
    ) -> Vec<Recovered> {
        let base = if n == 1 { 100 } else { 0 };
        if page.get(base) != Some(&0x0D) {
            return Vec::new();
        }
        let cells = be16(page, base + 3).unwrap_or(0) as usize;
        let content = match be16(page, base + 5) {
            Some(0) => 65536,
            Some(v) => v as usize,
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        // The free blocks: a chain of (next, size) in the page.
        let mut regions: Vec<(usize, usize, &'static str)> = Vec::new();
        let mut at = be16(page, base + 1).unwrap_or(0) as usize;
        let mut hops = 0;
        while at >= 4 && at + 4 <= self.usable && hops < 4096 {
            hops += 1;
            let size = be16(page, at + 2).unwrap_or(0) as usize;
            if size < 4 || at + size > self.usable {
                break;
            }
            regions.push((at, at + size, "freeblock"));
            let next = be16(page, at).unwrap_or(0) as usize;
            if next != 0 && next <= at {
                break;
            }
            at = next;
        }
        // The unallocated gap between the pointer array and the content.
        let gap_start = base + 8 + cells * 2;
        if content > gap_start && content <= self.usable {
            regions.push((gap_start, content, "unallocated"));
        }
        // On a page that fell off every tree, the cells themselves are free.
        if origin_page {
            regions.push((content.min(self.usable), self.usable, "free page"));
        }
        for (start, end, origin) in regions {
            let mut p = start;
            let first_block = origin == "freeblock";
            // A free block's first cell lost its first four bytes.
            if first_block {
                if let Some((rec, used, guessed)) =
                    self.damaged_cell(page, start, end, ncols, text_first)
                {
                    out.push(Recovered {
                        page: n,
                        offset: start,
                        rowid: None,
                        values: rec,
                        origin,
                        confidence: if guessed {
                            Confidence::Low
                        } else {
                            Confidence::Medium
                        },
                    });
                    p = start + used;
                } else {
                    p = start + 4;
                }
            }
            while p + 4 <= end && out.len() < MAX_PER_PAGE {
                if let Some((rowid, values, used)) = self.intact_cell(page, p, ncols) {
                    if p + used <= end {
                        out.push(Recovered {
                            page: n,
                            offset: p,
                            rowid: Some(rowid),
                            confidence: if used >= 12 && values.len() >= 2 {
                                Confidence::High
                            } else {
                                Confidence::Medium
                            },
                            values,
                            origin,
                        });
                        p += used;
                        continue;
                    }
                }
                p += 1;
            }
        }
        out
    }

    /// The first cell of the free block `start..end`, whose four first bytes
    /// are the block's link: `(values, bytes it takes in the block)`.
    pub(super) fn damaged_cell(
        &self,
        page: &[u8],
        start: usize,
        end: usize,
        ncols: usize,
        text_first: bool,
    ) -> Option<(Vec<Value>, usize, bool)> {
        if ncols == 0 || ncols > 64 {
            return None;
        }
        // Where the header's length byte was, in the cell: after a payload size
        // (1-2 bytes) and a rowid (1-3).
        // Hypotheses with nothing to guess first.
        for hl_at in [4usize, 3, 5, 6, 2] {
            // The serial types start at `hl_at + 1`; those under byte 4 are lost.
            let lost = 4usize.saturating_sub(hl_at + 1);
            if lost > 1 {
                continue;
            }
            let mut types: Vec<u64> = Vec::new();
            let mut p = start + (hl_at + 1).max(4);
            // Types after the lost one.
            while types.len() + lost < ncols {
                let Some((t, n)) = varint(page, p) else { break };
                types.push(t);
                p += n;
            }
            if types.len() + lost != ncols {
                continue;
            }
            let candidates: Vec<Option<u64>> = if lost == 1 {
                // The first column: the usual serial types, then a text or a blob
                // of each length (a text key -- an identifier, a name -- is the
                // first column of many tables); those are accepted only when the
                // record then ends exactly where the block does, which leaves one.
                // A column of TEXT affinity never holds a number (SQLite turned it
                // into text): only NULL, a text or a blob are tried for it.
                let numbers: &[u64] = if text_first {
                    &[0]
                } else {
                    &[0, 1, 2, 3, 4, 5, 6, 8, 9, 7]
                };
                numbers
                    .iter()
                    .copied()
                    .chain((0..=MAX_FIRST_LEN).flat_map(|n| [13 + 2 * n, 12 + 2 * n]))
                    .map(Some)
                    .collect()
            } else {
                vec![None]
            };
            for first in candidates {
                let sized = first.is_some_and(|t| t >= 12);
                let mut all: Vec<u64> = first.into_iter().collect();
                all.extend(&types);
                let mut header = Vec::new();
                for &t in &all {
                    put_varint(&mut header, t);
                }
                let hl = header.len() + 1;
                let mut payload = Vec::new();
                put_varint(&mut payload, hl as u64);
                payload.extend(&header);
                // Sizes from damaged bytes (a serial type of 2^64): summed
                // checked, never wrapped (or a panic).
                let body = all
                    .iter()
                    .try_fold(0usize, |sum, &t| sum.checked_add(body_len(t)?));
                let Some(body) = body else {
                    continue;
                };
                // Where the header, then the body, end in the page.
                let header_end = start + hl_at + hl;
                let Some(body_end) = header_end.checked_add(body) else {
                    continue;
                };
                // For a header of survivors only, the cell begins at the header.
                if body_end > end || body_end > self.usable {
                    continue;
                }
                // The record must end where the block does, or an intact cell
                // must follow.
                let ends_here = body_end == end;
                let follows =
                    !ends_here && !sized && self.intact_cell(page, body_end, ncols).is_some();
                if !(ends_here || follows) {
                    continue;
                }
                let Some(slice) = page.get(header_end..body_end) else {
                    continue;
                };
                payload.extend_from_slice(slice);
                if let Ok(values) = self.record(&payload) {
                    if plausible(&values) {
                        // `lost == 1`: the first column's type was guessed.
                        return Some((values, body_end - start, lost == 1));
                    }
                }
            }
        }
        None
    }

    /// What the write-ahead log held of `table` **before** its newest frames: the rows of each earlier
    /// copy of a leaf page of the table (whole cells, `origin` `log history`) and what is left of
    /// deleted ones in them (`log history, deleted`). A row that was later deleted, or rewritten, is
    /// found there; the caller keeps what the table does not hold now.
    pub fn recover_history(
        &self,
        table: &Object,
    ) -> Result<Vec<Recovered>, crate::error::ForensicsError> {
        let Some(wal) = &self.wal else {
            return Ok(Vec::new());
        };
        if table.root == 0 {
            return Ok(Vec::new());
        }
        let ncols = super::table_columns(&table.sql).len();
        let text_first = first_is_text(table);
        let (_, leaves) = self.tree_pages(table.root);
        let leaves: HashSet<u32> = leaves.into_iter().collect();
        let ps = self.page_size as u64;
        let mut out = Vec::new();
        for (n, off) in &wal.history {
            // The newest copy is what the database shows: not history.
            if !leaves.contains(n) || wal.frames.get(n) == Some(off) {
                continue;
            }
            let Ok(image) = wal.src.read_range(*off..*off + ps) else {
                continue;
            };
            if image.len() != self.page_size {
                continue;
            }
            for (rowid, values) in self.leaf_cells(&image, *n).rows {
                out.push(Recovered {
                    page: *n,
                    offset: 0,
                    rowid: Some(rowid),
                    values,
                    origin: "log history",
                    confidence: Confidence::High,
                });
            }
            for mut gone in self.carve_image(&image, *n, ncols, text_first, false) {
                gone.origin = "log history, deleted";
                out.push(gone);
            }
            if out.len() > MAX_RECOVERED {
                return Err(crate::error::ForensicsError::FileSystem(
                    "SQLite : too many rows in the log's history".into(),
                ));
            }
        }
        Ok(out)
    }

    /// The rows of `table` that are gone: in the free blocks and unallocated
    /// space of its pages, and in free pages whose cells fit its columns
    /// better than any other table's. Sorted by page, then offset.
    pub fn recover(&self, table: &Object) -> Result<Vec<Recovered>, crate::error::ForensicsError> {
        use crate::error::ForensicsError;
        if table.root == 0 {
            return Ok(Vec::new());
        }
        let ncols = super::table_columns(&table.sql).len();
        let text_first = first_is_text(table);
        let mut out = Vec::new();
        let (_, leaves) = self.tree_pages(table.root);
        for n in leaves {
            out.extend(self.carve_page(n, ncols, text_first, false));
            if out.len() > MAX_RECOVERED {
                return Err(ForensicsError::FileSystem(
                    "SQLite : too many recovered rows".into(),
                ));
            }
        }
        // Pages in no tree that look like table leaves, to the table they fit.
        let used = self.in_use();
        let tables: Vec<(Object, usize)> = self
            .objects()?
            .into_iter()
            .filter(|o| o.kind == "table" && o.root > 0 && !o.name.starts_with("sqlite_"))
            .map(|o| {
                let c = super::table_columns(&o.sql).len();
                (o, c)
            })
            .collect();
        for n in 2..=self.pages {
            if used.contains(&n) {
                continue;
            }
            let Ok(page) = self.page(n) else { continue };
            if page.first() != Some(&0x0D) {
                continue;
            }
            // The widest table cells fit its columns exactly; the owner is the
            // table whose column count every intact cell of the page fits and
            // that is the only one with that count.
            let cells = be16(&page, 3).unwrap_or(0) as usize;
            let widths: Vec<usize> = (0..cells)
                .filter_map(|i| be16(&page, 8 + i * 2))
                .filter_map(|c| self.intact_cell(&page, c as usize, 4096))
                .map(|(_, v, _)| v.len())
                .collect();
            let Some(&width) = widths.iter().max() else {
                // A page whose every cell was deleted: no cell survives in the
                // pointer array, its cells are free blocks. It goes to the
                // only table whose columns they fit.
                let fits: Vec<&Object> = tables
                    .iter()
                    .filter(|(o, c)| !self.carve_page(n, *c, first_is_text(o), false).is_empty())
                    .map(|(o, _)| o)
                    .collect();
                if let [only] = fits.as_slice() {
                    if only.root == table.root {
                        out.extend(
                            self.carve_page(n, ncols, text_first, false)
                                .into_iter()
                                .map(|mut r| {
                                    r.origin = "free page";
                                    r
                                }),
                        );
                    }
                }
                continue;
            };
            let owners: Vec<&(Object, usize)> =
                tables.iter().filter(|(_, c)| *c == width).collect();
            if owners.len() != 1 || owners[0].0.root != table.root {
                continue;
            }
            let intact: Vec<(i64, Vec<Value>)> = (0..cells)
                .filter_map(|i| be16(&page, 8 + i * 2))
                .filter_map(|c| self.intact_cell(&page, c as usize, 4096))
                .map(|(r, v, _)| (r, v))
                .collect();
            if looks_like_schema(&intact) || !intact.iter().all(|(_, v)| fits_schema(table, v)) {
                continue;
            }
            for i in 0..cells {
                let Some(c) = be16(&page, 8 + i * 2) else {
                    continue;
                };
                if let Some((rowid, values, _)) = self.intact_cell(&page, c as usize, ncols) {
                    out.push(Recovered {
                        page: n,
                        offset: c as usize,
                        rowid: Some(rowid),
                        values,
                        origin: "free page",
                        // The table of the page was chosen by its columns.
                        confidence: Confidence::Medium,
                    });
                }
            }
            out.extend(self.carve_page(n, ncols, text_first, false));
        }
        out.sort_by_key(|r| (r.page, r.offset));
        out.dedup_by(|a, b| a.page == b.page && a.offset == b.offset);
        out.retain(|r| meaningful(&r.values) && fits_schema(table, &r.values));
        // A page rebalanced or defragmented leaves stale copies of rows that
        // are still there: not deleted rows. A copy is told by its rowid and
        // its values (the rowid alias column is NULL in a record: two rows of
        // the same text are two rows); one whose rowid was lost, by its values.
        if !out.is_empty() {
            let mut live: HashSet<(Option<i64>, u64)> = HashSet::new();
            let mut seen = 0usize;
            let _ = self.scan(table.root, &mut |rowid, values| {
                let key = row_key(&values);
                live.insert((None, key));
                if rowid.is_some() {
                    live.insert((rowid, key));
                }
                seen += 1;
                seen < MAX_RECOVERED
            });
            out.retain(|r| !live.contains(&(r.rowid, row_key(&r.values))));
        }
        Ok(out)
    }
}
