//! A read-only SQLite reader written here, from the published file format
//! (https://sqlite.org/fileformat2.html): what the artefact readers of
//! databases (Windows Search's `Windows.db`, browsers, messaging apps...)
//! stand on. Never the C library on evidence: opening a database with it
//! can replay or checkpoint its journal -- a write to the evidence -- and it
//! can't be bounded the way this is.
//!
//! Everything comes through a [`DataSource`] (the database, and optionally
//! its `-wal`): pages are read on demand and cached, B-trees are walked
//! with a depth cap and each page once (a looping or crafted tree ends, it
//! doesn't hang), a damaged page or row is left out of its table and said
//! (`job::left_out`), never a panic. The
//! **write-ahead log** is applied: the newest committed frame of each page
//! wins (salts and the checksum chain verified, frames after the last
//! commit ignored), which is what the database looked like when it was
//! seized -- often newer than the main file.
//!
//! Tables of both kinds are read: ordinary (rowid) tables, and `WITHOUT
//! ROWID` ones, which are stored as an index B-tree whose entries are the
//! whole rows. Deleted records and free pages are carved by [`carve`].

pub mod carve;
pub mod cipher;
mod pages;
pub use pages::{LeafCells, PageKind};
pub(crate) mod rows;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// B-tree depth at most.
const MAX_DEPTH: usize = 64;
/// Pages kept in memory at most.
const CACHE_PAGES: usize = 4096;
/// A record's declared size at most (a bigger one is damage, not data).
const MAX_RECORD: usize = 256 << 20;
/// Columns in a record at most.
const MAX_COLUMNS: usize = 4096;

fn err(m: impl AsRef<str>) -> ForensicsError {
    ForensicsError::FileSystem(format!("SQLite : {}", m.as_ref()))
}

/// `sql` without its `-- …` and `/* … */` comments (outside quotes): a comment's
/// commas and parentheses are not the definition's (Signal documents its columns
/// inside the `CREATE TABLE`).
fn strip_sql_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('-', Some('-')) => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for n in chars.by_ref() {
                    if last == '*' && n == '/' {
                        break;
                    }
                    last = n;
                }
                out.push(' ');
            }
            ('\'' | '"' | '`', _) => {
                quote = Some(c);
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Column names of a `CREATE TABLE`, in order.
pub fn table_columns(sql: &str) -> Vec<String> {
    column_definitions(sql)
        .into_iter()
        .map(|(n, _)| n)
        .collect()
}

/// `(name, declared type words)` of each column of a `CREATE TABLE`.
pub(crate) fn column_definitions(sql: &str) -> Vec<(String, String)> {
    let sql = &strip_sql_comments(sql);
    // The column list: from the first parenthesis to the one closing it, its
    // parts split at the commas of its own level -- never inside a quoted
    // string or name (`DEFAULT ','`, `"a,b"`, `[x)]`).
    let (mut open, mut close) = (None, None);
    let (mut depth, mut start) = (0i32, 0usize);
    let mut quote: Option<char> = None;
    let mut parts = Vec::new();
    for (i, c) in sql.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '[' => quote = Some(']'),
            '(' => {
                depth += 1;
                if open.is_none() {
                    open = Some(i);
                    start = i + 1;
                }
            }
            ')' if open.is_some() => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            ',' if depth == 1 => {
                parts.push(&sql[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return Vec::new();
    };
    parts.push(&sql[start..close]);
    let defs: Vec<(String, String)> = parts
        .iter()
        .filter_map(|p| {
            let first = p.split_whitespace().next()?;
            // `UNIQUE([Id])` and `PRIMARY KEY (a, b)` are constraints, whether or
            // not a space separates the keyword from its parenthesis.
            let upper = first
                .split('(')
                .next()
                .unwrap_or(first)
                .to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "PRIMARY" | "UNIQUE" | "CONSTRAINT" | "FOREIGN" | "CHECK"
            ) {
                return None;
            }
            // A virtual generated column is computed on read, never stored: it
            // has no place in the records (a STORED one has).
            let upper_def = p.to_ascii_uppercase();
            let generated = upper_def.contains(" GENERATED ")
                || upper_def
                    .split_whitespace()
                    .any(|w| w == "AS" || w.starts_with("AS("));
            if generated
                && !upper_def
                    .split_whitespace()
                    .any(|w| w.trim_end_matches(',') == "STORED")
            {
                return None;
            }
            // The type is what follows the name up to a constraint keyword.
            let mut ty = String::new();
            for w in p.split_whitespace().skip(1) {
                if matches!(
                    w.to_ascii_uppercase().as_str(),
                    "PRIMARY"
                        | "NOT"
                        | "NULL"
                        | "UNIQUE"
                        | "CHECK"
                        | "DEFAULT"
                        | "COLLATE"
                        | "REFERENCES"
                        | "CONSTRAINT"
                        | "GENERATED"
                        | "AS"
                ) {
                    break;
                }
                ty.push_str(w);
                ty.push(' ');
            }
            Some((
                first.trim_matches(['"', '`', '[', ']', '\'']).to_string(),
                ty.trim().to_string(),
            ))
        })
        .collect();
    // A `WITHOUT ROWID` table's record is its primary key's columns first (in
    // the key's order), then the others in the table's order.
    let tail = sql[close + 1..].to_ascii_uppercase();
    if !(tail.contains("WITHOUT") && tail.contains("ROWID")) {
        return defs;
    }
    let unquote = |w: &str| w.trim_matches(['"', '`', '[', ']', '\'']).to_string();
    let mut key: Vec<String> = Vec::new();
    for p in &parts {
        let upper = p.to_ascii_uppercase();
        let Some(at) = upper.find("PRIMARY") else {
            continue;
        };
        let first = upper.split_whitespace().next().unwrap_or_default();
        if first.starts_with("PRIMARY") || first.starts_with("CONSTRAINT") {
            // `PRIMARY KEY (a, b DESC)`.
            if let (Some(o), Some(c)) = (p[at..].find('('), p[at..].rfind(')')) {
                key = p[at + o + 1..at + c]
                    .split(',')
                    .filter_map(|c| c.split_whitespace().next().map(unquote))
                    .collect();
            }
        } else if let Some(name) = p.split_whitespace().next() {
            key = vec![unquote(name)]; // `id TEXT PRIMARY KEY`.
        }
    }
    let mut ordered: Vec<(String, String)> = Vec::with_capacity(defs.len());
    for k in &key {
        if let Some(d) = defs.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
            if !ordered.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
                ordered.push(d.clone());
            }
        }
    }
    for d in defs {
        if !ordered.iter().any(|(n, _)| n.eq_ignore_ascii_case(&d.0)) {
            ordered.push(d);
        }
    }
    ordered
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// A number as a float: SQLite stores a REAL with no fractional part as
    /// an integer (the column's affinity turns it back when read).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Real(r) => Some(*r),
            Value::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_blob(&self) -> Option<&[u8]> {
        match self {
            Value::Blob(b) => Some(b),
            _ => None,
        }
    }
}

/// One object of `sqlite_master`.
#[derive(Debug, Clone)]
pub struct Object {
    /// `table`, `index`, `view` or `trigger`.
    pub kind: String,
    pub name: String,
    pub table: String,
    /// The root B-tree page (0 for a view or trigger).
    pub root: u32,
    pub sql: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// Frames of a log kept for its history.
const MAX_HISTORY_FRAMES: usize = 1 << 20;

struct Wal {
    src: Arc<dyn DataSource>,
    /// Page number -> offset of its newest committed copy in the log.
    frames: HashMap<u32, u64>,
    /// Every frame the log's chain accepts, in order: `(page number, offset)` -- the earlier copies of
    /// a page too, which the pages the database has now no longer show.
    history: Vec<(u32, u64)>,
    /// Database size in pages after the last commit.
    pages: u32,
}

/// A walk through one B-tree: the pages it went through, and what it lost.
#[derive(Default)]
struct Walk {
    seen: HashSet<u32>,
    lost: usize,
    first: Option<ForensicsError>,
}

impl Walk {
    fn lose(&mut self, e: ForensicsError) {
        self.lost += 1;
        self.first.get_or_insert(e);
    }
}

pub struct Database {
    src: Arc<dyn DataSource>,
    wal: Option<Wal>,
    page_size: usize,
    /// Page size minus the reserved bytes at each page's end.
    usable: usize,
    pages: u32,
    encoding: Encoding,
    /// A TEXT cell that is not valid UTF-8 is read as a blob ([`Database::raw_text`]).
    raw_text: bool,
    cache: Mutex<HashMap<u32, Arc<Vec<u8>>>>,
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

/// A variable-length integer at `at`: `(value, bytes used)`.
fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..8 {
        let byte = *b.get(at + i)?;
        v = (v << 7) | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    // The ninth byte contributes all eight bits.
    let byte = *b.get(at + 8)?;
    Some(((v << 8) | u64::from(byte), 9))
}

/// The WAL checksum of `data` (a multiple of 8 bytes) continuing `s`.
pub(crate) fn wal_checksum(data: &[u8], mut s0: u32, mut s1: u32, big_endian: bool) -> (u32, u32) {
    for w in data.chunks_exact(8) {
        let (a, b) = if big_endian {
            (
                u32::from_be_bytes([w[0], w[1], w[2], w[3]]),
                u32::from_be_bytes([w[4], w[5], w[6], w[7]]),
            )
        } else {
            (
                u32::from_le_bytes([w[0], w[1], w[2], w[3]]),
                u32::from_le_bytes([w[4], w[5], w[6], w[7]]),
            )
        };
        s0 = s0.wrapping_add(a).wrapping_add(s1);
        s1 = s1.wrapping_add(b).wrapping_add(s0);
    }
    (s0, s1)
}

impl Wal {
    fn open(src: Arc<dyn DataSource>, page_size: usize) -> Option<Wal> {
        let head = src.read_range(0..32).ok()?;
        let magic = be32(&head, 0)?;
        if magic != 0x377f_0682 && magic != 0x377f_0683 {
            return None;
        }
        let big = magic == 0x377f_0683;
        if be32(&head, 8)? as usize != page_size {
            return None;
        }
        let (salt1, salt2) = (be32(&head, 16)?, be32(&head, 20)?);
        let (mut s0, mut s1) = wal_checksum(&head[..24], 0, 0, big);
        if (s0, s1) != (be32(&head, 24)?, be32(&head, 28)?) {
            return None;
        }
        let frame = 24 + page_size as u64;
        let len = src.len();
        let mut committed: HashMap<u32, u64> = HashMap::new();
        let mut history: Vec<(u32, u64)> = Vec::new();
        let mut pending: Vec<(u32, u64)> = Vec::new();
        let mut pages = 0u32;
        let mut at = 32u64;
        while at + frame <= len {
            let Ok(buf) = src.read_range(at..at + frame) else {
                break;
            };
            let (Some(pgno), Some(db_size), Some(f1), Some(f2)) =
                (be32(&buf, 0), be32(&buf, 4), be32(&buf, 8), be32(&buf, 12))
            else {
                break;
            };
            if (f1, f2) != (salt1, salt2) || pgno == 0 {
                break;
            }
            let (c0, c1) = wal_checksum(&buf[..8], s0, s1, big);
            let (c0, c1) = wal_checksum(&buf[24..], c0, c1, big);
            if (Some(c0), Some(c1)) != (be32(&buf, 16), be32(&buf, 20)) {
                break;
            }
            (s0, s1) = (c0, c1);
            pending.push((pgno, at + 24));
            // A commit frame carries the database's size after it. Only what
            // a commit closes is history: frames after the last one are a
            // transaction never committed, not older states of the base.
            if db_size != 0 {
                for (p, off) in pending.drain(..) {
                    committed.insert(p, off);
                    if history.len() < MAX_HISTORY_FRAMES {
                        history.push((p, off));
                    }
                }
                pages = db_size;
            }
            at += frame;
        }
        Some(Wal {
            src,
            frames: committed,
            history,
            pages,
        })
    }
}

impl Database {
    /// The database in `src`, with its write-ahead log `wal` when there is one.
    pub fn open(
        src: Arc<dyn DataSource>,
        wal: Option<Arc<dyn DataSource>>,
    ) -> Result<Database, ForensicsError> {
        let head = src.read_range(0..100).map_err(|e| err(e.to_string()))?;
        if head.get(..16) != Some(b"SQLite format 3\0") {
            return Err(err("not a database"));
        }
        // `read_range` stops at the end of the file: a header cut short is not one.
        if head.len() < 100 {
            return Err(err("short header"));
        }
        let raw_page = be16(&head, 16).ok_or_else(|| err("short header"))? as usize;
        let page_size = if raw_page == 1 { 65536 } else { raw_page };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(err("invalid page size"));
        }
        let reserved = head[20] as usize;
        let encoding = match be32(&head, 56) {
            Some(2) => Encoding::Utf16Le,
            Some(3) => Encoding::Utf16Be,
            _ => Encoding::Utf8,
        };
        // The header's page count is only valid when the change counter
        // agrees with the "valid for" field; else the file's length says.
        let header_pages = be32(&head, 28).unwrap_or(0);
        let from_len = (src.len() / page_size as u64) as u32;
        let mut pages = if header_pages != 0 && be32(&head, 24) == be32(&head, 92) {
            header_pages
        } else {
            from_len
        };
        let wal = wal.and_then(|w| Wal::open(w, page_size));
        if let Some(w) = &wal {
            if w.pages != 0 {
                pages = w.pages;
            }
        }
        Ok(Database {
            src,
            wal,
            page_size,
            usable: page_size.saturating_sub(reserved),
            pages,
            encoding,
            raw_text: false,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn page_count(&self) -> u32 {
        self.pages
    }

    /// Whether a write-ahead log was found and applied.
    pub fn has_wal(&self) -> bool {
        self.wal.is_some()
    }

    fn page(&self, n: u32) -> Result<Arc<Vec<u8>>, ForensicsError> {
        if n == 0 || n > self.pages {
            return Err(err(format!("page {n} out of range")));
        }
        if let Some(p) = self.cache.lock().unwrap_or_else(|p| p.into_inner()).get(&n) {
            return Ok(Arc::clone(p));
        }
        let ps = self.page_size as u64;
        let data = match self
            .wal
            .as_ref()
            .and_then(|w| w.frames.get(&n).map(|o| (w, *o)))
        {
            Some((w, off)) => w.src.read_range(off..off + ps),
            None => self.src.read_range((n as u64 - 1) * ps..n as u64 * ps),
        }
        .map_err(|e| err(e.to_string()))?;
        if data.len() != self.page_size {
            return Err(err(format!("page {n} is cut short")));
        }
        let data = Arc::new(data);
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= CACHE_PAGES {
            cache.clear();
        }
        cache.insert(n, Arc::clone(&data));
        Ok(data)
    }

    /// A TEXT cell whose bytes are not valid UTF-8 comes back as a blob, not as text with its bytes
    /// replaced: an application that binds ciphertext as text (Silent Phone) keeps it whole.
    pub fn raw_text(mut self) -> Self {
        self.raw_text = true;
        self
    }

    fn text_value(&self, b: &[u8]) -> Value {
        if self.raw_text && self.encoding == Encoding::Utf8 && std::str::from_utf8(b).is_err() {
            return Value::Blob(b.to_vec());
        }
        Value::Text(self.text(b))
    }

    fn text(&self, b: &[u8]) -> String {
        match self.encoding {
            Encoding::Utf8 => String::from_utf8_lossy(b).into_owned(),
            Encoding::Utf16Le => encoding_rs::UTF_16LE.decode(b).0.into_owned(),
            Encoding::Utf16Be => encoding_rs::UTF_16BE.decode(b).0.into_owned(),
        }
    }

    /// The objects of `sqlite_master`.
    pub fn objects(&self) -> Result<Vec<Object>, ForensicsError> {
        let mut out = Vec::new();
        self.scan(1, &mut |_, v| {
            if let [Value::Text(kind), Value::Text(name), Value::Text(table), root, sql, ..] =
                v.as_slice()
            {
                out.push(Object {
                    kind: kind.clone(),
                    name: name.clone(),
                    table: table.clone(),
                    root: root.as_int().unwrap_or(0).max(0) as u32,
                    sql: sql.as_text().unwrap_or("").to_string(),
                });
            }
            true
        })?;
        Ok(out)
    }

    /// The table called `name` (case-insensitive).
    pub fn table(&self, name: &str) -> Result<Option<Object>, ForensicsError> {
        Ok(self
            .objects()?
            .into_iter()
            .find(|o| o.kind == "table" && o.name.eq_ignore_ascii_case(name)))
    }

    /// Calls `visit(rowid, values)` for each row of the B-tree at `root`, in
    /// key order, until it returns `false`. `rowid` is `None` for a `WITHOUT
    /// ROWID` table (stored as an index B-tree).
    ///
    /// What cannot be read -- a damaged page, a row whose bytes are gone -- is
    /// left out and said ([`crate::job::left_out`]): the rest of the table is
    /// still there to read. An error only when the root itself is unreadable.
    pub fn scan(
        &self,
        root: u32,
        visit: &mut dyn FnMut(Option<i64>, Vec<Value>) -> bool,
    ) -> Result<(), ForensicsError> {
        let mut walk = Walk::default();
        self.walk(root, 0, &mut walk, visit)?;
        if let Some(first) = walk.first {
            // The table's name, looked for only now (the schema is one too).
            let name = match root {
                1 => "schema".to_string(),
                _ => self
                    .objects()
                    .ok()
                    .and_then(|all| all.into_iter().find(|o| o.root == root))
                    .map_or_else(|| format!("page {root}"), |o| o.name),
            };
            crate::job::left_out(format!(
                "{name}: {} unreadable pages or rows, the first: {first}",
                walk.lost
            ));
        }
        Ok(())
    }

    /// [`scan`](Self::scan) of `table`, for a reader that goes on with the rest of
    /// the base: a table that cannot be read at all is said too.
    pub(crate) fn read(
        &self,
        table: &Object,
        visit: &mut dyn FnMut(Option<i64>, Vec<Value>) -> bool,
    ) {
        if let Err(e) = self.scan(table.root, visit) {
            crate::job::left_out(format!("{}: {e}", table.name));
        }
    }

    /// `false` when `visit` asked to stop; an error when the page itself is
    /// unreadable -- below it, what is lost is counted and the rest read.
    fn walk(
        &self,
        n: u32,
        depth: usize,
        walk: &mut Walk,
        visit: &mut dyn FnMut(Option<i64>, Vec<Value>) -> bool,
    ) -> Result<bool, ForensicsError> {
        // A page is in a tree once: met again, the tree loops.
        if depth > MAX_DEPTH || !walk.seen.insert(n) {
            return Err(err("tree too deep or looping"));
        }
        let page = self.page(n)?;
        let base = if n == 1 { 100 } else { 0 };
        let kind = *page.get(base).ok_or_else(|| err("empty page"))?;
        let cells = be16(&page, base + 3).ok_or_else(|| err("short page"))? as usize;
        let interior = matches!(kind, 0x02 | 0x05);
        let header = if interior { 12 } else { 8 };
        if !matches!(kind, 0x02 | 0x05 | 0x0A | 0x0D) {
            return Err(err(format!("page {n} is not a B-tree page ({kind:#04x})")));
        }
        // No more than the page has room for, whatever it says.
        for i in 0..cells.min((page.len() - base) / 2) {
            match self.cell(&page, base + header + i * 2, kind, depth, walk, visit) {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(e) => walk.lose(e),
            }
        }
        if interior {
            let right = be32(&page, base + 8).ok_or_else(|| err("short page"));
            match right.and_then(|right| self.walk(right, depth + 1, walk, visit)) {
                Ok(more) => return Ok(more),
                Err(e) => walk.lose(e),
            }
        }
        Ok(true)
    }

    /// One cell of a page of `kind`, its pointer at `at`: a row, an entry, a
    /// child with all that is below it.
    fn cell(
        &self,
        page: &[u8],
        at: usize,
        kind: u8,
        depth: usize,
        walk: &mut Walk,
        visit: &mut dyn FnMut(Option<i64>, Vec<Value>) -> bool,
    ) -> Result<bool, ForensicsError> {
        let c = be16(page, at)
            .map(|v| v as usize)
            .filter(|&c| c < self.page_size)
            .ok_or_else(|| err("bad cell pointer"))?;
        match kind {
            // Table interior: left child, rowid key.
            0x05 => {
                let child = be32(page, c).ok_or_else(|| err("short cell"))?;
                self.walk(child, depth + 1, walk, visit)
            }
            // Table leaf: payload size, rowid, payload.
            0x0D => {
                let (size, a) = varint(page, c).ok_or_else(|| err("short cell"))?;
                let (rowid, b) = varint(page, c + a).ok_or_else(|| err("short cell"))?;
                let payload = self.payload(page, c + a + b, size as usize, true)?;
                Ok(visit(Some(rowid as i64), self.record(&payload)?))
            }
            // Index interior: left child, then an entry (a record).
            0x02 => {
                let child = be32(page, c).ok_or_else(|| err("short cell"))?;
                match self.walk(child, depth + 1, walk, visit) {
                    Ok(true) => {}
                    Ok(false) => return Ok(false),
                    Err(e) => walk.lose(e),
                }
                let (size, a) = varint(page, c + 4).ok_or_else(|| err("short cell"))?;
                let payload = self.payload(page, c + 4 + a, size as usize, false)?;
                Ok(visit(None, self.record(&payload)?))
            }
            // Index leaf: an entry.
            _ => {
                let (size, a) = varint(page, c).ok_or_else(|| err("short cell"))?;
                let payload = self.payload(page, c + a, size as usize, false)?;
                Ok(visit(None, self.record(&payload)?))
            }
        }
    }

    /// A cell's payload of `total` bytes starting at `at` in `page`: the
    /// part kept on the page, then the overflow chain.
    fn payload(
        &self,
        page: &[u8],
        at: usize,
        total: usize,
        table_leaf: bool,
    ) -> Result<Vec<u8>, ForensicsError> {
        if total > MAX_RECORD {
            return Err(err("record too large"));
        }
        let u = self.usable;
        let max_local = if table_leaf {
            u - 35
        } else {
            (u - 12) * 64 / 255 - 23
        };
        if total <= max_local {
            return page
                .get(at..at + total)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| err("payload past the page"));
        }
        let min_local = (u - 12) * 32 / 255 - 23;
        let k = min_local + (total - min_local) % (u - 4);
        let local = if k <= max_local { k } else { min_local };
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(
            page.get(at..at + local)
                .ok_or_else(|| err("payload past the page"))?,
        );
        let mut next = be32(page, at + local).ok_or_else(|| err("missing overflow pointer"))?;
        let mut hops = 0usize;
        while out.len() < total && next != 0 {
            hops += 1;
            if hops > self.pages as usize {
                return Err(err("overflow chain loops"));
            }
            let p = self.page(next)?;
            let take = (total - out.len()).min(u - 4);
            out.extend_from_slice(
                p.get(4..4 + take)
                    .ok_or_else(|| err("short overflow page"))?,
            );
            next = be32(&p, 0).unwrap_or(0);
        }
        if out.len() != total {
            return Err(err("overflow chain ends early"));
        }
        Ok(out)
    }

    /// The values of a record.
    fn record(&self, b: &[u8]) -> Result<Vec<Value>, ForensicsError> {
        let (header_len, mut at) = varint(b, 0).ok_or_else(|| err("empty record"))?;
        let header_len = header_len as usize;
        if header_len > b.len() {
            return Err(err("record header past the record"));
        }
        let mut types = Vec::new();
        while at < header_len && types.len() < MAX_COLUMNS {
            let (t, n) = varint(b, at).ok_or_else(|| err("short record header"))?;
            types.push(t);
            at += n;
        }
        let mut pos = header_len;
        let mut out = Vec::with_capacity(types.len());
        for t in types {
            let (len, make): (usize, Maker) = match t {
                0 => (0, |_, _| Value::Null),
                1 => (1, int),
                2 => (2, int),
                3 => (3, int),
                4 => (4, int),
                5 => (6, int),
                6 => (8, int),
                7 => (8, |_, d| {
                    Value::Real(f64::from_bits(u64::from_be_bytes(
                        d.try_into().unwrap_or([0; 8]),
                    )))
                }),
                8 => (0, |_, _| Value::Int(0)),
                9 => (0, |_, _| Value::Int(1)),
                10 | 11 => (0, |_, _| Value::Null),
                n if n % 2 == 0 => (((n - 12) / 2) as usize, |_, d| Value::Blob(d.to_vec())),
                n => (((n - 13) / 2) as usize, |db, d| db.text_value(d)),
            };
            let data = b
                .get(pos..pos.checked_add(len).ok_or_else(|| err("record overflow"))?)
                .ok_or_else(|| err("value past the record"))?;
            out.push(make(self, data));
            pos += len;
        }
        Ok(out)
    }
}

/// Builds a value from its bytes.
type Maker = fn(&Database, &[u8]) -> Value;

/// A big-endian two's-complement integer of 1 to 8 bytes.
fn int(_: &Database, d: &[u8]) -> Value {
    let mut v: i64 = if d.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    for &b in d {
        v = (v << 8) | i64::from(b);
    }
    Value::Int(v)
}

#[cfg(test)]
mod tests;
