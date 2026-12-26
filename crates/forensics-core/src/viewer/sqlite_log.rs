//! The write-ahead log (`-wal`) and the rollback journal (`-journal`) of a SQLite
//! database in the file viewer: what the files hold of the database's past.
//!
//! - **A log's frames** are images of pages written since the last checkpoint. SQLite
//!   applies a frame only when it belongs to the log's current generation (its two
//!   salts are the header's), the checksum chain from the header reaches it, and a
//!   commit frame (one that carries the database's size) follows it. The viewer lists
//!   **every** frame with what SQLite would make of it -- `current` (the last committed
//!   image of its page), `superseded` (a later committed frame has the page),
//!   `uncommitted` (after the last commit), `stale` (salts of an earlier generation:
//!   what the log held before it was reset), `invalid` (the chain is broken there) --
//!   then the transactions, and the **rows of the table pages the frames hold**, the
//!   current ones first and, marked `†`, the older versions: what the file once held.
//! - **A journal's pages** are the images of the pages **before** a transaction changed
//!   them. A hot journal has its header (magic `d9 d5 05 f9 20 a1 63 d7`, the number
//!   of pages of the segment, a nonce, the database's size, the sector and page sizes);
//!   a committed one in `PERSIST`/`TRUNCATE` mode has the header zeroed and the records
//!   still there. A record is `page number | page | checksum` (the nonce plus every
//!   200th byte from the page's end). The rows of its table pages are compared with the
//!   database beside it: unchanged, changed since, or gone.
//!
//! Format: SQLite's `walformat.html` and `fileformat2.html` (described, not copied); the
//! presentation follows what FQLite (Apache-2.0) shows an examiner -- frames, commit
//! markers, salts, the versions of a page -- re-thought here, not taken from it. Nothing
//! is written, and the C library never opens the files: it would replay them.
//!
//! The bytes are untrusted: every count is checked against the file, the files are read
//! at most `MAX_READ` bytes, the tables listed are bounded.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::sqlite::cell;
use super::{DatabaseObject, ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::sqlite::{table_columns, Database, PageKind, Value};

/// Bytes of a log or a journal read at most.
const MAX_READ: u64 = 256 << 20;
/// Frames or records listed (the rest are counted).
const MAX_LISTED: usize = 20_000;
/// Rows shown per table (the rest are counted).
const MAX_ROWS: usize = 5_000;
/// Tables the database may have for the pages to be given an owner.
const MAX_OBJECTS: usize = 5_000;
/// Rows of a table read to tell a journal's rows from the database's.
const MAX_COMPARED: usize = 500_000;

/// Where the rows of pages no table of the database beside claims are listed.
const UNKNOWN: &str = "(pages of tables not in the database beside)";

const WAL_MAGIC: [u32; 2] = [0x377f_0682, 0x377f_0683];
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn hex32(v: u32) -> String {
    format!("{v:08x}")
}

/// The database beside a log or a journal (`name` without its suffix), and who owns
/// each of its pages (`page -> (object, table?)`).
struct Beside {
    db: Option<Database>,
    /// A reader with no file, for the pages when there is no database beside.
    detached: Database,
    /// The tables and the indexes of the database.
    objects: Vec<crate::sqlite::Object>,
    /// The page numbers of each: an index in `objects`.
    owners: HashMap<u32, usize>,
}

impl Beside {
    fn open(
        options: &ViewOptions,
        db_name: &str,
        wal: Option<Arc<dyn DataSource>>,
        page_size: usize,
    ) -> Beside {
        let db = options
            .siblings
            .open(db_name)
            .and_then(|src| Database::open(src, wal).ok())
            .filter(|db| db.page_size() == page_size);
        let mut owners = HashMap::new();
        let mut objects = Vec::new();
        if let Some(db) = &db {
            for o in db
                .objects()
                .unwrap_or_default()
                .into_iter()
                .filter(|o| matches!(o.kind.as_str(), "table" | "index") && o.root > 0)
                .take(MAX_OBJECTS)
            {
                for p in db.owned_pages(o.root) {
                    owners.entry(p).or_insert(objects.len());
                }
                objects.push(o);
            }
        }
        Beside {
            db,
            detached: Database::detached(page_size),
            objects,
            owners,
        }
    }

    /// The table a page belongs to, when the database beside says.
    fn table_of(&self, page: u32) -> Option<&crate::sqlite::Object> {
        self.owners
            .get(&page)
            .map(|i| &self.objects[*i])
            .filter(|o| o.kind == "table")
    }

    /// The reader to take cells out of a page with (the database's own, for its text encoding).
    fn reader(&self) -> &Database {
        self.db.as_ref().unwrap_or(&self.detached)
    }

    /// The table a page image of no tree the database has now belonged to, **guessed** from its
    /// cells: the only table whose number of columns is the widest row of the page (a page that
    /// fell off its tree -- rows deleted, the tree rebuilt -- keeps its cells; the tables
    /// that share a width are not told apart).
    fn guess_table(
        &self,
        reader: &Database,
        page: &[u8],
        number: u32,
    ) -> Option<&crate::sqlite::Object> {
        let width = reader
            .leaf_cells(page, number)
            .rows
            .iter()
            .map(|(_, v)| v.len())
            .max()?;
        let mut fits = self
            .objects
            .iter()
            .filter(|o| o.kind == "table")
            .filter(|o| table_columns(&o.sql).len() == width);
        let first = fits.next()?;
        fits.next().is_none().then_some(first)
    }

    fn owner_of(&self, page: u32) -> String {
        match self.owners.get(&page).map(|i| &self.objects[*i]) {
            Some(o) if o.kind == "table" => o.name.clone(),
            Some(o) => format!("index {}", o.name),
            None => "—".into(),
        }
    }
}

fn kind_name(kind: PageKind) -> &'static str {
    match kind {
        PageKind::TableLeaf => "table leaf",
        PageKind::TableInterior => "table interior",
        PageKind::IndexLeaf => "index leaf",
        PageKind::IndexInterior => "index interior",
        PageKind::Other => "other",
    }
}

fn read_all(src: &Arc<dyn DataSource>) -> Vec<u8> {
    src.read_range(0..src.len().min(MAX_READ))
        .unwrap_or_default()
}

fn field(name: &str, value: impl Into<String>) -> Vec<String> {
    vec![name.to_string(), value.into()]
}

/// One page of the view: its rows, where the recovered ones start, what is said of them.
type Page = (Vec<Vec<String>>, Option<usize>, Option<String>, Vec<usize>);

/// A page of rows of one table gathered from images of its pages.
#[derive(Default)]
struct TableRows {
    /// Columns of the table (empty: unknown).
    columns: Vec<String>,
    /// `(sort key, row)` of the current images, then of the older ones.
    current: Vec<(i64, Vec<String>)>,
    older: Vec<(i64, Vec<String>)>,
    unread: usize,
}

impl TableRows {
    fn output(self, lead: &[&str], note: &str) -> Page {
        let width = self
            .current
            .iter()
            .chain(&self.older)
            .map(|(_, r)| r.len())
            .max()
            .unwrap_or(0);
        let mut header: Vec<String> = lead.iter().map(|s| s.to_string()).collect();
        let lead_len = header.len();
        for i in 0..width.saturating_sub(lead_len) {
            header.push(
                self.columns
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| format!("c{}", i + 1)),
            );
        }
        let mut rows = vec![header];
        let (mut current, mut older) = (self.current, self.older);
        current.sort_by_key(|(k, _)| *k);
        older.sort_by_key(|(k, _)| *k);
        let total = current.len() + older.len();
        rows.extend(current.into_iter().take(MAX_ROWS).map(|(_, r)| r));
        let (mut deleted_from, mut deleted_note) = (None, None);
        if !older.is_empty() {
            deleted_from = Some(rows.len());
            deleted_note = Some(format!("† {} {note}", older.len()));
            rows.extend(older.into_iter().take(MAX_ROWS).map(|(_, r)| r));
        }
        if total > 2 * MAX_ROWS {
            rows.push(vec![format!(
                "… {} more rows not shown",
                total - 2 * MAX_ROWS
            )]);
        }
        if self.unread > 0 {
            rows.push(vec![format!(
                "… {} cells not read: a payload on overflow pages, which a page image does not hold",
                self.unread
            )]);
        }
        (rows, deleted_from, deleted_note, (0..lead.len()).collect())
    }
}

fn output(
    name: &'static str,
    objects: Vec<DatabaseObject>,
    pages: Vec<Page>,
    page: u32,
) -> ViewerOutput {
    let total = objects.len() as u32;
    let at = (page as usize).min(pages.len().saturating_sub(1));
    let (rows, deleted_from, deleted_note, derived_columns) =
        pages.into_iter().nth(at).unwrap_or_default();
    ViewerOutput::content(
        name,
        ViewerContent::Database {
            objects,
            rows,
            deleted_from,
            deleted_note,
            derived_columns,
        },
        at as u32,
        total,
        Vec::new(),
    )
}

fn object(name: impl Into<String>, kind: &'static str) -> DatabaseObject {
    DatabaseObject {
        name: name.into(),
        kind,
        empty: false,
    }
}

// ---- the write-ahead log -------------------------------------------------------

pub struct SqliteWalViewer;

/// What SQLite makes of a frame.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Current,
    Superseded,
    Uncommitted,
    Stale,
    Invalid,
}

impl State {
    fn label(self) -> &'static str {
        match self {
            State::Current => "current",
            State::Superseded => "superseded",
            State::Uncommitted => "uncommitted",
            State::Stale => "stale",
            State::Invalid => "invalid",
        }
    }
}

struct Frame {
    page: u32,
    commit: u32,
    salts: (u32, u32),
    state: State,
    /// Where the page image starts in the file.
    at: usize,
}

impl ViewerProvider for SqliteWalViewer {
    fn name(&self) -> &'static str {
        "sqlite-wal"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        be32(head, 0).is_some_and(|m| WAL_MAGIC.contains(&m))
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let bytes = read_all(source);
        let Some(magic) = be32(&bytes, 0).filter(|m| WAL_MAGIC.contains(m)) else {
            return Ok(None);
        };
        let big = magic == WAL_MAGIC[1];
        let (
            Some(version),
            Some(raw_size),
            Some(sequence),
            Some(salt1),
            Some(salt2),
            Some(c1),
            Some(c2),
        ) = (
            be32(&bytes, 4),
            be32(&bytes, 8),
            be32(&bytes, 12),
            be32(&bytes, 16),
            be32(&bytes, 20),
            be32(&bytes, 24),
            be32(&bytes, 28),
        )
        else {
            return Ok(None);
        };
        let page_size = if raw_size == 1 {
            65_536
        } else {
            raw_size as usize
        };
        if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
            return Ok(None);
        }
        let header_ok = crate::sqlite::wal_checksum(&bytes[..24], 0, 0, big) == (c1, c2);

        // The frames, in file order, each with what SQLite would make of it.
        let size = 24 + page_size;
        let count = bytes.len().saturating_sub(32) / size;
        let cut = bytes.len().saturating_sub(32) % size;
        let mut frames: Vec<Frame> = Vec::new();
        let (mut s0, mut s1) = (c1, c2);
        let mut chain = header_ok;
        let mut last_commit: Option<usize> = None;
        for i in 0..count.min(MAX_READ as usize / size) {
            let at = 32 + i * size;
            let f = &bytes[at..at + size];
            let (page, commit, f1, f2) = (
                be32(f, 0).unwrap_or(0),
                be32(f, 4).unwrap_or(0),
                be32(f, 8).unwrap_or(0),
                be32(f, 12).unwrap_or(0),
            );
            let same_generation = (f1, f2) == (salt1, salt2);
            let state = if !same_generation {
                State::Stale
            } else if !chain || page == 0 {
                State::Invalid
            } else {
                // The chain runs on from the header, over this frame's first eight bytes
                // and its page.
                let (a, b) = crate::sqlite::wal_checksum(&f[..8], s0, s1, big);
                let (a, b) = crate::sqlite::wal_checksum(&f[24..], a, b, big);
                if (Some(a), Some(b)) == (be32(f, 16), be32(f, 20)) {
                    (s0, s1) = (a, b);
                    State::Uncommitted
                } else {
                    chain = false;
                    State::Invalid
                }
            };
            if !same_generation {
                // A frame of an earlier generation ends SQLite's chain.
                chain = false;
            }
            if state == State::Uncommitted && commit != 0 {
                last_commit = Some(i);
            }
            frames.push(Frame {
                page,
                commit,
                salts: (f1, f2),
                state,
                at: at + 24,
            });
        }
        // Up to the last commit the valid frames are committed: the last image of a page
        // is current, the earlier ones superseded.
        if let Some(last) = last_commit {
            let mut latest: HashMap<u32, usize> = HashMap::new();
            for (i, f) in frames.iter().enumerate().take(last + 1) {
                if f.state == State::Uncommitted {
                    latest.insert(f.page, i);
                }
            }
            for (i, f) in frames.iter_mut().enumerate().take(last + 1) {
                if f.state == State::Uncommitted {
                    f.state = if latest.get(&f.page) == Some(&i) {
                        State::Current
                    } else {
                        State::Superseded
                    };
                }
            }
        }

        let db_name = name.strip_suffix("-wal").unwrap_or(name).to_string();
        let beside = Beside::open(options, &db_name, Some(source.clone()), page_size);

        // Page 0: the header.
        let n_of = |s: State| frames.iter().filter(|f| f.state == s).count();
        let mut head = vec![vec!["field".to_string(), "value".into()]];
        head.push(field(
            "magic",
            format!(
                "{} ({}-endian checksums)",
                hex32(magic),
                if big { "big" } else { "little" }
            ),
        ));
        head.push(field("format version", version.to_string()));
        head.push(field("page size", page_size.to_string()));
        head.push(field("checkpoint sequence", sequence.to_string()));
        head.push(field("salt 1", hex32(salt1)));
        head.push(field("salt 2", hex32(salt2)));
        head.push(field(
            "header checksum",
            format!(
                "{} {}",
                hex32(c1),
                if header_ok {
                    "(valid)"
                } else {
                    "(does not match: SQLite would ignore the log)"
                }
            ),
        ));
        head.push(field("frames in the file", count.to_string()));
        if cut > 0 {
            head.push(field("bytes after the last whole frame", cut.to_string()));
        }
        for s in [
            State::Current,
            State::Superseded,
            State::Uncommitted,
            State::Stale,
            State::Invalid,
        ] {
            head.push(field(&format!("frames {}", s.label()), n_of(s).to_string()));
        }
        head.push(field(
            "transactions committed",
            frames
                .iter()
                .filter(|f| matches!(f.state, State::Current | State::Superseded) && f.commit != 0)
                .count()
                .to_string(),
        ));
        head.push(field(
            "database beside",
            match &beside.db {
                Some(_) => format!("{db_name} (its pages give the frames an owner)"),
                None => format!("{db_name}: not found, or another page size"),
            },
        ));
        head.push(vec![
            "note".into(),
            "current: what SQLite applies; stale: written before the log was last reset (the checkpoint \
             starts a new generation over the old frames); uncommitted: written, never committed"
                .into(),
        ]);

        // Page 1: the frames.
        let reader = beside.reader();
        let mut listing = vec![[
            "frame",
            "page",
            "commit",
            "salt 1",
            "salt 2",
            "state",
            "page type",
            "object",
        ]
        .map(String::from)
        .to_vec()];
        for (i, f) in frames.iter().enumerate().take(MAX_LISTED) {
            let kind = reader.page_kind(&bytes[f.at..f.at + page_size], f.page);
            listing.push(vec![
                (i + 1).to_string(),
                f.page.to_string(),
                if f.commit != 0 {
                    format!("commit ({} pages)", f.commit)
                } else {
                    "—".into()
                },
                hex32(f.salts.0),
                hex32(f.salts.1),
                f.state.label().into(),
                kind_name(kind).into(),
                beside.owner_of(f.page),
            ]);
        }
        if frames.len() > MAX_LISTED {
            listing.push(vec![format!(
                "… {} more frames not listed",
                frames.len() - MAX_LISTED
            )]);
        }

        // Page 2: the transactions (a commit frame closes each).
        let mut commits = vec![[
            "transaction",
            "frames",
            "pages written",
            "database size (pages)",
        ]
        .map(String::from)
        .to_vec()];
        let (mut first, mut written): (usize, std::collections::BTreeSet<u32>) =
            (0, Default::default());
        let mut number = 0;
        for (i, f) in frames.iter().enumerate() {
            if !matches!(
                f.state,
                State::Current | State::Superseded | State::Uncommitted
            ) {
                continue;
            }
            written.insert(f.page);
            if f.commit != 0 {
                number += 1;
                commits.push(vec![
                    number.to_string(),
                    format!("{}–{}", first + 1, i + 1),
                    written.len().to_string(),
                    f.commit.to_string(),
                ]);
                first = i + 1;
                written.clear();
            }
        }
        if !written.is_empty() {
            commits.push(vec![
                "(not committed)".into(),
                format!("{}–{}", first + 1, frames.len()),
                written.len().to_string(),
                "—".into(),
            ]);
        }

        // The rows of the table pages the frames hold, by table: the cells that are there, then
        // the ones a deletion left in the free space of the image.
        let mut tables: BTreeMap<String, TableRows> = BTreeMap::new();
        let mut carved_total = 0usize;
        let mut guessed_total = 0usize;
        for (i, f) in frames.iter().enumerate() {
            let page = &bytes[f.at..f.at + page_size];
            let cells = reader.leaf_cells(page, f.page);
            let known = beside.table_of(f.page);
            // No tree has this page now: its table is guessed, and said.
            let owner = known.or_else(|| beside.guess_table(reader, page, f.page));
            let guessed = known.is_none() && owner.is_some();
            let carved = owner.map_or_else(Vec::new, |o| reader.carve_cells(page, f.page, o));
            // A cell left by a page being rearranged is a copy of a row still there.
            let carved: Vec<_> = carved
                .into_iter()
                .filter(|c| !cells.rows.iter().any(|(_, v)| *v == c.values))
                .collect();
            if cells.rows.is_empty() && cells.unread == 0 && carved.is_empty() {
                continue;
            }
            guessed_total += usize::from(guessed);
            let how = if guessed { " (table guessed)" } else { "" };
            let (name, cols) = match owner {
                Some(o) => (o.name.clone(), table_columns(&o.sql)),
                None => (UNKNOWN.to_string(), Vec::new()),
            };
            let t = tables.entry(name).or_default();
            t.columns = cols;
            t.unread += cells.unread;
            let target = if f.state == State::Current {
                &mut t.current
            } else {
                &mut t.older
            };
            for (rowid, values) in cells.rows {
                let mut row = vec![
                    (i + 1).to_string(),
                    f.page.to_string(),
                    format!("{}{how}", f.state.label()),
                    rowid.to_string(),
                ];
                row.extend(values.iter().map(cell));
                // Rows are ordered by rowid, then by frame.
                target.push((
                    rowid
                        .saturating_mul(1 << 20)
                        .saturating_add(i as i64 % (1 << 20)),
                    row,
                ));
            }
            carved_total += carved.len();
            for r in carved {
                let mut row = vec![
                    (i + 1).to_string(),
                    f.page.to_string(),
                    format!(
                        "deleted in this image ({}, {} confidence){how}",
                        r.origin,
                        r.confidence.label()
                    ),
                    r.rowid.map_or_else(|| "?".into(), |id| id.to_string()),
                ];
                row.extend(r.values.iter().map(cell));
                t.older.push((
                    r.rowid
                        .unwrap_or(i64::MAX >> 22)
                        .saturating_mul(1 << 20)
                        .saturating_add(i as i64 % (1 << 20)),
                    row,
                ));
            }
        }
        if carved_total > 0 {
            head.push(field(
                "rows recovered from the free space of the images",
                carved_total.to_string(),
            ));
        }
        if guessed_total > 0 {
            head.push(field(
                "frames whose table was guessed",
                format!("{guessed_total} (pages no tree of the database has now: the table whose number of columns is the widest row of the page, when only one has it)"),
            ));
        }

        let mut objects = vec![
            object("header", "schema"),
            object("frames", "table"),
            object("transactions", "table"),
        ];
        let mut pages: Vec<Page> = vec![
            (head, None, None, Vec::new()),
            (listing, None, None, Vec::new()),
            (commits, None, None, Vec::new()),
        ];
        for (name, t) in tables {
            objects.push(object(name, "table"));
            pages.push(t.output(
                &["frame", "page", "state", "rowid"],
                "rows in frames that are not the current image of their page (superseded, uncommitted, stale, invalid): what the file once held",
            ));
        }
        Ok(Some(output("sqlite-wal", objects, pages, options.page)))
    }
}

// ---- the rollback journal -------------------------------------------------------

pub struct SqliteJournalViewer;

struct Record {
    segment: usize,
    page: u32,
    at: usize,
    stored: u32,
    /// `None` without the header: the nonce is unknown.
    expected: Option<u32>,
}

/// The checksum SQLite keeps of a page in a journal: the nonce plus the byte at every
/// 200th position from the end of the page.
fn journal_checksum(nonce: u32, page: &[u8]) -> u32 {
    let mut sum = nonce;
    let mut i = page.len() as isize - 200;
    while i > 0 {
        sum = sum.wrapping_add(u32::from(page[i as usize]));
        i -= 200;
    }
    sum
}

impl ViewerProvider for SqliteJournalViewer {
    fn name(&self) -> &'static str {
        "sqlite-journal"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        head.starts_with(&JOURNAL_MAGIC)
            || (name.to_lowercase().ends_with("-journal")
                && head.len() >= 8
                && head[..8].iter().all(|b| *b == 0))
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let bytes = read_all(source);
        let hot = bytes.starts_with(&JOURNAL_MAGIC);
        let db_name = name
            .strip_suffix("-journal")
            .or_else(|| name.strip_suffix("-JOURNAL"))
            .unwrap_or(name)
            .to_string();
        // The page size: the header's, else the database beside's, else the one the length
        // allows (the records are `page + 8` bytes after the first sector).
        let header_page_size = be32(&bytes, 24)
            .map(|p| p as usize)
            .filter(|p| hot && (512..=65_536).contains(p) && p.is_power_of_two());
        let beside_size = options
            .siblings
            .open(&db_name)
            .and_then(|s| s.read_range(16..18).ok())
            .and_then(|b| (b.len() == 2).then(|| u16::from_be_bytes([b[0], b[1]])))
            .map(|p| if p == 1 { 65_536 } else { usize::from(p) });
        let sector_hint = if hot {
            be32(&bytes, 20)
                .map(|s| s as usize)
                .filter(|s| *s >= 512 && s.is_power_of_two())
                .unwrap_or(512)
        } else {
            512
        };
        let guessed = [4096usize, 1024, 2048, 8192, 512, 16_384, 32_768, 65_536]
            .into_iter()
            .find(|p| {
                bytes.len() > sector_hint && (bytes.len() - sector_hint).is_multiple_of(p + 8)
            });
        let Some(page_size) = header_page_size.or(beside_size).or(guessed) else {
            return Ok(None);
        };
        let beside = Beside::open(options, &db_name, None, page_size);

        // The segments: a header at a sector boundary, its pages after it.
        let mut records: Vec<Record> = Vec::new();
        let mut segments: Vec<[u32; 4]> = Vec::new();
        let mut at = 0usize;
        let mut sector = sector_hint;
        let mut nonce: Option<u32> = None;
        let record_size = page_size + 8;
        loop {
            let header = bytes
                .get(at..)
                .is_some_and(|b| b.starts_with(&JOURNAL_MAGIC));
            let mut announced = usize::MAX;
            if header {
                let h = &bytes[at..];
                let (Some(n), Some(nc), Some(init), Some(sec)) =
                    (be32(h, 8), be32(h, 12), be32(h, 16), be32(h, 20))
                else {
                    break;
                };
                nonce = Some(nc);
                if (sec as usize) >= 512 && (sec as usize).is_power_of_two() {
                    sector = sec as usize;
                }
                segments.push([n, nc, init, sec]);
                announced = if n == u32::MAX {
                    usize::MAX
                } else {
                    n as usize
                };
            } else if at != 0 {
                break;
            }
            let first = at + sector;
            let mut taken = 0usize;
            while taken < announced
                && first + (taken + 1) * record_size <= bytes.len()
                && records.len() < MAX_LISTED * 10
            {
                let r = first + taken * record_size;
                let (Some(page), Some(stored)) = (be32(&bytes, r), be32(&bytes, r + 4 + page_size))
                else {
                    break;
                };
                records.push(Record {
                    segment: segments.len().max(1),
                    page,
                    at: r + 4,
                    stored,
                    expected: nonce.map(|n| journal_checksum(n, &bytes[r + 4..r + 4 + page_size])),
                });
                taken += 1;
            }
            let next = first + taken * record_size;
            // The next header sits on the next sector boundary.
            at = next.div_ceil(sector) * sector;
            if announced == usize::MAX || at + 28 > bytes.len() {
                break;
            }
        }
        if records.is_empty() && !hot {
            return Ok(None);
        }

        let reader = beside.reader();
        let mut head = vec![vec!["field".to_string(), "value".into()]];
        head.push(field(
            "header",
            if hot {
                "present: the transaction did not finish, or the file is a copy of a journal that was in use"
            } else {
                "zeroed: the transaction was committed and the journal kept (journal_mode PERSIST or TRUNCATE); the records are still in the file"
            },
        ));
        head.push(field(
            "page size",
            format!(
                "{page_size}{}",
                if header_page_size.is_some() {
                    ""
                } else {
                    " (not in the file: from the database beside, or from the length)"
                }
            ),
        ));
        head.push(field("sector size", sector.to_string()));
        for (i, s) in segments.iter().enumerate() {
            let announced = if s[0] == u32::MAX {
                "to the end of the file".to_string()
            } else {
                s[0].to_string()
            };
            head.push(field(
                &format!("segment {}", i + 1),
                format!(
                    "pages {announced}, nonce {}, database size before: {} pages",
                    hex32(s[1]),
                    s[2]
                ),
            ));
        }
        head.push(field("pages in the journal", records.len().to_string()));
        if nonce.is_some() {
            let bad = records
                .iter()
                .filter(|r| r.expected != Some(r.stored))
                .count();
            head.push(field("checksums that do not match", bad.to_string()));
        }
        head.push(field(
            "database beside",
            match &beside.db {
                Some(_) => format!("{db_name} (its rows are compared with the journal's)"),
                None => format!("{db_name}: not found, or another page size"),
            },
        ));
        head.push(vec![
            "note".into(),
            "a journal keeps the pages as they were BEFORE the transaction: the rows below are what the database held, \
             not what it says now"
                .into(),
        ]);

        let mut listing = vec![[
            "record",
            "segment",
            "page",
            "checksum",
            "valid",
            "page type",
            "object",
        ]
        .map(String::from)
        .to_vec()];
        for (i, r) in records.iter().enumerate().take(MAX_LISTED) {
            listing.push(vec![
                (i + 1).to_string(),
                r.segment.to_string(),
                r.page.to_string(),
                hex32(r.stored),
                match r.expected {
                    Some(e) if e == r.stored => "yes".into(),
                    Some(_) => "no".into(),
                    None => "? (no header: no nonce)".into(),
                },
                kind_name(reader.page_kind(&bytes[r.at..r.at + page_size], r.page)).into(),
                beside.owner_of(r.page),
            ]);
        }
        if records.len() > MAX_LISTED {
            listing.push(vec![format!(
                "… {} more pages not listed",
                records.len() - MAX_LISTED
            )]);
        }

        // Each table's rows in the journal's pages, against the database's, then the cells a
        // deletion before the transaction left in the free space of the images.
        let mut compared: HashMap<String, Option<HashMap<i64, Vec<Value>>>> = HashMap::new();
        let mut tables: BTreeMap<String, TableRows> = BTreeMap::new();
        let mut carved_total = 0usize;
        let mut guessed_total = 0usize;
        for r in &records {
            let page = &bytes[r.at..r.at + page_size];
            let cells = reader.leaf_cells(page, r.page);
            let known = beside.table_of(r.page);
            let owner = known.or_else(|| beside.guess_table(reader, page, r.page));
            let guessed = known.is_none() && owner.is_some();
            let carved = owner.map_or_else(Vec::new, |o| reader.carve_cells(page, r.page, o));
            // A cell left by a page being rearranged is a copy of a row still there.
            let carved: Vec<_> = carved
                .into_iter()
                .filter(|c| !cells.rows.iter().any(|(_, v)| *v == c.values))
                .collect();
            if cells.rows.is_empty() && cells.unread == 0 && carved.is_empty() {
                continue;
            }
            guessed_total += usize::from(guessed);
            let how = if guessed { " (table guessed)" } else { "" };
            let (name, cols) = match owner {
                Some(o) => (o.name.clone(), table_columns(&o.sql)),
                None => (UNKNOWN.to_string(), Vec::new()),
            };
            let live = compared.entry(name.clone()).or_insert_with(|| {
                let (db, o) = (beside.db.as_ref()?, beside.db.as_ref()?.table(&name).ok()??);
                let mut rows = HashMap::new();
                let mut n = 0;
                db.scan(o.root, &mut |id, v| {
                    n += 1;
                    if let Some(id) = id {
                        rows.insert(id, v);
                    }
                    n < MAX_COMPARED
                })
                .ok()?;
                Some(rows)
            });
            let t = tables.entry(name).or_default();
            t.columns = cols;
            t.unread += cells.unread;
            for (rowid, values) in cells.rows {
                let state = match live {
                    None => "?",
                    Some(rows) => match rows.get(&rowid) {
                        Some(now) if *now == values => "unchanged",
                        Some(_) => "changed since",
                        None => "gone",
                    },
                };
                let mut row = vec![
                    r.page.to_string(),
                    format!("{state}{how}"),
                    rowid.to_string(),
                ];
                row.extend(values.iter().map(cell));
                let key = rowid
                    .saturating_mul(4)
                    .saturating_add(i64::from(r.segment as i32));
                if state == "unchanged" {
                    t.current.push((key, row));
                } else {
                    t.older.push((key, row));
                }
            }
            carved_total += carved.len();
            for c in carved {
                let mut row = vec![
                    r.page.to_string(),
                    format!(
                        "deleted before ({}, {} confidence){how}",
                        c.origin,
                        c.confidence.label()
                    ),
                    c.rowid.map_or_else(|| "?".into(), |id| id.to_string()),
                ];
                row.extend(c.values.iter().map(cell));
                t.older.push((
                    c.rowid
                        .unwrap_or(i64::MAX >> 4)
                        .saturating_mul(4)
                        .saturating_add(i64::from(r.segment as i32)),
                    row,
                ));
            }
        }
        if carved_total > 0 {
            head.push(field(
                "rows recovered from the free space of the images",
                carved_total.to_string(),
            ));
        }
        if guessed_total > 0 {
            head.push(field(
                "pages whose table was guessed",
                format!("{guessed_total} (pages no tree of the database has now: the table whose number of columns is the widest row of the page, when only one has it)"),
            ));
        }
        let mut objects = vec![object("header", "schema"), object("pages", "table")];
        let mut pages: Vec<Page> = vec![
            (head, None, None, Vec::new()),
            (listing, None, None, Vec::new()),
        ];
        for (name, t) in tables {
            objects.push(object(name, "table"));
            pages.push(t.output(
                &["page", "state", "rowid"],
                "rows that are not in the database as they were (changed since, or gone): what the journal keeps of the past",
            ));
        }
        Ok(Some(output("sqlite-journal", objects, pages, options.page)))
    }
}

#[cfg(test)]
mod tests;
