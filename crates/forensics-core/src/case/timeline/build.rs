//! Building the Timeline from the rows of the case, one source and family at
//! a time: the caller reads a chunk under the case's lock ([`read_chunk`]) and
//! hands it to the [`Builder`], which writes to the index alone. A part is
//! replaced in one transaction: interrupted, the index keeps what it had.

use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};

use super::dates::{self, Odd, Precision, Stamp};
use super::{catalog, query, Family, Index, SLOT};
use crate::case::CaseError;

/// Rows of the case read per lock hold.
pub const CHUNK: usize = 5_000;
/// Events sorted in memory before they are written (48 MB): written in the
/// order of the index, not of the rows.
const SORTED: usize = 1_000_000;

/// Where a part stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Never built.
    Missing,
    /// The case changed since.
    Stale,
    Ready,
}

/// A source's rows of one family.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    pub source: i64,
    pub family: Family,
    pub state: State,
    /// Rows of the case it is built from.
    pub rows: u64,
    pub events: u64,
    pub odd: u64,
    /// Rows without any date.
    pub undated: u64,
    pub built_on: Option<String>,
}

/// How many rows `family` has in `source`, and what changes when they do.
pub fn head(conn: &Connection, source: i64, family: Family) -> Result<(u64, String), CaseError> {
    let two = |sql: &str| -> Result<(i64, i64), CaseError> {
        Ok(conn
            .prepare_cached(sql)?
            .query_row([source], |r| Ok((r.get(0)?, r.get(1)?)))?)
    };
    let (rows, mark) = match family {
        // `idx_file_ref_kind` alone.
        Family::File => two("SELECT SUM(n), COALESCE(MAX(m), 0) FROM (
               SELECT COUNT(*) AS n, MAX(id) AS m FROM file_ref WHERE source_id = ?1 AND is_dir = 0
               UNION ALL
               SELECT COUNT(*), MAX(id) FROM file_ref WHERE source_id = ?1 AND is_dir = 1)")?,
        Family::Artifact => {
            let mut stmt = conn.prepare_cached(
                "SELECT kind, live, changes FROM artifact_count WHERE source_id = ?1",
            )?;
            let mut rows = stmt.query([source])?;
            let (mut live, mut changes) = (0i64, 0i64);
            while let Some(r) = rows.next()? {
                if catalog::has_events(&r.get::<_, String>(0)?) {
                    live += r.get::<_, i64>(1)?;
                    changes += r.get::<_, i64>(2)?;
                }
            }
            (live, changes)
        }
        Family::Mail => two("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM mail_message
             WHERE source_id = ?1 AND deleted_on IS NULL")?,
        Family::Messenger => two(
            "SELECT COUNT(*), COALESCE(MAX(m.id), 0) FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id
             WHERE a.source_id = ?1 AND m.deleted_on IS NULL
               AND c.deleted_on IS NULL AND a.deleted_on IS NULL",
        )?,
    };
    let version = catalog::VERSION;
    Ok((rows.max(0) as u64, format!("{rows}:{mark}:{version}")))
}

/// What the index holds, read apart from the case ([`Index::built`]).
pub struct Built {
    pub revision: i64,
    parts: HashMap<(i64, String), BuiltPart>,
}

struct BuiltPart {
    stamp: String,
    head: String,
    on: String,
    counts: [u64; 3],
}

impl Built {
    pub(super) fn read(conn: &Connection) -> Result<Built, CaseError> {
        let _snapshot = conn.unchecked_transaction()?;
        let mut stmt = conn.prepare(
            "SELECT source, family, stamp, head, built_on, events, odd, undated FROM coverage",
        )?;
        let parts = stmt.query_map([], |r| {
            Ok((
                (r.get(0)?, r.get(1)?),
                BuiltPart {
                    stamp: r.get(2)?,
                    head: r.get(3)?,
                    on: r.get(4)?,
                    counts: [
                        r.get::<_, i64>(5)? as u64,
                        r.get::<_, i64>(6)? as u64,
                        r.get::<_, i64>(7)? as u64,
                    ],
                },
            ))
        })?;
        Ok(Built {
            revision: query::revision(conn)?,
            parts: parts.collect::<Result<_, _>>()?,
        })
    }
}

/// Every part of the case that has rows, or had some when the index was built.
pub fn coverage(conn: &Connection, built: &Built) -> Result<Vec<Part>, CaseError> {
    let mut out = Vec::new();
    for source in live_sources(conn)? {
        for family in Family::ALL {
            let (rows, head) = head(conn, source, family)?;
            let known = built.parts.get(&(source, family.as_str().to_string()));
            if rows == 0 && known.is_none() {
                continue;
            }
            let stamp: Option<String> = conn
                .prepare_cached(
                    "SELECT stamp FROM timeline_source WHERE source_id = ?1 AND family = ?2",
                )?
                .query_row(params![source, family.as_str()], |r| r.get(0))
                .optional()?;
            let state = match known {
                None => State::Missing,
                Some(b) if stamp.as_deref() == Some(b.stamp.as_str()) && b.head == head => {
                    State::Ready
                }
                Some(_) => State::Stale,
            };
            let counts = known.map_or([0; 3], |b| b.counts);
            out.push(Part {
                source,
                family,
                state,
                rows,
                events: counts[0],
                odd: counts[1],
                undated: counts[2],
                built_on: known.map(|b| b.on.clone()),
            });
        }
    }
    Ok(out)
}

fn live_sources(conn: &Connection) -> Result<Vec<i64>, CaseError> {
    let mut stmt = conn.prepare_cached("SELECT id FROM source WHERE deleted_on IS NULL")?;
    let ids = stmt.query_map([], |r| r.get(0))?;
    Ok(ids.collect::<Result<_, _>>()?)
}

/// The rows of a part were replaced in a way its [`head`] may not show (an
/// inventory refreshes the dates of the same rows; a message deleted and
/// written again takes the same id).
pub fn changed(conn: &Connection, source: i64, family: Family) -> Result<(), CaseError> {
    conn.prepare_cached("DELETE FROM timeline_source WHERE source_id = ?1 AND family = ?2")?
        .execute(params![source, family.as_str()])?;
    Ok(())
}

/// A date of a row of the case.
#[derive(Debug, Clone, PartialEq)]
struct Dated {
    /// Its type, by its place in [`Rows::types`].
    kind: usize,
    id: i64,
    /// Where it is, on which clock; or why it cannot be placed.
    at: Result<Stamp, (Odd, Option<i64>)>,
    local: bool,
    who: Option<String>,
}

/// What a chunk of rows gives.
#[derive(Debug, Default)]
pub struct Rows {
    types: Vec<String>,
    dated: Vec<Dated>,
    undated: u64,
    /// Rows read.
    pub read: u64,
}

impl Rows {
    fn kind(&mut self, name: &str) -> usize {
        match self.types.iter().position(|t| t == name) {
            Some(i) => i,
            None => {
                self.types.push(name.to_string());
                self.types.len() - 1
            }
        }
    }

    fn push(
        &mut self,
        kind: usize,
        id: i64,
        text: &str,
        local: bool,
        who: &Option<String>,
        now: i64,
    ) {
        let (at, local) = match crate::dates::read(text) {
            None => (Err((Odd::Unreadable, None)), local),
            // A day without a time is that day, whatever the zone shown.
            Some(read) => (
                dates::check(read.at, now)
                    .map(|()| read.at)
                    .map_err(|o| (o, Some(read.at.ts))),
                (local && read.ahead.is_none()) || read.precision == Precision::Day,
            ),
        };
        self.dated.push(Dated {
            kind,
            id,
            at,
            local,
            who: who.clone(),
        });
    }
}

/// Where the reading of a part is: a step (files then folders; each kind of
/// artefact), and the last row read of it.
#[derive(Debug, Clone, Default)]
pub struct Cursor {
    steps: Vec<String>,
    step: usize,
    after: (i64, i64),
}

impl Cursor {
    pub fn new(conn: &Connection, source: i64, family: Family) -> Result<Cursor, CaseError> {
        let steps = match family {
            Family::File => vec!["0".into(), "1".into()],
            Family::Artifact => {
                let mut stmt = conn.prepare_cached(
                    "SELECT kind FROM artifact_count WHERE source_id = ?1 AND live > 0 ORDER BY kind",
                )?;
                let kinds = stmt.query_map([source], |r| r.get::<_, String>(0))?;
                let kinds: Vec<String> = kinds.collect::<Result<_, _>>()?;
                kinds
                    .into_iter()
                    .filter(|k| catalog::has_events(k))
                    .collect()
            }
            _ => vec![String::new()],
        };
        Ok(Cursor {
            steps,
            step: 0,
            after: (0, 0),
        })
    }

    pub fn done(&self) -> bool {
        self.step >= self.steps.len()
    }

    pub(super) fn step_name(&self) -> Option<String> {
        self.steps.get(self.step).cloned()
    }

    pub(super) fn after(&self) -> (i64, i64) {
        self.after
    }

    /// `read` rows were read, the last one `last`: fewer than a chunk is the
    /// end of the step.
    pub(super) fn advance(&mut self, read: usize, last: (i64, i64)) {
        if read < CHUNK {
            self.step += 1;
            self.after = (0, 0);
        } else {
            self.after = last;
        }
    }
}

/// Whether a file's dates are the writer's clock: its own basis when it says
/// one, else its file system's, which its address names (NTFS, ext, APFS...
/// store UTC; FAT, exFAT, HFS and a Dahua recorder's disk do not).
fn local_file(basis: Option<&str>, address: Option<&str>) -> bool {
    match basis {
        Some(basis) => basis == "local",
        None => address.is_some_and(|a| {
            ["fat:", "exfat:", "hfs:", "dhfs:"]
                .iter()
                .any(|p| a.starts_with(p))
        }),
    }
}

/// The next rows of a part, `cursor` moved past them; `now` is when the build
/// started (what is after it cannot be a date).
pub fn read_chunk(
    conn: &Connection,
    source: i64,
    family: Family,
    cursor: &mut Cursor,
    now: i64,
) -> Result<Rows, CaseError> {
    let mut out = Rows::default();
    let Some(step) = cursor.step_name() else {
        return Ok(out);
    };
    let (read, last) = match family {
        Family::File => read_files(
            conn,
            source,
            step == "1",
            cursor.after.1,
            CHUNK,
            now,
            &mut out,
        )?,
        Family::Artifact => {
            read_artifacts(conn, source, &step, cursor.after, CHUNK, now, &mut out)?
        }
        Family::Mail => read_mail(conn, source, cursor.after.1, CHUNK, now, &mut out)?,
        Family::Messenger => read_messages(conn, source, cursor.after.1, CHUNK, now, &mut out)?,
    };
    out.read = read as u64;
    cursor.advance(read, last);
    Ok(out)
}

type Read = (usize, (i64, i64));

/// A date of one element: its type, when, whether that is the writer's clock.
#[derive(Debug, Clone, PartialEq)]
pub struct ElementDate {
    pub event_type: String,
    pub at: Result<Stamp, Odd>,
    pub local: bool,
}

/// The dates the index gives one element of the case, read from the case.
pub fn dates_of(
    conn: &Connection,
    family: Family,
    id: i64,
    now: i64,
) -> Result<Vec<ElementDate>, CaseError> {
    let sql = match family {
        Family::File => "SELECT source_id, is_dir, 0 FROM file_ref WHERE id = ?1",
        Family::Artifact => {
            "SELECT source_id, kind, COALESCE(origin_file_id, 0) FROM windows_artifact WHERE id = ?1"
        }
        Family::Mail => "SELECT source_id, 0, 0 FROM mail_message WHERE id = ?1",
        Family::Messenger => {
            "SELECT a.source_id, 0, 0 FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id WHERE m.id = ?1"
        }
    };
    let found: Option<(i64, rusqlite::types::Value, i64)> = conn
        .prepare_cached(sql)?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((source, what, origin)) = found else {
        return Ok(Vec::new());
    };
    // The chunk of one row that starts right after the one before it.
    let mut out = Rows::default();
    let before = id - 1;
    match (family, what) {
        (Family::File, what) => {
            let dir = what == rusqlite::types::Value::Integer(1);
            read_files(conn, source, dir, before, 1, now, &mut out)?
        }
        (Family::Artifact, rusqlite::types::Value::Text(kind)) if catalog::has_events(&kind) => {
            read_artifacts(conn, source, &kind, (origin, before), 1, now, &mut out)?
        }
        (Family::Artifact, _) => return Ok(Vec::new()),
        (Family::Mail, _) => read_mail(conn, source, before, 1, now, &mut out)?,
        (Family::Messenger, _) => read_messages(conn, source, before, 1, now, &mut out)?,
    };
    let types = out.types;
    Ok(out
        .dated
        .into_iter()
        // One deleted since is not what follows it.
        .filter(|d| d.id == id)
        .map(|d| ElementDate {
            event_type: types[d.kind].clone(),
            at: d.at.map_err(|(odd, _)| odd),
            local: d.local,
        })
        .collect())
}

fn read_files(
    conn: &Connection,
    source: i64,
    dirs: bool,
    after: i64,
    limit: usize,
    now: i64,
    out: &mut Rows,
) -> Result<Read, CaseError> {
    use rusqlite::types::ValueRef;
    let kinds = ["file.created", "file.modified", "file.accessed"].map(|k| out.kind(k));
    let mut stmt = conn.prepare_cached(
        "SELECT id, path, address, time_basis, is_virtual, created_s, modified_s, accessed_s
         FROM file_ref INDEXED BY idx_file_ref_kind
         WHERE source_id = ?1 AND is_dir = ?2 AND id > ?3 AND deleted_on IS NULL
         ORDER BY id LIMIT ?4",
    )?;
    let mut rows = stmt.query(params![source, dirs, after, limit as i64])?;
    let (mut n, mut last) = (0, after);
    while let Some(r) = rows.next()? {
        n += 1;
        last = r.get(0)?;
        if r.get::<_, bool>(4)? {
            continue;
        }
        let dates = [r.get_ref(5)?, r.get_ref(6)?, r.get_ref(7)?];
        if dates.iter().all(|d| *d == ValueRef::Null) {
            out.undated += 1;
            continue;
        }
        let local = local_file(
            r.get_ref(3)?.as_str_or_null().ok().flatten(),
            r.get_ref(2)?.as_str_or_null().ok().flatten(),
        );
        let who = r
            .get_ref(1)?
            .as_str_or_null()
            .ok()
            .flatten()
            .and_then(crate::artifacts::user_of);
        for (kind, date) in kinds.iter().zip(dates) {
            match date {
                ValueRef::Integer(ts) => {
                    let at = Stamp { ts, ns: 0 };
                    out.dated.push(Dated {
                        kind: *kind,
                        id: last,
                        at: dates::check(at, now)
                            .map(|()| at)
                            .map_err(|o| (o, Some(ts))),
                        local,
                        who: who.clone(),
                    });
                }
                ValueRef::Text(t) => {
                    out.push(*kind, last, &String::from_utf8_lossy(t), local, &who, now)
                }
                _ => {}
            }
        }
    }
    Ok((n, (0, last)))
}

fn read_artifacts(
    conn: &Connection,
    source: i64,
    kind: &str,
    after: (i64, i64),
    limit: usize,
    now: i64,
    out: &mut Rows,
) -> Result<Read, CaseError> {
    let columns = catalog::columns(kind);
    let names: Vec<usize> = columns
        .iter()
        .map(|c| out.kind(&format!("{kind}.{}", c.column)))
        .collect();
    let picked: String = columns
        .iter()
        .flat_map(|c| [c.column, c.twin.unwrap_or(c.column)])
        .map(|c| format!(", json_extract(data, '$.\"{c}\"')"))
        .collect();
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT id, COALESCE(origin_file_id, 0), user_name{picked}
         FROM windows_artifact INDEXED BY idx_windows_artifact_origin
         WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NULL
           AND (COALESCE(origin_file_id, 0), id) > (?3, ?4)
         ORDER BY COALESCE(origin_file_id, 0), id LIMIT ?5"
    ))?;
    let mut rows = stmt.query(params![source, kind, after.0, after.1, limit as i64])?;
    let (mut n, mut last) = (0, after);
    while let Some(r) = rows.next()? {
        n += 1;
        let id: i64 = r.get(0)?;
        last = (r.get(1)?, id);
        let who: Option<String> = r.get::<_, Option<String>>(2)?.filter(|w| !w.is_empty());
        let before = out.dated.len();
        for (i, column) in columns.iter().enumerate() {
            let text = |at: usize| r.get::<_, Option<String>>(at).ok().flatten();
            let (text, local) = match (text(3 + 2 * i), column.twin) {
                (None, Some(_)) => (text(4 + 2 * i), true),
                (text, _) => (text, column.local),
            };
            let Some(text) = text.filter(|t| !t.is_empty()) else {
                continue;
            };
            if column.list {
                let dates: Vec<String> = serde_json::from_str(&text).unwrap_or_default();
                for date in dates {
                    out.push(names[i], id, &date, local, &who, now);
                }
            } else {
                out.push(names[i], id, &text, local, &who, now);
            }
        }
        if out.dated.len() == before {
            out.undated += 1;
        }
    }
    Ok((n, last))
}

fn read_mail(
    conn: &Connection,
    source: i64,
    after: i64,
    limit: usize,
    now: i64,
    out: &mut Rows,
) -> Result<Read, CaseError> {
    let kind = out.kind("mail.date");
    let mut stmt = conn.prepare_cached(
        "SELECT m.id, m.date, f.path FROM mail_message m
         LEFT JOIN file_ref f ON f.id = m.file_id
         WHERE m.source_id = ?1 AND m.deleted_on IS NULL AND m.id > ?2
         ORDER BY m.id LIMIT ?3",
    )?;
    let mut rows = stmt.query(params![source, after, limit as i64])?;
    let (mut n, mut last) = (0, after);
    while let Some(r) = rows.next()? {
        n += 1;
        last = r.get(0)?;
        let path: Option<String> = r.get(2)?;
        let who = path.as_deref().and_then(crate::artifacts::user_of);
        match r.get::<_, Option<String>>(1)?.filter(|d| !d.is_empty()) {
            Some(date) => out.push(kind, last, &date, false, &who, now),
            None => out.undated += 1,
        }
    }
    Ok((n, (0, last)))
}

fn read_messages(
    conn: &Connection,
    source: i64,
    after: i64,
    limit: usize,
    now: i64,
    out: &mut Rows,
) -> Result<Read, CaseError> {
    let (sent, call) = (out.kind("messenger.sent"), out.kind("messenger.call"));
    let mut stmt = conn.prepare_cached(
        // `CROSS JOIN`: by the messages' ids, a page reads no more than itself.
        "SELECT m.id, m.sent, m.kind = 'call', f.path FROM messenger_message m
         CROSS JOIN messenger_chat c ON c.id = m.chat_id
         CROSS JOIN messenger_account a ON a.id = c.account_id
         LEFT JOIN file_ref f ON f.id = a.file_id
         WHERE a.source_id = ?1 AND m.id > ?2 AND m.deleted_on IS NULL
           AND c.deleted_on IS NULL AND a.deleted_on IS NULL
         ORDER BY m.id LIMIT ?3",
    )?;
    let mut rows = stmt.query(params![source, after, limit as i64])?;
    let (mut n, mut last) = (0, after);
    while let Some(r) = rows.next()? {
        n += 1;
        last = r.get(0)?;
        let kind = if r.get::<_, bool>(2)? { call } else { sent };
        let path: Option<String> = r.get(3)?;
        let who = path.as_deref().and_then(crate::artifacts::user_of);
        match r.get::<_, Option<String>>(1)?.filter(|d| !d.is_empty()) {
            Some(date) => out.push(kind, last, &date, false, &who, now),
            None => out.undated += 1,
        }
    }
    Ok((n, (0, last)))
}

/// `(local, ts, ns, type, ref, source, who)`: the order of the index first.
type Event = (bool, i64, u32, i64, i64, i64, i64);

/// The writing side of a build.
pub struct Builder {
    conn: Connection,
    types: HashMap<String, i64>,
    who: HashMap<String, i64>,
    part: Option<Writing>,
}

struct Writing {
    source: i64,
    family: Family,
    stamp: String,
    head: String,
    pending: Vec<Event>,
    slots: HashMap<(bool, i64, i64, i64), u64>,
    events: u64,
    odd: u64,
    undated: u64,
}

impl Builder {
    pub fn new(index: &Index) -> Result<Builder, CaseError> {
        let conn = super::connect(&index.path)?;
        // Pages written again while a part is built stay in memory.
        conn.pragma_update(None, "cache_size", -128 * 1024)?;
        // Derived data: an index lost to a power cut is built again.
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(Builder {
            conn,
            types: HashMap::new(),
            who: HashMap::new(),
            part: None,
        })
    }

    /// Starts a part again from nothing. Under the case's lock: the stamp it
    /// writes there is dropped by whatever changes the rows meanwhile.
    pub fn begin(
        &mut self,
        case: &Connection,
        source: i64,
        family: Family,
    ) -> Result<(), CaseError> {
        self.abandon();
        let (_, head) = head(case, source, family)?;
        let stamp: String =
            case.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?;
        case.execute(
            "INSERT INTO timeline_source (source_id, family, stamp) VALUES (?1, ?2, ?3)
             ON CONFLICT (source_id, family) DO UPDATE SET stamp = excluded.stamp",
            params![source, family.as_str(), stamp],
        )?;
        self.part = Some(Writing {
            source,
            family,
            stamp,
            head,
            pending: Vec::new(),
            slots: HashMap::new(),
            events: 0,
            odd: 0,
            undated: 0,
        });
        Ok(())
    }

    /// Removes what the index had of the part (a pass over it: not under the
    /// case's lock).
    pub fn clear(&mut self) -> Result<(), CaseError> {
        let Some(part) = &self.part else {
            return Ok(());
        };
        let (source, family) = (part.source, part.family);
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let had: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM coverage WHERE source = ?1 AND family = ?2)",
            params![source, family.as_str()],
            |r| r.get(0),
        )?;
        if had {
            self.forget(&[source], Some(family))?;
        }
        Ok(())
    }

    fn forget(&self, sources: &[i64], family: Option<Family>) -> Result<(), CaseError> {
        let types: Vec<i64> = {
            let mut stmt = self.conn.prepare("SELECT id, name FROM etype")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|(_, name)| family.is_none_or(|f| Family::of_type(name) == f))
                .map(|(id, _)| id)
                .collect()
        };
        let of = format!(
            "source IN ({}) AND type IN ({})",
            super::query::ids(sources),
            super::query::ids(&types)
        );
        self.conn.execute_batch(&format!(
            "DELETE FROM event WHERE {of}; DELETE FROM slot WHERE {of}; DELETE FROM odd WHERE {of};"
        ))?;
        for source in sources {
            self.conn.execute(
                "DELETE FROM coverage WHERE source = ?1 AND (?2 IS NULL OR family = ?2)",
                params![source, family.map(Family::as_str)],
            )?;
        }
        Ok(())
    }

    /// Removes the sources that are no longer in the case.
    pub fn keep_only(&mut self, live: &[i64]) -> Result<(), CaseError> {
        self.abandon();
        let gone: Vec<i64> = {
            let mut stmt = self.conn.prepare("SELECT DISTINCT source FROM coverage")?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|s| !live.contains(s))
                .collect()
        };
        if gone.is_empty() {
            return Ok(());
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let done = self.forget(&gone, None).and_then(|()| {
            // And the users only they had.
            let orphans = "DELETE FROM who WHERE id NOT IN (SELECT who FROM slot)";
            self.conn.execute(orphans, [])?;
            self.who.clear();
            bump(&self.conn)?;
            Ok(self.conn.execute_batch("COMMIT")?)
        });
        // The file itself keeps nothing of them -- or, someone writing to it, only until
        // its pages are used again.
        let _ = (self.conn).execute_batch(if done.is_ok() { "VACUUM" } else { "ROLLBACK" });
        done
    }

    /// Adds a chunk to the part.
    pub fn add(&mut self, rows: Rows) -> Result<(), CaseError> {
        let types: Vec<i64> = rows
            .types
            .iter()
            .map(|t| id_of(&self.conn, "etype", &mut self.types, t))
            .collect::<Result<_, _>>()?;
        let Some(part) = &mut self.part else {
            return Ok(());
        };
        part.undated += rows.undated;
        let source = part.source;
        for d in rows.dated {
            let who = match &d.who {
                Some(name) => id_of(&self.conn, "who", &mut self.who, name)?,
                None => 0,
            };
            match d.at {
                Ok(at) => {
                    part.pending
                        .push((d.local, at.ts, at.ns, types[d.kind], d.id, source, who))
                }
                Err((reason, ts)) => {
                    part.odd += self
                        .conn
                        .prepare_cached(
                            "INSERT OR IGNORE INTO odd (source, type, ref, reason, ts, local)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        )?
                        .execute(params![
                            source,
                            types[d.kind],
                            d.id,
                            reason.code(),
                            ts,
                            d.local
                        ])? as u64;
                }
            }
        }
        if part.pending.len() >= SORTED {
            write(&self.conn, part)?;
        }
        Ok(())
    }

    /// Makes the part the index's. Returns how many events it has.
    pub fn finish(&mut self) -> Result<u64, CaseError> {
        let Some(mut part) = self.part.take() else {
            return Ok(0);
        };
        let done = (|| {
            write(&self.conn, &mut part)?;
            let mut slots: Vec<_> = part.slots.iter().collect();
            slots.sort_unstable();
            let mut stmt = self.conn.prepare_cached(
                "INSERT INTO slot (local, q, source, type, who, n) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT DO UPDATE SET n = n + excluded.n",
            )?;
            for ((local, q, kind, who), n) in slots {
                stmt.execute(params![local, q, part.source, kind, who, *n as i64])?;
            }
            self.conn.execute(
                "INSERT OR REPLACE INTO coverage
                   (source, family, stamp, head, built_on, events, odd, undated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    part.source,
                    part.family.as_str(),
                    part.stamp,
                    part.head,
                    crate::dates::now(),
                    part.events as i64,
                    part.odd as i64,
                    part.undated as i64
                ],
            )?;
            bump(&self.conn)?;
            self.conn.execute_batch("COMMIT")?;
            Ok(part.events)
        })();
        if done.is_err() {
            self.rolled_back();
        }
        done
    }

    /// Leaves the part as the index had it.
    pub fn abandon(&mut self) {
        if self.part.take().is_some() {
            self.rolled_back();
        }
    }

    fn rolled_back(&mut self) {
        let _ = self.conn.execute_batch("ROLLBACK");
        // Names written in it are gone with it.
        self.types.clear();
        self.who.clear();
    }

    /// The end of a build: the planner's statistics, and the log applied.
    pub fn close(mut self) {
        self.abandon();
        let _ = self
            .conn
            .execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);");
    }
}

impl Drop for Builder {
    fn drop(&mut self) {
        self.abandon();
    }
}

/// Another revision of the index: what was read of the last one is out of date.
fn bump(conn: &Connection) -> Result<(), CaseError> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('revision', '1')
         ON CONFLICT (key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
        [],
    )?;
    Ok(())
}

fn id_of(
    conn: &Connection,
    table: &str,
    known: &mut HashMap<String, i64>,
    name: &str,
) -> Result<i64, CaseError> {
    if let Some(id) = known.get(name) {
        return Ok(*id);
    }
    conn.prepare_cached(&format!("INSERT OR IGNORE INTO {table} (name) VALUES (?1)"))?
        .execute([name])?;
    let id: i64 = conn
        .prepare_cached(&format!("SELECT id FROM {table} WHERE name = ?1"))?
        .query_row([name], |r| r.get(0))?;
    known.insert(name.to_string(), id);
    Ok(id)
}

fn write(conn: &Connection, part: &mut Writing) -> Result<(), CaseError> {
    let mut events = std::mem::take(&mut part.pending);
    events.sort_unstable();
    let mut stmt = conn.prepare_cached(
        "INSERT OR IGNORE INTO event (local, ts, ns, type, ref, source, who)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for (local, ts, ns, kind, id, source, who) in events {
        // The same date twice in one list (Prefetch) is one event.
        if stmt.execute(params![local, ts, ns, kind, id, source, who])? == 1 {
            part.events += 1;
            *part
                .slots
                .entry((local, ts.div_euclid(SLOT), kind, who))
                .or_default() += 1;
        }
    }
    Ok(())
}
