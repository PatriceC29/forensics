//! The message list of the Mail view: filtered, searched, sorted and
//! grouped into discussions here, over the case's `mail_message` rows --
//! never on the lines the web view happens to draw. A mailbox can hold
//! millions of messages: [`matching_ids`] answers with the ordered ids
//! (a few bytes a message), which the caller keeps; the view then asks for
//! the rows of whatever window it shows ([`rows_by_ids`]), so the list
//! scrolls as one continuous table with no pages.
//!
//! The filter rules are the file browser's, through
//! `artifact_query` (text contains / starts with / exactly, number and date
//! ranges, value lists, NOT, all combined, the search box over every
//! column).

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection};
use serde::Deserialize;

use super::artifact_query::{active, matches, Cell, Filter, Key, Query};
use super::mail::Scope;
use super::parts::{once, steps, Parts};
use super::CaseError;
use crate::mail::thunderbird::flags;

/// The list's columns, in display order (ids of `mail.columns.*`).
pub const COLUMNS: &[(&str, ColumnKind)] = &[
    ("subject", ColumnKind::Text),
    ("from", ColumnKind::Text),
    ("to", ColumnKind::Text),
    ("date", ColumnKind::Date),
    ("attachments", ColumnKind::Number),
    ("status", ColumnKind::Set),
    ("size", ColumnKind::Number),
    ("state", ColumnKind::Set),
    ("pgp", ColumnKind::Set),
    ("folder", ColumnKind::Text),
    ("account", ColumnKind::Text),
    ("message_id", ColumnKind::Text),
    ("file", ColumnKind::Text),
    ("offset", ColumnKind::Number),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnKind {
    Text,
    Number,
    Date,
    Set,
}

/// What the view asks for.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MailQuery {
    #[serde(flatten)]
    pub query: Query,
    /// Group into discussions (a sort shows the messages one by one; a
    /// filter or a search keeps the discussions with a match).
    pub threaded: bool,
    /// Discussions the user opened; the others show their first message.
    pub expanded: Vec<i64>,
}

/// One message of the list.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MessageRow {
    pub id: i64,
    pub source_id: i64,
    pub file_id: i64,
    pub file_path: String,
    pub file_address: Option<String>,
    pub folder_id: i64,
    pub folder_path: String,
    pub account: String,
    pub offset: i64,
    pub length: i64,
    pub seq: i64,
    pub subject: String,
    pub from_name: String,
    pub from_addr: String,
    pub to: String,
    pub cc: String,
    pub date: Option<String>,
    pub message_id: String,
    pub attachments: i64,
    pub flags: u32,
    pub deleted: bool,
    pub pgp: Option<String>,
    pub thread_id: Option<i64>,
    pub thread_depth: i64,
    /// Messages in its discussion (set on the first one).
    pub thread_count: i64,
}

impl MessageRow {
    fn sender_text(&self) -> String {
        match (self.from_name.is_empty(), self.from_addr.is_empty()) {
            (false, false) => format!("{} <{}>", self.from_name, self.from_addr),
            (true, false) => self.from_addr.clone(),
            _ => self.from_name.clone(),
        }
    }

    /// The cell of column `id`, as filters and sorts see it.
    fn cell(&self, id: &str) -> Cell {
        let text = |s: &str| {
            if s.is_empty() {
                Cell::Empty
            } else {
                Cell::Text(s.to_string())
            }
        };
        match id {
            "subject" => text(&self.subject),
            "from" => text(&self.sender_text()),
            "to" => text(&self.to),
            "date" => self.date.clone().map_or(Cell::Empty, Cell::Text),
            "attachments" => Cell::Number(self.attachments as f64),
            "status" => Cell::List(
                flags::names(self.flags)
                    .into_iter()
                    .map(String::from)
                    .collect(),
            ),
            "size" => Cell::Number(self.length as f64),
            "state" => Cell::Text(if self.deleted { "deleted" } else { "active" }.into()),
            "pgp" => self.pgp.clone().map_or(Cell::Empty, Cell::Text),
            "folder" => text(&self.folder_path),
            "account" => text(&self.account),
            "message_id" => text(&self.message_id),
            "file" => text(&self.file_path),
            "offset" => Cell::Number(self.offset as f64),
            _ => Cell::Empty,
        }
    }
}

/// The columns [`read_row`] reads, of the messages `m` that `from` gives.
fn select(from: &str) -> String {
    format!(
        "SELECT m.id, m.source_id, m.file_id, COALESCE(r.path, ''), r.address,
        m.folder_id, f.path, COALESCE(a.name, a.server_dir), m.offset, m.length, m.seq,
        COALESCE(m.subject_clear, m.subject, ''), COALESCE(m.from_name, ''), COALESCE(m.from_addr, ''),
        {to}, {cc}, m.date, COALESCE(m.message_id, ''),
        m.attachments, m.flags, m.deleted, m.pgp, m.thread_id, COALESCE(m.thread_depth, 0)
     FROM {from}
     JOIN mail_folder f ON f.id = m.folder_id
     JOIN mail_account a ON a.id = f.account_id
     JOIN file_ref r ON r.id = m.file_id",
        to = super::mail::recipients_sql("to"),
        cc = super::mail::recipients_sql("cc"),
    )
}

fn read_row(r: &rusqlite::Row) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        id: r.get(0)?,
        source_id: r.get(1)?,
        file_id: r.get(2)?,
        file_path: r.get(3)?,
        file_address: r.get(4)?,
        folder_id: r.get(5)?,
        folder_path: r.get(6)?,
        account: r.get(7)?,
        offset: r.get(8)?,
        length: r.get(9)?,
        seq: r.get(10)?,
        subject: r.get(11)?,
        from_name: r.get(12)?,
        from_addr: r.get(13)?,
        to: r.get(14)?,
        cc: r.get(15)?,
        date: r.get(16)?,
        message_id: r.get(17)?,
        attachments: r.get(18)?,
        flags: r.get::<_, i64>(19)? as u32,
        deleted: r.get::<_, i64>(20)? != 0,
        pgp: r.get(21)?,
        thread_id: r.get(22)?,
        thread_depth: r.get(23)?,
        thread_count: 0,
    })
}

/// The live folders of `scope`.
fn folders(conn: &Connection, scope: Scope) -> Result<Vec<i64>, CaseError> {
    let (cond, id) = scope.folder_condition();
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT f.id FROM mail_folder f JOIN mail_account a ON a.id = f.account_id
         WHERE f.deleted_on IS NULL AND a.deleted_on IS NULL AND {cond}"
    ))?;
    let ids = stmt.query_map(params![id], |r| r.get(0))?;
    Ok(ids.collect::<Result<_, _>>()?)
}

/// The messages `m`, a folder's in the order they are stored.
const MESSAGES: &str = "mail_message m INDEXED BY idx_mail_message_folder";

/// Messages read by a step of [`walk`] (few under test: each has ends).
const ROWS: usize = if cfg!(test) { 3 } else { 1_000 };

/// Walks the live messages of `scope`, a folder after the other: what `select`
/// says of each of [`MESSAGES`], its id first.
fn walk(
    case: Parts,
    scope: Scope,
    select: &str,
    visit: &mut dyn FnMut(&rusqlite::Row) -> rusqlite::Result<()>,
) -> Result<(), CaseError> {
    let sql = format!(
        "{select} WHERE m.folder_id = ?1 AND m.deleted_on IS NULL AND m.id > ?2
         ORDER BY m.id LIMIT {ROWS}"
    );
    let mut left = once(case, |conn| folders(conn, scope))?.into_iter();
    let (mut folder, mut after) = (left.next(), 0i64);
    steps(case, |conn| {
        let Some(id) = folder else {
            return Ok(false);
        };
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params![id, after])?;
        let mut read = 0;
        while let Some(r) = rows.next()? {
            after = r.get(0)?;
            visit(r)?;
            read += 1;
        }
        if read < ROWS {
            (folder, after) = (left.next(), 0);
        }
        Ok(true)
    })
}

/// How many live messages `scope` holds, and how many times messages changed
/// ([`super::mail::changes`]): what a kept result is checked against.
pub fn scope_state(conn: &Connection, scope: Scope) -> Result<(u64, u64), CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT COUNT(*) FROM mail_message WHERE folder_id = ?1 AND deleted_on IS NULL",
    )?;
    let mut count = 0;
    for folder in folders(conn, scope)? {
        count += stmt.query_row([folder], |r| r.get::<_, i64>(0))? as u64;
    }
    Ok((count, super::mail::changes()))
}

/// The messages a query keeps, in display order, before any discussion is
/// opened: computed once (a scan of the scope), then [`Listing::shown`] for
/// whichever discussions are open -- opening one is a filter of this list,
/// never another scan.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub ids: Vec<i64>,
    /// For a message below the first of its discussion, that discussion;
    /// `None` for one always shown.
    discussion: Vec<Option<i64>>,
}

impl Listing {
    fn flat(ids: Vec<i64>) -> Self {
        let discussion = vec![None; ids.len()];
        Self { ids, discussion }
    }

    /// The ids shown with the discussions `expanded` open.
    pub fn shown(&self, expanded: &[i64]) -> Vec<i64> {
        let open: HashSet<i64> = expanded.iter().copied().collect();
        self.ids
            .iter()
            .zip(&self.discussion)
            .filter(|(_, d)| d.is_none_or(|t| open.contains(&t)))
            .map(|(id, _)| *id)
            .collect()
    }
}

/// The ids of the messages of `scope` the query keeps, in display order.
pub fn listing(case: Parts, scope: Scope, q: &MailQuery) -> Result<Listing, CaseError> {
    let filters: Vec<&Filter> = q.query.filters.iter().filter(|f| active(f)).collect();
    let search = q.query.search.trim().to_lowercase();
    let sort = q.query.sort.as_ref().filter(|s| !s.column.is_empty());
    let every = filters.is_empty() && search.is_empty() && q.query.tags.is_empty();

    struct Kept {
        id: i64,
        date: Option<String>,
        thread: Option<i64>,
        key: Key,
    }
    let mut kept: Vec<Kept> = Vec::new();
    if !every || sort.is_some() {
        // The body is not in the table: a message whose indexed words hold the
        // search is kept too (nothing to add until "Indexer le contenu" ran).
        let words: Vec<String> = search.split_whitespace().map(|w| format!("{w}*")).collect();
        let body_hits = match words.is_empty() {
            true => HashSet::new(),
            false => super::fulltext::mail_matches(case, &words.join(" ")).unwrap_or_default(),
        };
        // Messages carrying one of the tags asked for.
        let tagged = (!q.query.tags.is_empty())
            .then(|| {
                once(case, |conn| {
                    super::item_tags::message_ids_with_tags(conn, &q.query.tags)
                })
            })
            .transpose()?;
        walk(case, scope, &select(MESSAGES), &mut |r| {
            let row = read_row(r)?;
            let found = |row: &MessageRow| {
                COLUMNS
                    .iter()
                    .any(|(c, _)| row.cell(c).text().to_lowercase().contains(&search))
                    || row.cc.to_lowercase().contains(&search)
                    || body_hits.contains(&(row.file_id, row.offset))
            };
            if tagged.as_ref().is_none_or(|t| t.contains(&row.id))
                && filters.iter().all(|f| matches(f, &row.cell(&f.column)))
                && (search.is_empty() || found(&row))
            {
                kept.push(Kept {
                    id: row.id,
                    thread: row.thread_id,
                    key: sort.map_or(Key::Empty, |s| Key::of(&row.cell(&s.column))),
                    date: row.date,
                });
            }
            Ok(())
        })?;
    } else if !q.threaded {
        let dates = format!("SELECT m.id, m.date FROM {MESSAGES}");
        walk(case, scope, &dates, &mut |r| {
            kept.push(Kept {
                id: r.get(0)?,
                date: r.get(1)?,
                thread: None,
                key: Key::Empty,
            });
            Ok(())
        })?;
    }
    if sort.is_some() || !q.threaded {
        // Natural order: date, undated last, then id.
        kept.sort_by(|a, b| {
            (a.date.is_none(), &a.date, a.id).cmp(&(b.date.is_none(), &b.date, b.id))
        });
        if let Some(s) = sort {
            kept.sort_by(|a, b| a.key.cmp(&b.key, s.desc));
        }
        return Ok(Listing::flat(kept.into_iter().map(|k| k.id).collect()));
    }
    // Discussions, newest first; each opened discussion shows all its
    // messages in walk order, the others their first. With a filter or a
    // search, the discussions holding at least one message it keeps (whole:
    // the opened one shows the context of the match).
    let hits: HashSet<i64> = kept.iter().map(|k| k.id).collect();
    let threads: HashSet<i64> = kept.iter().filter_map(|k| k.thread).collect();
    let places = format!(
        "SELECT m.id, m.thread_id, COALESCE(m.thread_pos, 0), m.thread_latest FROM {MESSAGES}"
    );
    // (its latest date, the discussion, the place in it, the message)
    let mut shown: Vec<(Option<String>, Option<i64>, i64, i64)> = Vec::new();
    walk(case, scope, &places, &mut |r| {
        let (id, thread): (i64, Option<i64>) = (r.get(0)?, r.get(1)?);
        if every || hits.contains(&id) || thread.is_some_and(|t| threads.contains(&t)) {
            shown.push((r.get(3)?, thread, r.get(2)?, id));
        }
        Ok(())
    })?;
    // Newest discussion first, whole discussions together, in walk order.
    shown.sort_by(|a, b| {
        let place = |s: &(_, Option<i64>, i64, i64)| (s.1, s.2, s.3);
        b.0.cmp(&a.0).then_with(|| place(a).cmp(&place(b)))
    });
    Ok(Listing {
        ids: shown.iter().map(|s| s.3).collect(),
        discussion: shown
            .iter()
            .map(|(_, thread, pos, _)| thread.filter(|_| *pos != 0))
            .collect(),
    })
}

/// [`listing`] with the discussions `q.expanded` opened: the ids shown, in
/// order.
pub fn matching_ids(case: Parts, scope: Scope, q: &MailQuery) -> Result<Vec<i64>, CaseError> {
    Ok(listing(case, scope, q)?.shown(&q.expanded))
}

/// The rows `ids`, in that order, with the size of each discussion they
/// open.
pub fn rows_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<MessageRow>, CaseError> {
    let sql = format!("{} WHERE m.id = ?1", select("mail_message m"));
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut count = conn.prepare_cached(
        "SELECT COUNT(*) FROM mail_message WHERE thread_id = ?1 AND deleted_on IS NULL",
    )?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let Some(mut row) = stmt.query_map(params![id], read_row)?.next().transpose()? else {
            continue;
        };
        if let Some(t) = row.thread_id {
            if t == row.id {
                row.thread_count = count.query_row([t], |r| r.get(0))?;
            }
        }
        out.push(row);
    }
    Ok(out)
}

/// One message by id (for the reader).
pub fn row(conn: &Connection, id: i64) -> Result<Option<MessageRow>, CaseError> {
    Ok(rows_by_ids(conn, &[id])?.into_iter().next())
}

/// The values of the value-list columns present in `scope` with their
/// counts (`status`, `state`, `pgp`), for the filters. One `GROUP BY` over
/// the three columns they come from: the few combinations present are
/// expanded here, no message is decoded.
pub fn column_values(
    conn: &Connection,
    scope: Scope,
) -> Result<std::collections::BTreeMap<String, Vec<(String, u64)>>, CaseError> {
    let (cond, id) = scope.condition();
    // Counted per folder from the covering index, then only the few groups
    // are joined to their folder and account (live, in the scope): the
    // messages themselves are never visited.
    let sql = format!(
        "SELECT m.flags, m.deleted, m.pgp, SUM(m.n) FROM (
           SELECT folder_id, flags, deleted, pgp, COUNT(*) AS n FROM mail_message
           WHERE deleted_on IS NULL GROUP BY folder_id, flags, deleted, pgp
         ) m
         JOIN mail_folder f ON f.id = m.folder_id JOIN mail_account a ON a.id = f.account_id
         WHERE f.deleted_on IS NULL AND a.deleted_on IS NULL AND {cond}
         GROUP BY m.flags, m.deleted, m.pgp"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut counts: HashMap<&str, HashMap<String, u64>> = HashMap::new();
    let mut rows = stmt.query(params![id])?;
    while let Some(r) = rows.next()? {
        let flags = r.get::<_, i64>(0)? as u32;
        let deleted = r.get::<_, i64>(1)? != 0;
        let pgp: Option<String> = r.get(2)?;
        let n = r.get::<_, i64>(3)? as u64;
        // A message with none of a column's values counts under "".
        let status: Vec<String> = flags::names(flags).into_iter().map(String::from).collect();
        let status = if status.is_empty() {
            vec![String::new()]
        } else {
            status
        };
        let state = if deleted { "deleted" } else { "active" }.to_string();
        let pgp = pgp.filter(|p| !p.is_empty()).unwrap_or_default();
        for v in status {
            *counts.entry("status").or_default().entry(v).or_default() += n;
        }
        *counts.entry("state").or_default().entry(state).or_default() += n;
        *counts.entry("pgp").or_default().entry(pgp).or_default() += n;
    }
    Ok(counts
        .into_iter()
        .map(|(c, m)| {
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort();
            (c.to_string(), v)
        })
        .collect())
}

/// Where message `id` sits in the plain list of `scope` (no filter, no sort,
/// no discussions: date, undated last, then id), or `None` when it isn't in
/// it. A count of the messages ahead of it, never the list itself.
pub fn position(conn: &Connection, scope: Scope, id: i64) -> Result<Option<u64>, CaseError> {
    let (cond, scope_id) = scope.condition();
    let date: Option<Option<String>> = conn
        .query_row(
            &format!(
                "SELECT m.date FROM mail_message m
                 JOIN mail_folder f ON f.id = m.folder_id
                 JOIN mail_account a ON a.id = f.account_id
                 WHERE m.deleted_on IS NULL AND f.deleted_on IS NULL AND a.deleted_on IS NULL
                   AND {cond} AND m.id = ?2"
            ),
            params![scope_id, id],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(date) = date else {
        return Ok(None);
    };
    // The folders of the scope, then each one's messages ahead of this one,
    // counted from the (folder, date, id) index.
    let folder_ids = folders(conn, scope)?;
    let live = "FROM mail_message m WHERE m.deleted_on IS NULL AND m.folder_id = ?1";
    // A dated message: the earlier dates, then the same date with a lower id.
    // An undated one comes after every dated message.
    let mut ahead = 0i64;
    match &date {
        Some(d) => {
            let mut earlier =
                conn.prepare_cached(&format!("SELECT COUNT(*) {live} AND m.date < ?2"))?;
            let mut same = conn.prepare_cached(&format!(
                "SELECT COUNT(*) {live} AND m.date = ?2 AND m.id < ?3"
            ))?;
            for f in &folder_ids {
                ahead += earlier.query_row(params![f, d], |r| r.get::<_, i64>(0))?;
                ahead += same.query_row(params![f, d, id], |r| r.get::<_, i64>(0))?;
            }
        }
        None => {
            let mut dated =
                conn.prepare_cached(&format!("SELECT COUNT(*) {live} AND m.date IS NOT NULL"))?;
            let mut undated = conn.prepare_cached(&format!(
                "SELECT COUNT(*) {live} AND m.date IS NULL AND m.id < ?2"
            ))?;
            for f in &folder_ids {
                ahead += dated.query_row(params![f], |r| r.get::<_, i64>(0))?;
                ahead += undated.query_row(params![f, id], |r| r.get::<_, i64>(0))?;
            }
        }
    }
    Ok(Some(ahead as u64))
}

#[cfg(test)]
mod tests;
