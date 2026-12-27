//! Long work on the case, done a part at a time.
//!
//! The case is one connection inside one transaction, which nothing else can
//! read beside (another connection only sees what was saved): whoever uses it
//! keeps everyone else out. A question over millions of rows, or their removal,
//! is therefore cut in steps, and whoever has the case lends it for a moment
//! ([`Parts`]) rather than for the whole of it: the windows go on answering.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

pub use rusqlite::Connection;
use rusqlite::{params_from_iter, Row, ToSql};

use super::CaseError;

/// What is done with the case in hand.
pub type Part<'a> = &'a mut dyn FnMut(&Connection) -> Result<(), CaseError>;

/// Lends the case: what it is given is run once, with the case in hand, which is
/// then given back -- to whoever waits for it before it is lent again.
pub type Parts<'a> = &'a dyn Fn(Part) -> Result<(), CaseError>;

/// How long a part keeps the case, or a step more (under test, a step each).
const HOLD: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 50 });

/// A case already in hand, as [`Parts`]: never given back in between.
pub fn in_hand(conn: &Connection) -> impl Fn(Part) -> Result<(), CaseError> + '_ {
    move |part| part(conn)
}

/// One short part, and what it gives.
pub fn once<T>(
    case: Parts,
    mut work: impl FnMut(&Connection) -> Result<T, CaseError>,
) -> Result<T, CaseError> {
    let mut out = None;
    case(&mut |conn| {
        out = Some(work(conn)?);
        Ok(())
    })?;
    out.ok_or_else(|| CaseError::Io(std::io::Error::other("the case was not lent")))
}

/// `step`, again and again until it says nothing is left (`false`), the case
/// given back every [`HOLD`].
pub fn steps(
    case: Parts,
    mut step: impl FnMut(&Connection) -> Result<bool, CaseError>,
) -> Result<(), CaseError> {
    let mut more = true;
    while more {
        case(&mut |conn| {
            let since = Instant::now();
            loop {
                more = step(conn)?;
                if !more || since.elapsed() >= HOLD {
                    return Ok(());
                }
            }
        })?;
    }
    Ok(())
}

/// `work`, for each of `items`, the case given back every [`HOLD`].
pub fn each<T>(
    case: Parts,
    items: impl IntoIterator<Item = T>,
    mut work: impl FnMut(&Connection, T) -> Result<(), CaseError>,
) -> Result<(), CaseError> {
    let mut items = items.into_iter();
    steps(case, |conn| match items.next() {
        Some(item) => work(conn, item).map(|()| true),
        None => Ok(false),
    })
}

/// Files a step of [`by_file`] is about.
const FILES: i64 = if cfg!(test) { 2 } else { 5_000 };

/// `row`, for each row that `sql` gives when asked about some of the case's files at a time: the
/// first and the last of their ids are its first two parameters, `args` the next ones.
pub(super) fn by_file(
    case: Parts,
    sql: &str,
    args: &[&dyn ToSql],
    mut row: impl FnMut(&Row) -> rusqlite::Result<()>,
) -> Result<(), CaseError> {
    let last: i64 = once(case, |conn| {
        Ok(
            conn.query_row("SELECT COALESCE(MAX(id), 0) FROM file_ref", [], |r| {
                r.get(0)
            })?,
        )
    })?;
    let mut from = 1;
    steps(case, |conn| {
        let to = from + FILES - 1;
        let ids: [&dyn ToSql; 2] = [&from, &to];
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params_from_iter(ids.iter().chain(args)))?;
        while let Some(r) = rows.next()? {
            row(r)?;
        }
        from = to + 1;
        Ok(from <= last)
    })
}

/// The files [`by_file`] finds: `sql` gives their ids.
pub(super) fn files_of(
    case: Parts,
    sql: &str,
    args: &[&dyn ToSql],
) -> Result<HashSet<i64>, CaseError> {
    let mut out = HashSet::new();
    by_file(case, sql, args, |r| {
        out.insert(r.get(0)?);
        Ok(())
    })?;
    Ok(out)
}

/// The files of `source_id` with a row `t` of `table` such as `which`, whose parameters are
/// `args`.
pub(super) fn files_with(
    case: Parts,
    source_id: i64,
    table: &str,
    which: &str,
    args: &[&dyn ToSql],
) -> Result<HashSet<i64>, CaseError> {
    let args: Vec<&dyn ToSql> = [&source_id as &dyn ToSql]
        .into_iter()
        .chain(args.iter().copied())
        .collect();
    files_of(
        case,
        &format!(
            "SELECT f.id FROM file_ref f INDEXED BY idx_file_ref_kind
             CROSS JOIN {table} t ON t.file_id = f.id
             WHERE f.id BETWEEN ?1 AND ?2 AND f.source_id = ?3 AND f.is_dir = 0 AND {which}"
        ),
        &args,
    )
}

/// The algorithms of what `table` keeps of the case's files, each with how many files.
pub(super) fn algorithms_of(case: Parts, table: &str) -> Result<Vec<(String, u64)>, CaseError> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    by_file(
        case,
        &format!(
            "SELECT t.algorithm, COUNT(DISTINCT t.file_id)
             FROM {table} t CROSS JOIN file_ref f ON f.id = t.file_id
             WHERE t.file_id BETWEEN ?1 AND ?2 AND t.deleted_on IS NULL AND f.deleted_on IS NULL
             GROUP BY t.algorithm"
        ),
        &[],
        |r| {
            *out.entry(r.get(0)?).or_default() += r.get::<_, i64>(1)? as u64;
            Ok(())
        },
    )?;
    Ok(out.into_iter().collect())
}

/// Removes what a comparison found of the files of `source_id` that `table` keeps nothing of by
/// one of `algorithms` any more: `distance`, `NULL` for a digest, `NOT NULL` for a perceptual
/// hash. A comparison replaces the others file by file: one cut short leaves each file its new
/// or its old result.
pub(super) fn clear_matches(
    case: Parts,
    source_id: i64,
    table: &str,
    algorithms: &[String],
    distance: &str,
) -> Result<(), CaseError> {
    let marks = vec!["?"; algorithms.len()].join(",");
    let mut args: Vec<&dyn ToSql> = vec![&source_id];
    args.extend(algorithms.iter().map(|a| a as &dyn ToSql));
    by_file(
        case,
        &format!(
            "DELETE FROM file_hash_match
             WHERE file_id BETWEEN ?1 AND ?2 AND distance IS {distance}
               AND (SELECT source_id FROM file_ref WHERE id = file_hash_match.file_id) = ?3
               AND NOT EXISTS (SELECT 1 FROM {table} t
                               WHERE t.file_id = file_hash_match.file_id
                                 AND t.deleted_on IS NULL AND t.algorithm IN ({marks}))"
        ),
        &args,
        |_| Ok(()),
    )
}

/// The values of `column`, which an index of `table` begins with: the start of a query on `each(v)`
/// that looks for the next value again and again -- a table of millions of rows has few files.
pub(super) fn distinct(table: &str, column: &str) -> String {
    format!(
        "WITH RECURSIVE each(v) AS (
             SELECT MIN({column}) FROM {table}
             UNION ALL
             SELECT (SELECT MIN({column}) FROM {table} WHERE {column} > v) FROM each
             WHERE v IS NOT NULL
         )"
    )
}

/// `... IN {LISTED}`: the ids given as the statement's one parameter, `?1` ([`listed`]). Never a
/// parameter for each source: a folder has one for each of its files, and SQLite takes 32,766
/// parameters at most -- a folder of 20,000 files could not be removed.
pub(super) const LISTED: &str = "(SELECT value FROM json_each(?1))";

/// `ids`, as [`LISTED`] reads them.
pub(super) fn listed(ids: &[i64]) -> String {
    serde_json::to_string(ids).unwrap_or_default()
}

/// Rows removed by a step ([`remove_some`]).
pub(super) const REMOVED: usize = if cfg!(test) { 2 } else { 2_000 };

/// Removes some of the rows of `table` whose ids `which` lists: whether there was
/// any. A step of [`steps`].
pub(super) fn remove_some(
    conn: &Connection,
    table: &str,
    which: &str,
    args: impl rusqlite::Params,
) -> Result<bool, CaseError> {
    let sql = format!("DELETE FROM {table} WHERE id IN ({which} LIMIT {REMOVED})");
    Ok(conn.prepare_cached(&sql)?.execute(args)? > 0)
}
