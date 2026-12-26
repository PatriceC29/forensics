//! A table read whole as rows of named columns: what the readers of an
//! application's own database (a calendar, Apple Mail's index, a messenger's
//! store) go through, with the small accessors they share.

use super::{table_columns, Database, Object, Value};
use crate::job::left_out;

/// Rows read per table at most, unless the reader asks for more.
pub(crate) const MAX_ROWS: usize = 500_000;
/// Characters of a text kept, unless the reader asks for more.
pub(crate) const MAX_TEXT: usize = 32 * 1024;

/// A row: its values, and the table's column names (shared by all its rows).
pub(crate) struct Row {
    cols: std::sync::Arc<[String]>,
    values: Vec<Value>,
}

impl Row {
    /// The table's column names.
    pub(crate) fn columns(&self) -> &[String] {
        &self.cols
    }

    /// A row made of named values (a reader that gives a legacy table the shape of its newer one).
    pub(crate) fn from_pairs(pairs: Vec<(&str, Value)>) -> Row {
        Row {
            cols: pairs.iter().map(|(c, _)| (*c).to_string()).collect(),
            values: pairs.into_iter().map(|(_, v)| v).collect(),
        }
    }

    pub(crate) fn get(&self, col: &str) -> Option<&Value> {
        self.values.get(self.cols.iter().position(|c| c == col)?)
    }
}

pub(crate) fn table_rows(db: &Database, name: &str) -> Vec<Row> {
    table_rows_keyed(db, name, None)
}

/// [`table_rows`]; `key` is the column that aliases the rowid (`INTEGER PRIMARY
/// KEY`: SQLite stores it as NULL and keeps the value as the row's id).
pub(crate) fn table_rows_keyed(db: &Database, name: &str, key: Option<&str>) -> Vec<Row> {
    table_rows_up_to(db, name, key, MAX_ROWS)
}

/// [`table_rows_keyed`], at most `max_rows` of them.
pub(crate) fn table_rows_up_to(
    db: &Database,
    name: &str,
    key: Option<&str>,
    max_rows: usize,
) -> Vec<Row> {
    let mut out = Vec::new();
    each_row(db, name, key, max_rows, &mut |r| out.push(r));
    out
}

/// The rows of a table handed to `f` one at a time, at most `max_rows` of them
/// (said when there are more, like what is damaged: [`left_out`]):
/// for a table read only to be summed up (receipts, reactions), whose rows need
/// not all be held at once. `key` as in [`table_rows_keyed`].
pub(crate) fn each_row(
    db: &Database,
    name: &str,
    key: Option<&str>,
    max_rows: usize,
    f: &mut dyn FnMut(Row),
) {
    let Some(table) = table_named(db, name) else {
        return;
    };
    let cols: std::sync::Arc<[String]> = table_columns(&table.sql).into();
    let key = key.and_then(|k| cols.iter().position(|c| c.eq_ignore_ascii_case(k)));
    each_values(db, &table, max_rows, &mut |rowid, mut values| {
        if let (Some(k), Some(rowid)) = (key, rowid) {
            if matches!(values.get(k), Some(Value::Null)) {
                values[k] = Value::Int(rowid);
            }
        }
        f(Row {
            cols: cols.clone(),
            values,
        });
    });
}

/// The table `name`; a list of tables that cannot be read is said, not taken for
/// a base without it.
pub(crate) fn table_named(db: &Database, name: &str) -> Option<Object> {
    db.table(name).unwrap_or_else(|e| {
        left_out(format!("{name}: {e}"));
        None
    })
}

/// The rows of `table` as they are stored, handed to `f`: at most `max_rows`,
/// said when there are more, like a table that cannot be read.
pub(crate) fn each_values(
    db: &Database,
    table: &Object,
    max_rows: usize,
    f: &mut dyn FnMut(Option<i64>, Vec<Value>),
) {
    let (mut seen, mut more) = (0usize, false);
    db.read(table, &mut |rowid, values| {
        if seen == max_rows {
            more = true;
            return false;
        }
        f(rowid, values);
        seen += 1;
        true
    });
    if more {
        let name = &table.name;
        left_out(format!("{name}: only its first {max_rows} rows were read"));
    }
}

/// The rows of `name` that were deleted and are still in the file (free blocks,
/// unallocated space, free pages), at most `max_rows`, each with where it was
/// found: `free block`, `unallocated` or `free page`. `key` as in
/// [`table_rows_keyed`]. What cannot be carved gives none: a reader loses only
/// these rows, never the live ones.
pub(crate) fn deleted_rows(
    db: &Database,
    name: &str,
    key: Option<&str>,
    max_rows: usize,
) -> Vec<(Row, &'static str)> {
    let Ok(Some(table)) = db.table(name) else {
        return Vec::new();
    };
    let cols: std::sync::Arc<[String]> = table_columns(&table.sql).into();
    let key = key.and_then(|k| cols.iter().position(|c| c.eq_ignore_ascii_case(k)));
    db.recover(&table)
        .unwrap_or_default()
        .into_iter()
        .take(max_rows)
        .map(|gone| {
            let mut values = gone.values;
            if let (Some(k), Some(rowid)) = (key, gone.rowid) {
                if matches!(values.get(k), Some(Value::Null)) {
                    values[k] = Value::Int(rowid);
                }
            }
            let origin = match gone.origin {
                "freeblock" => "free block",
                other => other,
            };
            (
                Row {
                    cols: cols.clone(),
                    values,
                },
                origin,
            )
        })
        .collect()
}

/// The rows of `name` the write-ahead log held in its **earlier frames** (a row since deleted, or since
/// rewritten), at most `max_rows`, each with its origin (`log history`, `log history, deleted`). `key`
/// as in [`table_rows_keyed`]. The caller keeps those the table does not hold now: a row still there
/// shows twice, once as it is and once as it was.
pub(crate) fn history_rows(
    db: &Database,
    name: &str,
    key: Option<&str>,
    max_rows: usize,
) -> Vec<(Row, &'static str)> {
    let Ok(Some(table)) = db.table(name) else {
        return Vec::new();
    };
    let cols: std::sync::Arc<[String]> = table_columns(&table.sql).into();
    let key = key.and_then(|k| cols.iter().position(|c| c.eq_ignore_ascii_case(k)));
    db.recover_history(&table)
        .unwrap_or_default()
        .into_iter()
        .take(max_rows)
        .map(|gone| {
            let mut values = gone.values;
            if let (Some(k), Some(rowid)) = (key, gone.rowid) {
                if matches!(values.get(k), Some(Value::Null)) {
                    values[k] = Value::Int(rowid);
                }
            }
            (
                Row {
                    cols: cols.clone(),
                    values,
                },
                gone.origin,
            )
        })
        .collect()
}

/// A value as trimmed text (`None` when empty or NULL), at most `max` characters.
pub(crate) fn text_of(v: Option<&Value>, max: usize) -> Option<String> {
    let s = match v? {
        Value::Text(t) => t.clone(),
        Value::Blob(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Int(i) => i.to_string(),
        Value::Real(r) => r.to_string(),
        Value::Null => return None,
    };
    let s = s.trim().trim_end_matches('\0');
    (!s.is_empty()).then(|| s.chars().take(max).collect())
}

pub(crate) fn int(r: &Row, col: &str) -> Option<i64> {
    match r.get(col)? {
        Value::Int(i) => Some(*i),
        _ => None,
    }
}

pub(crate) fn real(r: &Row, col: &str) -> Option<f64> {
    match r.get(col)? {
        Value::Real(f) => Some(*f),
        Value::Int(i) => Some(*i as f64),
        _ => None,
    }
}

pub(crate) fn blob<'a>(r: &'a Row, col: &str) -> Option<&'a [u8]> {
    r.get(col)?.as_blob()
}

pub(crate) fn text(r: &Row, col: &str) -> Option<String> {
    text_of(r.get(col), MAX_TEXT)
}
