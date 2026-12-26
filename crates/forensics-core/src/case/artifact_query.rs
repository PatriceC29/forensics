//! The "Windows" artefact tables, filtered, searched and sorted here rather
//! than in the web view: an event log alone can be millions of rows, which
//! neither the IPC nor the page should carry whole. The rules are the file
//! browser's (`ui/src/utils/fsColumns.ts`: `matches`, `textMatches`,
//! `compareValues`), ported one for one so a filter means the same thing in
//! both places: text contains / starts with / is exactly (with `*` / `?`
//! wildcards), number and date ranges, value lists (an exclusion), each
//! invertible with `not`, all combined.
//!
//! A query reads the kind's live rows once, streamed (straight through the
//! table for a big kind, otherwise those the `(kind, deleted_on, occurred,
//! source_id)` index lists), keeping only each kept row's id and its sort
//! key, then puts them in the natural order (date, then id -- from the index
//! alone); it answers with the ordered ids, which the caller keeps to fetch
//! one page of rows at a time ([`rows_by_ids`]). Only the columns a filter
//! or a sort names are taken out of a row's JSON, by SQLite; the search
//! alone reads the whole JSON, of rows whose text contains it.
//!
//! **All of it a part at a time** ([`super::parts`]), the sort with the case
//! given back: what a query found holds only if the rows are still as they were
//! when it began ([`kind_state`]), which its caller checks.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::Value;

use super::parts::{once, steps, Parts};
use super::windows_artifacts::{origin_path_sql, stored_data, StoredArtifact};
use super::CaseError;
use crate::artifacts::ColKind;

/// A column's filter, as the table sends it (`ColumnFilter` in
/// `fsColumns.ts`, plus the column it applies to).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Filter {
    pub column: String,
    /// `text`, `number` (also `size`), `date`, `set`.
    pub kind: String,
    pub text: String,
    /// `contains` (default), `starts`, `exact`.
    pub mode: Option<String>,
    /// Several terms (one per line): `any` (default, OR) or `all` (AND).
    pub combine: Option<String>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub from: String,
    pub to: String,
    pub excluded: Vec<String>,
    /// A `set` filter that keeps only these values (`''` for an empty cell): a
    /// value met later is hidden, which an exclusion would show. When there,
    /// `excluded` is not used.
    pub included: Option<Vec<String>>,
    pub not: bool,
    /// `text` compiled once, not once per row.
    #[serde(skip)]
    terms: std::sync::OnceLock<Terms>,
}

impl Filter {
    fn terms(&self) -> &Terms {
        self.terms.get_or_init(|| {
            Terms::new(
                &self.text,
                self.mode.as_deref().unwrap_or("contains"),
                self.combine.as_deref() == Some("all"),
            )
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Sort {
    pub column: String,
    pub desc: bool,
}

/// What the table asks for.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Query {
    pub filters: Vec<Filter>,
    /// Kept when any column's text contains it (case-insensitive).
    pub search: String,
    /// Kept too when a column says one of these: the application's own words `search` stands for,
    /// which the interface shows in its language.
    pub words: Vec<String>,
    pub sort: Option<Sort>,
    /// Kept when carrying any of these tags (none: no tag filter).
    pub tags: Vec<i64>,
    /// Only this source's rows (a phone backup's node of the tree).
    pub source: Option<i64>,
    /// None of these sources' rows: the case's lists leave out what is listed
    /// under a phone backup's own node.
    pub exclude_sources: Vec<i64>,
}

/// A cell's value: what sorting and filtering go by (`CellValue`).
#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Empty,
    Text(String),
    Number(f64),
    List(Vec<String>),
}

impl Cell {
    pub(crate) fn text(&self) -> String {
        match self {
            Cell::Empty => String::new(),
            Cell::Text(t) => t.clone(),
            Cell::Number(n) => number_text(*n),
            Cell::List(l) => l.join(" "),
        }
    }

    pub(crate) fn values(&self) -> Vec<String> {
        match self {
            Cell::Empty => Vec::new(),
            Cell::Text(t) if t.is_empty() => Vec::new(),
            Cell::List(l) => l.clone(),
            other => vec![other.text()],
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Cell::Empty => true,
            Cell::Text(t) => t.is_empty(),
            Cell::List(l) => l.is_empty(),
            Cell::Number(_) => false,
        }
    }
}

/// A number as JavaScript's `String(n)` writes it (an integer without `.0`).
fn number_text(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

/// The columns other than the catalogue's, common to every artefact. The prefix keeps them apart from an artefact's
/// own (thirty have a `source`, a `user` or an `origin`): `source` is what a battery level was read from,
/// `row.source` the source of the case.
const USER: &str = "row.user";
const SOURCE: &str = "row.source";
const ORIGIN: &str = "row.origin";
const LOCATOR: &str = "row.locator";

/// One row, as far as the query needs it: its columns are parsed from the
/// stored JSON only when something asks for one.
struct Scanned<'a> {
    user: Option<String>,
    source: &'a str,
    origin: Option<String>,
    locator: Option<String>,
    raw: Option<String>,
    data: std::cell::OnceCell<serde_json::Map<String, Value>>,
    /// The columns SQLite took out of the JSON (`data -> '$.col'`), and
    /// their values: what a filter or a sort reads without parsing the
    /// whole row.
    names: &'a [&'a str],
    extracted: Vec<Option<Value>>,
}

impl Scanned<'_> {
    fn data(&self) -> &serde_json::Map<String, Value> {
        self.data.get_or_init(|| {
            self.raw
                .as_deref()
                .and_then(|d| serde_json::from_str(d).ok())
                .unwrap_or_default()
        })
    }
}

fn cell(row: &Scanned, column: &str, kinds: &HashMap<&str, ColKind>) -> Cell {
    let opt = |v: &Option<String>| v.clone().map_or(Cell::Empty, Cell::Text);
    match column {
        USER => opt(&row.user),
        SOURCE => Cell::Text(row.source.to_string()),
        ORIGIN => opt(&row.origin),
        LOCATOR => opt(&row.locator),
        _ => match row.names.iter().position(|n| *n == column) {
            Some(i) => value_cell(row.extracted[i].as_ref(), column, kinds),
            None => value_cell(row.data().get(column), column, kinds),
        },
    }
}

/// A stored column value as a cell.
fn value_cell(value: Option<&Value>, column: &str, kinds: &HashMap<&str, ColKind>) -> Cell {
    match value {
        None | Some(Value::Null) => Cell::Empty,
        Some(Value::Array(items)) => Cell::List(
            items
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect(),
        ),
        Some(Value::Number(n)) if kinds.get(column) == Some(&ColKind::Number) => {
            n.as_f64().map_or(Cell::Empty, Cell::Number)
        }
        Some(Value::String(s)) => Cell::Text(s.clone()),
        Some(other) => Cell::Text(other.to_string()),
    }
}

/// `text` matching `pattern`, case-insensitive (`textMatches`): one term per
/// line, any of them (all, with `all`) having to match. A term is a regular
/// expression when it starts with `re:`; otherwise without wildcards a
/// "contains" only has to find it, else the whole value must match (`starts`:
/// its beginning).
pub fn text_matches(pattern: &str, text: &str, mode: &str) -> bool {
    Terms::new(pattern, mode, false).matches(text)
}

/// A text filter's terms, compiled.
#[derive(Debug, Clone, Default)]
struct Terms {
    terms: Vec<Term>,
    all: bool,
}

#[derive(Debug, Clone)]
enum Term {
    /// Lower-cased; `wild` when it holds `*` or `?`.
    Text {
        chars: Vec<char>,
        wild: bool,
        mode: Mode,
    },
    /// `None`: an expression that does not compile, which matches nothing.
    Regex(Option<regex::Regex>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Contains,
    Starts,
    Exact,
}

/// More terms than any filter needs, bounding what a pasted list compiles.
const MAX_TERMS: usize = 256;

impl Terms {
    fn new(pattern: &str, mode: &str, all: bool) -> Terms {
        let mode = match mode {
            "starts" => Mode::Starts,
            "exact" => Mode::Exact,
            _ => Mode::Contains,
        };
        let terms = pattern
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(MAX_TERMS)
            .map(|line| match line.strip_prefix("re:") {
                Some(re) => Term::Regex(
                    regex::RegexBuilder::new(re.trim())
                        .case_insensitive(true)
                        .build()
                        .ok(),
                ),
                None => {
                    let lower = line.to_lowercase();
                    Term::Text {
                        wild: lower.contains(['*', '?']),
                        chars: lower.chars().collect(),
                        mode,
                    }
                }
            })
            .collect();
        Terms { terms, all }
    }

    fn matches(&self, text: &str) -> bool {
        if self.terms.is_empty() {
            return true;
        }
        let lower = text.to_lowercase();
        let hit = |t: &Term| match t {
            Term::Regex(re) => re.as_ref().is_some_and(|re| re.is_match(text)),
            Term::Text { chars, wild, mode } => {
                if !wild && *mode == Mode::Contains {
                    let p: String = chars.iter().collect();
                    return lower.contains(&p);
                }
                let t: Vec<char> = lower.chars().collect();
                glob(chars, &t, *mode == Mode::Starts)
            }
        };
        if self.all {
            self.terms.iter().all(hit)
        } else {
            self.terms.iter().any(hit)
        }
    }
}

/// `*` (any run) and `?` (one character) over the whole of `t`, or only its
/// start (`prefix`). Iterative, linear backtracking on the last `*`.
fn glob(p: &[char], t: &[char], prefix: bool) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pi == p.len() && (prefix || ti == t.len()) {
            return true;
        }
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
            continue;
        }
        if ti < t.len() && pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
            continue;
        }
        match star {
            Some((sp, st)) if st < t.len() => {
                star = Some((sp, st + 1));
                pi = sp + 1;
                ti = st + 1;
            }
            _ => return false,
        }
    }
}

/// A date bound as comparable text (`dateBound`).
fn date_bound(value: &str, end: bool) -> String {
    let v = value.trim().replace('T', " ");
    match v.chars().count() {
        10 => format!("{v}{}", if end { " 23:59:59" } else { " 00:00:00" }),
        16 => format!("{v}{}", if end { ":59" } else { ":00" }),
        _ => v,
    }
}

fn looks_like_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

/// Whether `value` passes `f` (`matches`).
pub fn matches(f: &Filter, value: &Cell) -> bool {
    plain_matches(f, value) != f.not
}

fn plain_matches(f: &Filter, value: &Cell) -> bool {
    match f.kind.as_str() {
        "text" => f.terms().matches(&value.text()),
        "number" | "size" => match value {
            Cell::Number(n) => f.min.is_none_or(|m| *n >= m) && f.max.is_none_or(|m| *n <= m),
            _ => f.min.is_none() && f.max.is_none(),
        },
        "date" => match value {
            Cell::Text(s) if looks_like_date(s) => {
                let shown: String = s.chars().take(19).collect();
                (f.from.is_empty() || shown >= date_bound(&f.from, false))
                    && (f.to.is_empty() || shown <= date_bound(&f.to, true))
            }
            _ => f.from.is_empty() && f.to.is_empty(),
        },
        "set" if f.included.is_some() => {
            let kept = f.included.as_deref().unwrap_or_default();
            let values = value.values();
            if values.is_empty() {
                kept.iter().any(String::is_empty)
            } else {
                values.iter().any(|v| kept.contains(v))
            }
        }
        "set" => {
            let values = value.values();
            if values.is_empty() {
                !f.excluded.iter().any(String::is_empty)
            } else {
                // Excluding a value hides every row that has it (an OR among
                // the excluded ones), as the interface's `matches` does.
                !values.iter().any(|v| f.excluded.contains(v))
            }
        }
        _ => true,
    }
}

/// Whether a filter restricts anything (`isActive`).
pub(crate) fn active(f: &Filter) -> bool {
    match f.kind.as_str() {
        "text" => !f.text.trim().is_empty(),
        "number" | "size" => f.min.is_some() || f.max.is_some(),
        "date" => !f.from.is_empty() || !f.to.is_empty(),
        "set" => f.included.is_some() || !f.excluded.is_empty(),
        _ => false,
    }
}

/// Orders two cells, ascending (`compareValues`): an empty one always
/// last; numbers by value; text case-insensitively with digit runs compared
/// as numbers (`Intl.Collator`'s `numeric`; its accent folding isn't
/// reproduced).
pub fn compare(a: &Cell, b: &Cell, desc: bool) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        _ => {}
    }
    let c = match (a, b) {
        (Cell::Number(x), Cell::Number(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        _ => {
            let join = |c: &Cell| match c {
                Cell::List(l) => l.join(" ; "),
                other => other.text(),
            };
            natural(&join(a), &join(b))
        }
    };
    if desc {
        c.reverse()
    } else {
        c
    }
}

fn natural(a: &str, b: &str) -> Ordering {
    natural_lower(&fold(a), &fold(b))
}

/// Lower-cased with accented Latin letters taken to their base letter
/// (`é` -> `e`, `ß` -> `ss`): what `Intl.Collator`'s base sensitivity does
/// for the sort of the file browser. Latin-1 and Latin Extended-A, the
/// letters of the languages Windows logs and file names are written in.
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match c {
            'à'..='å' | 'ā' | 'ă' | 'ą' => out.push('a'),
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
            'ď' | 'đ' => out.push('d'),
            'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => out.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => out.push('i'),
            'ĵ' => out.push('j'),
            'ķ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
            'ñ' | 'ń' | 'ņ' | 'ň' => out.push('n'),
            'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => out.push('o'),
            'ŕ' | 'ŗ' | 'ř' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' => out.push('s'),
            'ţ' | 'ť' | 'ŧ' => out.push('t'),
            'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => out.push('u'),
            'ŵ' => out.push('w'),
            'ý' | 'ÿ' | 'ŷ' => out.push('y'),
            'ź' | 'ż' | 'ž' => out.push('z'),
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            other => out.push(other),
        }
    }
    out
}

/// [`natural`] over texts already lower-cased: byte by byte (UTF-8 keeps
/// code point order), a run of ASCII digits compared as a number. No
/// allocation -- a sort calls it millions of times.
fn natural_lower(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let (x, y) = (a[i], b[j]);
        if x.is_ascii_digit() && y.is_ascii_digit() {
            let run = |s: &[u8], mut k: usize| {
                while k < s.len() && s[k] == b'0' {
                    k += 1;
                }
                let start = k;
                while k < s.len() && s[k].is_ascii_digit() {
                    k += 1;
                }
                (start, k)
            };
            let ((xs, xe), (ys, ye)) = (run(a, i), run(b, j));
            let o = (xe - xs)
                .cmp(&(ye - ys))
                .then_with(|| a[xs..xe].cmp(&b[ys..ye]));
            if o != Ordering::Equal {
                return o;
            }
            i = xe;
            j = ye;
        } else if x != y {
            return x.cmp(&y);
        } else {
            i += 1;
            j += 1;
        }
    }
    (a.len() - i).cmp(&(b.len() - j))
}

/// A cell made ready for sorting once: [`compare`]'s order, without
/// lower-casing both texts at every comparison (a sort makes millions).
pub(crate) enum Key {
    Empty,
    Number(f64, String),
    Text(String),
}

impl Key {
    pub(crate) fn of(c: &Cell) -> Key {
        if c.is_empty() {
            return Key::Empty;
        }
        match c {
            Cell::Number(n) => Key::Number(*n, number_text(*n)),
            Cell::List(l) => Key::Text(fold(&l.join(" ; "))),
            other => Key::Text(fold(&other.text())),
        }
    }

    pub(crate) fn cmp(&self, other: &Key, desc: bool) -> Ordering {
        let text = |k: &Key| -> String {
            match k {
                Key::Number(_, t) | Key::Text(t) => t.clone(),
                Key::Empty => String::new(),
            }
        };
        let c = match (self, other) {
            (Key::Empty, Key::Empty) => return Ordering::Equal,
            (Key::Empty, _) => return Ordering::Greater,
            (_, Key::Empty) => return Ordering::Less,
            (Key::Number(x, _), Key::Number(y, _)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
            (Key::Text(x), Key::Text(y)) => natural_lower(x, y),
            (a, b) => natural_lower(&text(a), &text(b)),
        };
        if desc {
            c.reverse()
        } else {
            c
        }
    }
}

/// The catalogue columns of `kind`, with their kinds.
fn column_kinds(kind: &str) -> HashMap<&'static str, ColKind> {
    crate::artifacts::definition(kind)
        .map(|d| d.columns.iter().map(|c| (c.id, c.kind)).collect())
        .unwrap_or_default()
}

/// The names of the case's live sources (a source's artefacts are shown
/// while it is).
fn live_sources(conn: &Connection) -> Result<HashMap<i64, String>, CaseError> {
    let mut stmt = conn.prepare("SELECT id, display_name FROM source WHERE deleted_on IS NULL")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Rows of a deleted source are left out.
const LIVE: &str = "w.kind = ?1 AND w.deleted_on IS NULL
    AND w.source_id NOT IN (SELECT id FROM source WHERE deleted_on IS NOT NULL)";

/// Rows of the table read by a step of [`scan`] (few under test: each has ends).
const ROWS: usize = if cfg!(test) { 3 } else { 1_000 };
/// Rows of the index read by a step of [`each_id`].
const IDS: usize = if cfg!(test) { 3 } else { 10_000 };

/// Walks the live rows of `kind`, in no particular order (the caller sorts),
/// handing each to `visit` with its id and source; `need_data`: whether its whole
/// stored JSON is read, `extract`: the columns taken out of it by SQLite
/// instead, `need_common`: whether the user, origin and locator are read.
///
/// A kind that is a good part of the table is read straight through it,
/// in storage order: going through the index reaches its rows in date
/// order, jumping around the file -- measured 4x slower over 500 000 rows. The
/// rows of another are read by id, in the order of the table too.
fn scan(
    case: Parts,
    kind: &str,
    need_data: bool,
    need_common: bool,
    extract: &[&str],
    visit: &mut dyn FnMut(i64, i64, Scanned),
) -> Result<(), CaseError> {
    let kinds = column_kinds(kind);
    let (sources, through) = once(case, |conn| {
        let (rows, _) = kind_state(conn, kind)?;
        let sql = "SELECT COALESCE(SUM(live), 0) FROM artifact_count";
        let table: i64 = conn.query_row(sql, [], |r| r.get(0))?;
        Ok((live_sources(conn)?, rows as i64 * 4 >= table))
    })?;
    // A list comes back as its JSON (`->`), anything else as its value
    // (`->>`, no JSON to parse).
    let pulled: String = extract
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let op = if kinds.get(c) == Some(&ColKind::List) {
                "->"
            } else {
                "->>"
            };
            format!(", {} {op} ?{}", stored_data(), i + 6)
        })
        .collect();
    let mut values: Vec<rusqlite::types::Value> = vec![
        kind.to_string().into(),
        i64::from(need_data).into(),
        i64::from(need_common).into(),
        0.into(),
        0.into(),
    ];
    values.extend(extract.iter().map(|c| format!("$.\"{c}\"").into()));
    let stored = stored_data();
    let origin = origin_path_sql("w");
    let sql = format!(
        "SELECT w.id, w.source_id, CASE WHEN ?3 THEN w.user_name END,
                CASE WHEN ?3 THEN {origin} END, CASE WHEN ?3 THEN w.origin_locator END,
                CASE WHEN ?2 THEN {stored} END{pulled}
         FROM windows_artifact w NOT INDEXED
         WHERE w.kind = ?1 AND w.deleted_on IS NULL AND w.id > ?4 AND w.id <= ?5
         ORDER BY w.id"
    );
    // The rows whose id is in `]after, upto]`.
    let mut read = |conn: &Connection, after: i64, upto: i64| -> Result<(), CaseError> {
        (values[3], values[4]) = (after.into(), upto.into());
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params_from_iter(values.iter()))?;
        while let Some(r) = rows.next()? {
            let source: i64 = r.get(1)?;
            let Some(name) = sources.get(&source) else {
                continue;
            };
            let mut extracted = Vec::with_capacity(extract.len());
            for (i, c) in extract.iter().enumerate() {
                use rusqlite::types::ValueRef;
                extracted.push(match r.get_ref(6 + i)? {
                    ValueRef::Null => None,
                    ValueRef::Integer(n) => Some(Value::from(n)),
                    ValueRef::Real(n) => Some(Value::from(n)),
                    ValueRef::Text(t) | ValueRef::Blob(t) => {
                        let t = String::from_utf8_lossy(t);
                        if kinds.get(c) == Some(&ColKind::List) {
                            serde_json::from_str(&t).ok()
                        } else {
                            Some(Value::String(t.into_owned()))
                        }
                    }
                });
            }
            visit(
                r.get(0)?,
                source,
                Scanned {
                    user: r.get(2)?,
                    source: name,
                    origin: r.get(3)?,
                    locator: r.get(4)?,
                    raw: r.get(5)?,
                    data: std::cell::OnceCell::new(),
                    names: extract,
                    extracted,
                },
            );
        }
        Ok(())
    };
    if through {
        let mut after = 0;
        return steps(case, |conn| {
            let end: Option<i64> = conn
                .prepare_cached(
                    "SELECT id FROM windows_artifact NOT INDEXED
                     WHERE id > ?1 ORDER BY id LIMIT 1 OFFSET ?2",
                )?
                .query_row(params![after, ROWS as i64 - 1], |r| r.get(0))
                .optional()?;
            read(conn, after, end.unwrap_or(i64::MAX))?;
            after = end.unwrap_or(after);
            Ok(end.is_some())
        });
    }
    let mut ids = Vec::new();
    each_id(case, kind, &mut |id, _| {
        ids.push(id);
        true
    })?;
    ids.sort_unstable();
    let mut left = ids.chunks(ROWS);
    steps(case, |conn| {
        let Some(some) = left.next() else {
            return Ok(false);
        };
        let (first, last) = (some[0], some[some.len() - 1]);
        // Written together, most often: read in one go. A row passed over costs far less
        // than one looked for by its id.
        if last - first < 16 * some.len() as i64 {
            read(conn, first - 1, last)?;
        } else {
            some.iter().try_for_each(|id| read(conn, id - 1, *id))?;
        }
        Ok(true)
    })
}

/// The natural order: the dated rows by date, then the others; a source's
/// rows together within a date and in the order written -- the order of
/// `idx_windows_artifact_live`, read without sorting (sorting by id alone cost
/// a sort of all 138 million rows of one kind).
const DATED: &str = "AND w.occurred IS NOT NULL ORDER BY w.occurred, w.source_id, w.id";
const UNDATED: &str = "AND w.occurred IS NULL ORDER BY w.source_id, w.id";

/// `kind`'s rows in the live sources: how many, how many have a date.
fn live_counts(conn: &Connection, kind: &str) -> Result<(u64, u64), CaseError> {
    Ok(conn.query_row(
        "SELECT COALESCE(SUM(live), 0), COALESCE(SUM(dated), 0) FROM artifact_count
         WHERE kind = ?1 AND source_id NOT IN (SELECT id FROM source WHERE deleted_on IS NOT NULL)",
        params![kind],
        |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
    )?)
}

/// The ids of rows `offset..offset + limit` of `kind` in its natural order
/// (no filter, search, sort or tag): read from the index at that place, the
/// order of every row never built.
pub fn plain_page_ids(
    conn: &Connection,
    kind: &str,
    offset: u64,
    limit: u64,
) -> Result<Vec<i64>, CaseError> {
    let (_, dated) = live_counts(conn, kind)?;
    let read = |order: &str, skip: u64, n: u64| -> Result<Vec<i64>, CaseError> {
        let sql =
            format!("SELECT w.id FROM windows_artifact w WHERE {LIVE} {order} LIMIT ?2 OFFSET ?3");
        let mut stmt = conn.prepare_cached(&sql)?;
        let ids = stmt.query_map(params![kind, n as i64, skip as i64], |r| r.get::<_, i64>(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    };
    let mut out = if offset < dated {
        read(DATED, offset, limit)?
    } else {
        Vec::new()
    };
    let got = out.len() as u64;
    if got < limit {
        out.extend(read(UNDATED, offset.saturating_sub(dated), limit - got)?);
    }
    Ok(out)
}

/// Where row `id` sits in `kind`'s natural order: the rows before it counted
/// in the index.
pub fn plain_position(conn: &Connection, kind: &str, id: i64) -> Result<Option<u64>, CaseError> {
    let at: Option<(Option<String>, i64)> = conn
        .query_row(
            &format!(
                "SELECT w.occurred, w.source_id FROM windows_artifact w WHERE {LIVE} AND w.id = ?2"
            ),
            params![kind, id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((occurred, source)) = at else {
        return Ok(None);
    };
    // Separate counts, each a range of the index: a row value `(a, b) < (x,
    // y)` was only searched on `a`, then every row of the source walked.
    let count = |cond: &str, args: &[&dyn rusqlite::ToSql]| -> Result<u64, CaseError> {
        let sql = format!("SELECT COUNT(*) FROM windows_artifact w WHERE {LIVE} AND {cond}");
        let mut values: Vec<&dyn rusqlite::ToSql> = vec![&kind];
        values.extend_from_slice(args);
        Ok(conn.query_row(&sql, values.as_slice(), |r| r.get::<_, i64>(0))? as u64)
    };
    let before = match &occurred {
        Some(date) => {
            count("w.occurred IS NOT NULL AND w.occurred < ?2", &[date])?
                + count("w.occurred = ?2 AND w.source_id < ?3", &[date, &source])?
                + count(
                    "w.occurred = ?2 AND w.source_id = ?3 AND w.id < ?4",
                    &[date, &source, &id],
                )?
        }
        None => {
            count("w.occurred IS NULL AND w.source_id < ?2", &[&source])?
                + count(
                    "w.occurred IS NULL AND w.source_id = ?2 AND w.id < ?3",
                    &[&source, &id],
                )?
        }
    };
    let dated = if occurred.is_some() {
        0
    } else {
        live_counts(conn, kind)?.1
    };
    Ok(Some(dated + before))
}

/// The live rows of `kind` (id and source) in their natural order, from the
/// index alone, until `visit` says stop.
fn each_id(
    case: Parts,
    kind: &str,
    visit: &mut dyn FnMut(i64, i64) -> bool,
) -> Result<(), CaseError> {
    // What follows the last row read, each a range of the index: a row value
    // `(a, b) > (x, y)` is only searched on `a`.
    const FROM_START: &[&str] = &[DATED, UNDATED];
    const AFTER_DATED: &[&str] = &[
        "AND w.occurred = ?2 AND w.source_id = ?3 AND w.id > ?4 ORDER BY w.id",
        "AND w.occurred = ?2 AND w.source_id > ?3 ORDER BY w.source_id, w.id",
        "AND w.occurred > ?2 ORDER BY w.occurred, w.source_id, w.id",
        UNDATED,
    ];
    const AFTER_UNDATED: &[&str] = &[
        "AND w.occurred IS NULL AND w.source_id = ?3 AND w.id > ?4 ORDER BY w.id",
        "AND w.occurred IS NULL AND w.source_id > ?3 ORDER BY w.source_id, w.id",
    ];
    let mut last: Option<(Option<String>, i64, i64)> = None;
    steps(case, |conn| {
        let ranges = match &last {
            None => FROM_START,
            Some((Some(_), ..)) => AFTER_DATED,
            Some((None, ..)) => AFTER_UNDATED,
        };
        let (occurred, source, id) = last.clone().unwrap_or_default();
        let mut left = IDS;
        for range in ranges {
            let sql = format!(
                "SELECT w.id, w.source_id, w.occurred
                 FROM windows_artifact w INDEXED BY idx_windows_artifact_live
                 WHERE {LIVE} {range} LIMIT ?5"
            );
            let mut stmt = conn.prepare_cached(&sql)?;
            let mut rows = stmt.query(params![kind, occurred, source, id, left as i64])?;
            while let Some(r) = rows.next()? {
                let (id, source) = (r.get(0)?, r.get(1)?);
                if !visit(id, source) {
                    return Ok(false);
                }
                left -= 1;
                if left == 0 {
                    last = Some((r.get(2)?, source, id));
                    return Ok(true);
                }
            }
        }
        Ok(false)
    })
}

/// The ids of the rows of `kind` that `query` keeps, in its order.
pub fn matching_ids(case: Parts, kind: &str, query: &Query) -> Result<Vec<i64>, CaseError> {
    let wanted = |source: i64| {
        query.source.is_none_or(|s| s == source) && !query.exclude_sources.contains(&source)
    };
    let kinds = column_kinds(kind);
    let filters: Vec<&Filter> = query.filters.iter().filter(|f| active(f)).collect();
    let search = query.search.trim().to_lowercase();
    let sort = query.sort.as_ref().filter(|s| !s.column.is_empty());
    // Rows carrying one of the tags asked for.
    let tagged = (!query.tags.is_empty())
        .then(|| {
            once(case, |conn| {
                super::item_tags::artifact_ids_with_tags(conn, kind, &query.tags)
            })
        })
        .transpose()?;
    if filters.is_empty() && search.is_empty() && sort.is_none() {
        let mut ids = Vec::new();
        each_id(case, kind, &mut |id, source| {
            if wanted(source) && tagged.as_ref().is_none_or(|t| t.contains(&id)) {
                ids.push(id);
            }
            true
        })?;
        return Ok(ids);
    }
    let common = |c: &str| matches!(c, USER | SOURCE | ORIGIN | LOCATOR);
    // The search reads every column; a filter or a sort only its own --
    // pulled out by SQLite, the row's JSON otherwise never parsed.
    let need_data = !search.is_empty();
    let mut extract: Vec<&str> = Vec::new();
    if !need_data {
        for c in filters
            .iter()
            .map(|f| f.column.as_str())
            .chain(sort.map(|s| s.column.as_str()))
        {
            if !common(c) && kinds.contains_key(c) && !extract.contains(&c) {
                extract.push(c);
            }
        }
    }
    // Every column, for the search: the catalogue's then the common ones.
    let all: Vec<&str> = crate::artifacts::definition(kind)
        .map(|d| d.columns.iter().map(|c| c.id).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .chain([USER, SOURCE, ORIGIN, LOCATOR])
        .collect();
    // A row whose stored JSON doesn't even contain the searched text can't
    // match: rejected without parsing it. Only for a text JSON writes as is
    // (no quote, backslash or control character to escape).
    let raw_check = !search.is_empty() && !search.chars().any(|c| c == '"' || c == '\\' || c < ' ');
    let words = query.words.iter();
    let words: Vec<String> = words
        .map(|w| serde_json::Value::from(w.as_str()).to_string())
        .collect();

    // The rows kept, put in the natural order afterwards by walking the
    // index: memory for the kept rows only (a rank for every row of the kind
    // was ~3 GB for 138 million).
    let mut kept: HashMap<i64, Key> = HashMap::new();
    let need_common = !search.is_empty()
        || filters.iter().any(|f| common(&f.column))
        || sort.is_some_and(|s| common(&s.column));
    scan(
        case,
        kind,
        need_data,
        need_common,
        &extract,
        &mut |id, source, row| {
            if !wanted(source) || tagged.as_ref().is_some_and(|t| !t.contains(&id)) {
                return;
            }
            if !filters
                .iter()
                .all(|f| matches(f, &cell(&row, &f.column, &kinds)))
            {
                return;
            }
            let said = row
                .raw
                .as_deref()
                .is_some_and(|r| words.iter().any(|w| r.contains(w.as_str())));
            if !search.is_empty() && !said {
                let in_common = [USER, SOURCE, ORIGIN, LOCATOR].iter().any(|c| {
                    cell(&row, c, &kinds)
                        .text()
                        .to_lowercase()
                        .contains(&search)
                });
                let possible = in_common
                    || !raw_check
                    || row
                        .raw
                        .as_deref()
                        .is_some_and(|r| r.to_lowercase().contains(&search));
                if !possible
                    || (!in_common
                        && !all.iter().any(|c| {
                            cell(&row, c, &kinds)
                                .text()
                                .to_lowercase()
                                .contains(&search)
                        }))
                {
                    return;
                }
            }
            let key = sort.map_or(Key::Empty, |s| Key::of(&cell(&row, &s.column, &kinds)));
            kept.insert(id, key);
        },
    )?;
    let mut ordered: Vec<(i64, Key)> = Vec::with_capacity(kept.len());
    each_id(case, kind, &mut |id, _| {
        if let Some(key) = kept.remove(&id) {
            ordered.push((id, key));
        }
        !kept.is_empty()
    })?;
    if let Some(s) = sort {
        // Stable: rows of equal keys keep their natural order.
        ordered.sort_by(|a, b| a.1.cmp(&b.1, s.desc));
    }
    Ok(ordered.into_iter().map(|(id, _)| id).collect())
}

/// Rows read by a step of [`select_ids`].
const FEW: usize = if cfg!(test) { 2 } else { 500 };

/// The ids among `ids` (given in their natural order) whose rows `query` keeps, in
/// its order: the tables' rules over cells the caller makes, for a search's results.
/// The rows are `read` a few at a time, in the order of their ids. `columns` are
/// those the search box looks in.
pub(super) fn select_ids<R>(
    case: Parts,
    ids: &[i64],
    read: impl Fn(&Connection, &[i64]) -> Result<Vec<R>, CaseError>,
    query: &Query,
    columns: &[&str],
    id: impl Fn(&R) -> i64,
    cell: impl Fn(&R, &str) -> Cell,
) -> Result<Vec<i64>, CaseError> {
    let filters: Vec<&Filter> = query.filters.iter().filter(|f| active(f)).collect();
    let search = query.search.trim().to_lowercase();
    let sort = query.sort.as_ref().filter(|s| !s.column.is_empty());
    let said = |r: &R, c: &str| cell(r, c).text().to_lowercase().contains(&search);
    let mut few = ids.chunks(FEW);
    let mut kept: Vec<(i64, Key)> = Vec::new();
    steps(case, |conn| {
        let Some(ids) = few.next() else {
            return Ok(false);
        };
        for r in read(conn, ids)? {
            if filters.iter().all(|f| matches(f, &cell(&r, &f.column)))
                && (search.is_empty() || columns.iter().any(|c| said(&r, c)))
            {
                let key = sort.map_or(Key::Empty, |s| Key::of(&cell(&r, &s.column)));
                kept.push((id(&r), key));
            }
        }
        Ok(true)
    })?;
    if let Some(s) = sort {
        // Stable: rows of equal keys keep their natural order.
        kept.sort_by(|a, b| a.1.cmp(&b.1, s.desc));
    }
    Ok(kept.into_iter().map(|(id, _)| id).collect())
}

/// Whether `query` asks for anything (a filter, the search box, a sort, a
/// tag): when it doesn't, a table is paged in its natural order.
pub fn is_plain(query: &Query) -> bool {
    !query.filters.iter().any(active)
        && query.search.trim().is_empty()
        && query.sort.as_ref().is_none_or(|s| s.column.is_empty())
        && query.tags.is_empty()
}

/// The most rows whose columns' values are listed (`column_values`).
const VALUES_MAX_ROWS: u64 = 1_000_000;

/// A text column's values and how many rows have each (`""`: an empty
/// cell), for its value-list filter -- only for columns with `max` distinct
/// values or fewer (more are filtered by typing). Lists and the common
/// text columns included.
pub fn column_values(
    case: Parts,
    kind: &str,
    max: usize,
) -> Result<BTreeMap<String, Vec<(String, u64)>>, CaseError> {
    // Counting every value reads every row: 70 GB for 138 million
    // FSEvents. Above this, the columns are filtered by typing.
    if once(case, |conn| kind_state(conn, kind))?.0 > VALUES_MAX_ROWS {
        return Ok(BTreeMap::new());
    }
    let kinds = column_kinds(kind);
    let columns: Vec<&str> = crate::artifacts::definition(kind)
        .map(|d| {
            d.columns
                .iter()
                .filter(|c| c.kind == ColKind::Text)
                .map(|c| c.id)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .into_iter()
        .chain([USER, SOURCE, ORIGIN, LOCATOR])
        .collect();
    // `None` once a column has too many values.
    let mut counts: HashMap<&str, Option<HashMap<String, u64>>> =
        columns.iter().map(|c| (*c, Some(HashMap::new()))).collect();
    scan(case, kind, true, true, &[], &mut |_, _, row| {
        for c in &columns {
            let Some(Some(map)) = counts.get_mut(c) else {
                continue;
            };
            let values = cell(&row, c, &kinds).values();
            let values = if values.is_empty() {
                vec![String::new()]
            } else {
                values
            };
            for v in values {
                *map.entry(v).or_default() += 1;
            }
            let over = map.len() > max;
            if over {
                counts.insert(c, None);
            }
        }
    })?;
    Ok(counts
        .into_iter()
        .filter_map(|(c, m)| {
            let mut v: Vec<(String, u64)> = m?.into_iter().collect();
            v.sort_by(|a, b| natural(&a.0, &b.0));
            Some((c.to_string(), v))
        })
        .collect())
}

/// How many live rows `kind` has, and how many times its rows changed: what
/// a cached query result is checked against (`artifact_count`).
pub fn kind_state(conn: &Connection, kind: &str) -> Result<(u64, i64), CaseError> {
    Ok(conn.query_row(
        "SELECT COALESCE(SUM(live), 0), COALESCE(SUM(changes), 0) FROM artifact_count
         WHERE kind = ?1 AND source_id NOT IN (SELECT id FROM source WHERE deleted_on IS NOT NULL)",
        params![kind],
        |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)),
    )?)
}

/// The rows `ids`, in that order.
pub fn rows_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<StoredArtifact>, CaseError> {
    let stored = stored_data();
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT w.id, w.source_id, w.kind, w.user_name, w.occurred, w.title, {stored},
                w.origin_file_id, COALESCE(w.origin_path, f.path), w.origin_locator, f.address
         FROM windows_artifact w
         LEFT JOIN file_ref f ON f.id = w.origin_file_id
         WHERE w.id = ?1"
    ))?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let row = stmt.query_row(params![id], |r| {
            let data: String = r.get(6)?;
            Ok(StoredArtifact {
                id: r.get(0)?,
                source_id: r.get(1)?,
                kind: r.get(2)?,
                user: r.get(3)?,
                occurred: r.get(4)?,
                title: r.get(5)?,
                data: serde_json::from_str(&data).unwrap_or_default(),
                origin_file_id: r.get(7)?,
                origin_path: r.get(8)?,
                origin_locator: r.get(9)?,
                origin_address: r.get(10)?,
            })
        });
        match row {
            Ok(r) => out.push(r),
            Err(rusqlite::Error::QueryReturnedNoRows) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
