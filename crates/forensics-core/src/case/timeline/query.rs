//! The questions asked to the index: how many, when, which ones. A chart over
//! years reads the counted slots, not the events (72 000 slots for 12 million
//! files' dates); the edges of a window that cut a slot, and bars finer than
//! one, are counted from the events themselves -- the same totals either way.
//!
//! A window is `[start, end[` in UTC. A local time is placed in the zone shown
//! ([`super::zones`]), so both clocks are read apart and merged.

use std::collections::{BTreeMap, HashMap};

use rusqlite::{params, Connection, OptionalExtension};

use super::dates::Odd;
use super::zones::{Fall, Zone};
use super::{catalog, Family, SLOT};
use crate::case::CaseError;

/// What is looked at. `None`: everything; an empty list: nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub sources: Option<Vec<i64>>,
    /// Event types (`file.created`...).
    pub types: Option<Vec<String>>,
    /// Users; the empty name for the events of none.
    pub users: Option<Vec<String>>,
    /// Only the rows last given to [`Reader::match_rows`] under this name.
    pub matched: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

impl Window {
    /// Clamped to what a calendar holds (years 1600 to 9999).
    pub fn new(start: i64, end: i64) -> Window {
        const RANGE: (i64, i64) = (-11_676_096_000, 253_402_300_800);
        let start = start.clamp(RANGE.0, RANGE.1);
        Window {
            start,
            end: end.clamp(start, RANGE.1),
        }
    }
}

/// What the bars are split by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    Nothing,
    Category,
    Type,
    Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Histogram {
    /// `n + 1` instants for `n` bars.
    pub bounds: Vec<i64>,
    /// A count per bar for each group that has any.
    pub series: Vec<(String, Vec<u64>)>,
    pub total: u64,
}

/// How many events of a source, type and user are in a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    pub source: i64,
    pub event_type: String,
    pub user: String,
    pub n: u64,
}

/// One event of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Where it is on the axis.
    pub utc: i64,
    pub fall: Fall,
    pub local: bool,
    /// As written: UTC, or the machine's clock when `local`.
    pub ts: i64,
    pub ns: u32,
    pub event_type: String,
    /// The row of the case, in the table of its family.
    pub row: i64,
    pub source: i64,
    pub user: String,
}

/// A date listed apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OddDate {
    pub source: i64,
    pub event_type: String,
    pub row: i64,
    pub reason: Odd,
    pub local: bool,
}

/// Rows of a family, by id.
#[derive(Debug, Clone, Default)]
pub struct Refs(Vec<u64>);

impl Refs {
    pub fn insert(&mut self, id: i64) {
        let Ok(id) = usize::try_from(id) else { return };
        if self.0.len() <= id / 64 {
            self.0.resize(id / 64 + 1, 0);
        }
        self.0[id / 64] |= 1 << (id % 64);
    }

    pub fn contains(&self, id: i64) -> bool {
        usize::try_from(id)
            .ok()
            .and_then(|id| self.0.get(id / 64).map(|w| w >> (id % 64) & 1 == 1))
            .unwrap_or(false)
    }

    pub fn intersect(&mut self, other: &Refs) {
        for (i, word) in self.0.iter_mut().enumerate() {
            *word &= other.0.get(i).copied().unwrap_or(0);
        }
    }
}

/// `1,2,3` (nothing matches an empty list).
pub(super) fn ids(ids: &[i64]) -> String {
    ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
}

/// Events in order: their instant, then the local times a spring change skips
/// before those that follow it, then finer than the second.
type Key = (i64, i64, u32, bool, i64, i64);

#[derive(Debug, Clone, Copy)]
struct Raw {
    key: Key,
    fall: Fall,
    ts: i64,
    source: i64,
    who: i64,
}

/// Places times on the axis, remembering the last one: they come in order.
struct Placer<'a> {
    zone: &'a Zone,
    local: bool,
    last: Option<(i64, i64, Fall)>,
}

impl<'a> Placer<'a> {
    fn new(zone: &'a Zone, local: bool) -> Self {
        Placer {
            zone,
            local,
            last: None,
        }
    }

    fn at(&mut self, ts: i64) -> (i64, Fall) {
        if !self.local {
            return (ts, Fall::Exact);
        }
        if let Some((known, utc, fall)) = self.last {
            if known == ts {
                return (utc, fall);
            }
        }
        let (utc, fall) = self.zone.of_local(ts);
        self.last = Some((ts, utc, fall));
        (utc, fall)
    }
}

/// How many events each slot of the axis has, and how many come before.
struct Cells {
    of: String,
    /// `(slot's start, events before it, events in it)`.
    cells: Vec<(i64, u64, u64)>,
    total: u64,
}

/// Changes each time the index does.
pub(super) fn revision(conn: &Connection) -> Result<i64, CaseError> {
    Ok(conn
        .prepare_cached("SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision'")?
        .query_row([], |r| r.get(0))
        .optional()?
        .unwrap_or(0))
}

pub struct Reader {
    pub(super) conn: Connection,
    /// The name of the rows in the `temp` tables, and the revision they are of.
    matched: Option<(String, i64)>,
    cells: Option<Cells>,
}

impl Reader {
    pub(super) fn new(conn: Connection) -> Reader {
        Reader {
            conn,
            matched: None,
            cells: None,
        }
    }

    /// Changes each time the index does.
    pub fn revision(&self) -> Result<i64, CaseError> {
        revision(&self.conn)
    }

    /// The revision `f` is answered from: the rows a text or a tag left are of
    /// the index as it was when they were found. Read after the answer, it is
    /// never older than it.
    pub fn revision_of(&self, f: &Filter) -> Result<i64, CaseError> {
        match (&f.matched, &self.matched) {
            (Some(name), Some((known, revision))) if name == known => Ok(*revision),
            _ => self.revision(),
        }
    }

    /// `work` on one state of the index, which is replaced a part at a time.
    fn snapshot<T>(
        &mut self,
        work: impl FnOnce(&mut Reader) -> Result<T, CaseError>,
    ) -> Result<T, CaseError> {
        self.conn.execute_batch("BEGIN")?;
        let done = work(self);
        // Nothing was written: whatever happened, no transaction is left open.
        let _ = self.conn.execute_batch("ROLLBACK");
        done
    }

    fn names(&self, table: &str) -> Result<HashMap<i64, String>, CaseError> {
        let mut stmt = self
            .conn
            .prepare_cached(&format!("SELECT id, name FROM {table}"))?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The tables to read and the condition on their rows.
    fn of(&self, f: &Filter) -> Result<(&'static str, String), CaseError> {
        let schema = match &f.matched {
            None => "main",
            // Of one state of the index, whatever it became since.
            Some(name) if self.matched.as_ref().is_some_and(|(n, _)| n == name) => "temp",
            Some(_) => {
                return Err(CaseError::Io(std::io::Error::other(
                    "timeline: the filtered rows are another filter's",
                )))
            }
        };
        let mut wher = String::new();
        if let Some(sources) = &f.sources {
            wher += &format!(" AND source IN ({})", ids(sources));
        }
        let picked = |table: &str, wanted: &[String]| -> Result<String, CaseError> {
            let mut found: Vec<i64> = self
                .names(table)?
                .into_iter()
                .filter(|(_, name)| wanted.contains(name))
                .map(|(id, _)| id)
                .collect();
            if table == "who" && wanted.iter().any(String::is_empty) {
                found.push(0);
            }
            Ok(ids(&found))
        };
        if let Some(types) = &f.types {
            wher += &format!(" AND type IN ({})", picked("etype", types)?);
        }
        if let Some(users) = &f.users {
            wher += &format!(" AND who IN ({})", picked("who", users)?);
        }
        Ok((schema, wher))
    }

    /// The window on each clock.
    fn clocks(window: Window, zone: &Zone) -> [(bool, i64, i64); 2] {
        [
            (false, window.start, window.end),
            (
                true,
                zone.local_from(window.start),
                zone.local_from(window.end),
            ),
        ]
    }

    /// Every count of `[lo, hi[` on one clock: `(ts, source, type, who, n)`.
    /// `ts` is a slot's start for whole slots, the event's own for the rest.
    fn scan(
        &self,
        (schema, wher): &(&'static str, String),
        (local, lo, hi): (bool, i64, i64),
        fine: bool,
        each: &mut dyn FnMut(i64, i64, i64, i64, u64),
    ) -> Result<(), CaseError> {
        if lo >= hi {
            return Ok(());
        }
        let (first, last) = (
            lo.div_euclid(SLOT) + i64::from(lo.rem_euclid(SLOT) != 0),
            hi.div_euclid(SLOT),
        );
        let events = if fine || first >= last {
            vec![(lo, hi)]
        } else {
            let mut stmt = self.conn.prepare_cached(&format!(
                "SELECT q, source, type, who, n FROM {schema}.slot
                 WHERE local = ?1 AND q >= ?2 AND q < ?3{wher}"
            ))?;
            let mut rows = stmt.query(params![local, first, last])?;
            while let Some(r) = rows.next()? {
                let q: i64 = r.get(0)?;
                each(
                    q * SLOT,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, i64>(4)? as u64,
                );
            }
            vec![(lo, first * SLOT), (last * SLOT, hi)]
        };
        for (lo, hi) in events.into_iter().filter(|(lo, hi)| lo < hi) {
            let mut stmt = self.conn.prepare_cached(&format!(
                "SELECT ts, source, type, who FROM {schema}.event
                 WHERE local = ?1 AND ts >= ?2 AND ts < ?3{wher}"
            ))?;
            let mut rows = stmt.query(params![local, lo, hi])?;
            while let Some(r) = rows.next()? {
                each(r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, 1);
            }
        }
        Ok(())
    }

    /// The first and last instants there is something at, `[start, end[`.
    pub fn bounds(&self, f: &Filter, zone: &Zone) -> Result<Option<Window>, CaseError> {
        let _snapshot = self.conn.unchecked_transaction()?;
        let of = self.of(f)?;
        let (schema, wher) = &of;
        let mut found: Option<(i64, i64)> = None;
        for local in [false, true] {
            let (min, max): (Option<i64>, Option<i64>) = self.conn.query_row(
                &format!("SELECT MIN(q), MAX(q) FROM {schema}.slot WHERE local = ?1{wher}"),
                [local],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let (Some(min), Some(max)) = (min, max) else {
                continue;
            };
            for q in [min, max] {
                let (a, b): (Option<i64>, Option<i64>) = self.conn.query_row(
                    &format!(
                        "SELECT MIN(ts), MAX(ts) FROM {schema}.event
                         WHERE local = ?1 AND ts >= ?2 AND ts < ?3{wher}"
                    ),
                    params![local, q * SLOT, (q + 1) * SLOT],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let mut place = Placer::new(zone, local);
                for ts in [a, b].into_iter().flatten() {
                    let (utc, _) = place.at(ts);
                    let (lo, hi) = found.unwrap_or((utc, utc));
                    found = Some((lo.min(utc), hi.max(utc)));
                }
            }
        }
        Ok(found.map(|(lo, hi)| Window::new(lo, hi + 1)))
    }

    /// The bars of `bounds` ([`super::zones::bounds`]), clipped to the window.
    pub fn histogram(
        &self,
        f: &Filter,
        window: Window,
        zone: &Zone,
        bounds: Vec<i64>,
        by: By,
    ) -> Result<Histogram, CaseError> {
        let _snapshot = self.conn.unchecked_transaction()?;
        let of = self.of(f)?;
        let types = self.names("etype")?;
        let bars = bounds.len().saturating_sub(1);
        // The outer bounds only clip: the slots they cut are read by event.
        let fine = bounds
            .iter()
            .any(|b| (window.start + 1..window.end).contains(b) && b % SLOT != 0);
        // Found once per type or source, not per slot.
        let mut groups: HashMap<i64, usize> = HashMap::new();
        let mut series: Vec<(String, Vec<u64>)> = Vec::new();
        let mut total = 0;
        for clock in Self::clocks(window, zone) {
            let mut place = Placer::new(zone, clock.0);
            self.scan(&of, clock, fine, &mut |ts, source, kind, _, n| {
                let (utc, _) = place.at(ts);
                let bar = bounds.partition_point(|b| *b <= utc);
                if bar == 0 || bar > bars {
                    return;
                }
                let id = match by {
                    By::Nothing => 0,
                    By::Source => source,
                    By::Category | By::Type => kind,
                };
                let group = *groups.entry(id).or_insert_with(|| {
                    let name = types.get(&kind).map_or("", String::as_str);
                    let name = match by {
                        By::Nothing => String::new(),
                        By::Source => source.to_string(),
                        By::Type => name.to_string(),
                        By::Category => catalog::category(name).as_str().to_string(),
                    };
                    series
                        .iter()
                        .position(|(k, _)| *k == name)
                        .unwrap_or_else(|| {
                            series.push((name, vec![0; bars]));
                            series.len() - 1
                        })
                });
                series[group].1[bar - 1] += n;
                total += n;
            })?;
        }
        series.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Histogram {
            bounds,
            series,
            total,
        })
    }

    /// How many events of each source, type and user the window has: the
    /// figures of the panel, and the total.
    pub fn counts(&self, f: &Filter, window: Window, zone: &Zone) -> Result<Vec<Count>, CaseError> {
        let _snapshot = self.conn.unchecked_transaction()?;
        let of = self.of(f)?;
        let mut sums: BTreeMap<(i64, i64, i64), u64> = BTreeMap::new();
        for clock in Self::clocks(window, zone) {
            self.scan(&of, clock, false, &mut |_, source, kind, who, n| {
                *sums.entry((source, kind, who)).or_default() += n;
            })?;
        }
        let (types, users) = (self.names("etype")?, self.names("who")?);
        Ok(sums
            .into_iter()
            .map(|((source, kind, who), n)| Count {
                source,
                event_type: types.get(&kind).cloned().unwrap_or_default(),
                user: users.get(&who).cloned().unwrap_or_default(),
                n,
            })
            .collect())
    }

    /// The slots of a window, kept for the next page of the same list.
    fn cells(&mut self, f: &Filter, window: Window, zone: &Zone) -> Result<(), CaseError> {
        let of = format!("{f:?} {window:?} {zone:?} {}", self.revision_of(f)?);
        if self.cells.as_ref().is_some_and(|c| c.of == of) {
            return Ok(());
        }
        let filter = self.of(f)?;
        let mut slots: BTreeMap<i64, u64> = BTreeMap::new();
        for clock in Self::clocks(window, zone) {
            let mut place = Placer::new(zone, clock.0);
            self.scan(&filter, clock, false, &mut |ts, _, _, _, n| {
                let (utc, _) = place.at(ts);
                *slots.entry(utc - utc.rem_euclid(SLOT)).or_default() += n;
            })?;
        }
        let mut total = 0;
        let cells = slots
            .into_iter()
            .map(|(at, n)| {
                total += n;
                (at, total - n, n)
            })
            .collect();
        self.cells = Some(Cells { of, cells, total });
        Ok(())
    }

    /// The events of one slot in order, until `each` says no more.
    // ponytail: a page deep in a slot walks what comes before it in that slot
    // (some 3 million events a second); counts by second if one ever holds
    // enough of them to be felt.
    fn walk(
        &self,
        (schema, wher): &(&'static str, String),
        window: Window,
        zone: &Zone,
        slot: i64,
        each: &mut dyn FnMut(Raw) -> bool,
    ) -> Result<(), CaseError> {
        let part = Window {
            start: slot.max(window.start),
            end: (slot + SLOT).min(window.end),
        };
        let sql = format!(
            "SELECT ts, ns, type, ref, source, who FROM {schema}.event
             WHERE local = ?1 AND ts >= ?2 AND ts < ?3{wher}
             ORDER BY ts, ns, type, ref"
        );
        let [(_, a, b), (_, c, d)] = Self::clocks(part, zone);
        let (mut utc, mut local) = (self.conn.prepare(&sql)?, self.conn.prepare(&sql)?);
        let mut utc = utc.query(params![false, a, b])?;
        let mut local = local.query(params![true, c, d])?;
        let mut places = [Placer::new(zone, false), Placer::new(zone, true)];
        let mut next = |rows: &mut rusqlite::Rows, on: bool| -> Result<Option<Raw>, CaseError> {
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            let ts: i64 = r.get(0)?;
            let (utc, fall) = places[usize::from(on)].at(ts);
            let skipped = match fall {
                Fall::Missing => ts - utc - zone.offset(utc),
                _ => 0,
            };
            Ok(Some(Raw {
                key: (utc, skipped, r.get(1)?, on, r.get(2)?, r.get(3)?),
                fall,
                ts,
                source: r.get(4)?,
                who: r.get(5)?,
            }))
        };
        let (mut u, mut l) = (next(&mut utc, false)?, next(&mut local, true)?);
        loop {
            let from_utc = match (&u, &l) {
                (None, None) => return Ok(()),
                (Some(a), Some(b)) => a.key <= b.key,
                (a, _) => a.is_some(),
            };
            let event = if from_utc {
                std::mem::replace(&mut u, next(&mut utc, false)?)
            } else {
                std::mem::replace(&mut l, next(&mut local, true)?)
            };
            if let Some(event) = event {
                if !each(event) {
                    return Ok(());
                }
            }
        }
    }

    /// `limit` events of the window from the `offset`th, oldest first (newest
    /// with `desc`: the same order read backwards), and how many there are.
    pub fn page(
        &mut self,
        f: &Filter,
        window: Window,
        zone: &Zone,
        desc: bool,
        offset: u64,
        limit: usize,
    ) -> Result<(u64, Vec<Event>), CaseError> {
        self.snapshot(|r| r.page_in(f, window, zone, desc, offset, limit))
    }

    fn page_in(
        &mut self,
        f: &Filter,
        window: Window,
        zone: &Zone,
        desc: bool,
        offset: u64,
        limit: usize,
    ) -> Result<(u64, Vec<Event>), CaseError> {
        self.cells(f, window, zone)?;
        let Some(Cells { cells, total, .. }) = &self.cells else {
            return Ok((0, Vec::new()));
        };
        let total = *total;
        // `[from, to[` in chronological order.
        let end = offset.saturating_add(limit as u64).min(total);
        let offset = offset.min(total);
        let (from, to) = if desc {
            (total - end, total - offset)
        } else {
            (offset, end)
        };
        let of = self.of(f)?;
        let mut found: Vec<Raw> = Vec::with_capacity((to - from) as usize);
        let first = cells.partition_point(|(_, before, n)| before + n <= from);
        for (slot, before, _) in &cells[first..] {
            if *before >= to {
                break;
            }
            let mut rank = *before;
            self.walk(&of, window, zone, *slot, &mut |e| {
                if rank >= from && rank < to {
                    found.push(e);
                }
                rank += 1;
                rank < to
            })?;
        }
        if desc {
            found.reverse();
        }
        let (types, users) = (self.names("etype")?, self.names("who")?);
        let rows = found
            .into_iter()
            .map(|e| {
                let (utc, _, ns, local, kind, row) = e.key;
                Event {
                    utc,
                    fall: e.fall,
                    local,
                    ts: e.ts,
                    ns,
                    event_type: types.get(&kind).cloned().unwrap_or_default(),
                    row,
                    source: e.source,
                    user: users.get(&e.who).cloned().unwrap_or_default(),
                }
            })
            .collect();
        Ok((total, rows))
    }

    /// The rank of an event in the list [`Self::page`] gives; `None` when the
    /// filters or the window leave it out.
    pub fn position(
        &mut self,
        f: &Filter,
        window: Window,
        zone: &Zone,
        desc: bool,
        event: &Event,
    ) -> Result<Option<u64>, CaseError> {
        self.snapshot(|r| r.position_in(f, window, zone, desc, event))
    }

    fn position_in(
        &mut self,
        f: &Filter,
        window: Window,
        zone: &Zone,
        desc: bool,
        event: &Event,
    ) -> Result<Option<u64>, CaseError> {
        self.cells(f, window, zone)?;
        let Some(Cells { cells, total, .. }) = &self.cells else {
            return Ok(None);
        };
        let kind: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM etype WHERE name = ?1",
                [&event.event_type],
                |r| r.get(0),
            )
            .optional()?;
        let (utc, _) = Placer::new(zone, event.local).at(event.ts);
        let slot = utc - utc.rem_euclid(SLOT);
        let (Some(kind), Ok(cell)) = (kind, cells.binary_search_by_key(&slot, |c| c.0)) else {
            return Ok(None);
        };
        let of = self.of(f)?;
        let (mut rank, mut found) = (cells[cell].1, false);
        self.walk(&of, window, zone, slot, &mut |e| {
            let (_, _, ns, local, k, row) = e.key;
            found = (e.ts, ns, local, k, row) == (event.ts, event.ns, event.local, kind, event.row);
            if !found {
                rank += 1;
            }
            !found
        })?;
        Ok(found.then(|| if desc { total - 1 - rank } else { rank }))
    }

    /// Keeps, under `name`, the events of the rows in `rows` (none for a family
    /// that is absent): what a filter on the text or the tags reads.
    pub fn match_rows(
        &mut self,
        name: &str,
        rows: &HashMap<Family, Refs>,
        stop: &dyn Fn() -> bool,
    ) -> Result<bool, CaseError> {
        self.matched = None;
        self.cells = None;
        self.conn.execute_batch(
            "DROP TABLE IF EXISTS temp.event; DROP TABLE IF EXISTS temp.slot;
             CREATE TEMP TABLE event (
               local INTEGER NOT NULL, ts INTEGER NOT NULL, ns INTEGER NOT NULL,
               type INTEGER NOT NULL, ref INTEGER NOT NULL,
               source INTEGER NOT NULL, who INTEGER NOT NULL,
               PRIMARY KEY (local, ts, ns, type, ref)) WITHOUT ROWID;
             CREATE TEMP TABLE slot (
               local INTEGER NOT NULL, q INTEGER NOT NULL, source INTEGER NOT NULL,
               type INTEGER NOT NULL, who INTEGER NOT NULL, n INTEGER NOT NULL,
               PRIMARY KEY (local, q, source, type, who)) WITHOUT ROWID;",
        )?;
        let tx = self.conn.unchecked_transaction()?;
        let revision = self.revision()?;
        // By type id: the rows of its family.
        let of: HashMap<i64, &Refs> = self
            .names("etype")?
            .into_iter()
            .filter_map(|(id, name)| Some((id, rows.get(&Family::of_type(&name))?)))
            .collect();
        {
            let mut read = tx.prepare(&format!(
                "SELECT local, ts, ns, type, ref, source, who FROM main.event WHERE type IN ({})",
                ids(&of.keys().copied().collect::<Vec<_>>())
            ))?;
            let mut keep = tx.prepare(
                "INSERT INTO temp.event (local, ts, ns, type, ref, source, who)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            let mut events = read.query([])?;
            let mut seen = 0u64;
            while let Some(r) = events.next()? {
                seen += 1;
                if seen.is_multiple_of(100_000) && stop() {
                    return Ok(false);
                }
                let (kind, row): (i64, i64) = (r.get(3)?, r.get(4)?);
                if of.get(&kind).is_some_and(|refs| refs.contains(row)) {
                    keep.execute(params![
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        kind,
                        row,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?
                    ])?;
                }
            }
            // No event is before 1970 (`dates::check`): the division is the slot.
            tx.execute(
                &format!(
                    "INSERT INTO temp.slot SELECT local, ts / {SLOT}, source, type, who, COUNT(*)
                     FROM temp.event GROUP BY 1, 2, 3, 4, 5"
                ),
                [],
            )?;
        }
        tx.commit()?;
        self.matched = Some((name.to_string(), revision));
        Ok(true)
    }

    /// Whether [`Self::match_rows`] was last run for `name`: on the index as it is
    /// or, with `any`, as it was.
    pub fn has_matched(&self, name: &str, any: bool) -> Result<bool, CaseError> {
        let revision = self.revision()?;
        Ok(self
            .matched
            .as_ref()
            .is_some_and(|(n, r)| n == name && (any || *r == revision)))
    }

    /// How many dates are listed apart, by reason.
    pub fn odd_counts(&self, f: &Filter) -> Result<Vec<(Odd, u64)>, CaseError> {
        let (_, wher) = self.of(&Filter {
            users: None,
            matched: None,
            ..f.clone()
        })?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT reason, COUNT(*) FROM odd WHERE 1{wher} GROUP BY reason ORDER BY reason"
        ))?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter_map(|(code, n)| Some((Odd::from_code(code)?, n)))
            .collect())
    }

    /// The dates listed apart, by source, type and row.
    pub fn odd(
        &self,
        f: &Filter,
        reason: Option<Odd>,
        offset: u64,
        limit: usize,
    ) -> Result<Vec<OddDate>, CaseError> {
        let (_, wher) = self.of(&Filter {
            users: None,
            matched: None,
            ..f.clone()
        })?;
        let types = self.names("etype")?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT source, type, ref, reason, local FROM odd
             WHERE (?1 IS NULL OR reason = ?1){wher}
             ORDER BY source, type, ref LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt.query_map(
            params![reason.map(Odd::code), limit as i64, offset as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            },
        )?;
        Ok(rows
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter_map(|(source, kind, row, reason, local)| {
                Some(OddDate {
                    source,
                    event_type: types.get(&kind)?.clone(),
                    row,
                    reason: Odd::from_code(reason)?,
                    local,
                })
            })
            .collect())
    }
}
