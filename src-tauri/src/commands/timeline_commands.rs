//! The Timeline (`forensics_core::case::timeline`): building its index, the
//! chart, the figures of its panel and the pages of its table.
//!
//! The questions are asked to the index alone, which a treatment never holds:
//! only the lines of a page are read from the case. Building is a job of the
//! case (`timeline://progress`, `timeline://done`): asked for the first time,
//! then started again by itself after an inventory, a treatment or a removal
//! ([`refresh`]) -- and stopped, not waited for, when the case is closed
//! ([`stop`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use forensics_core::case::timeline::build::{self, Builder, Cursor, State as PartState};
use forensics_core::case::timeline::query::{By, Event, Filter, Refs, Window};
use forensics_core::case::timeline::zones::{self, Fall, Zone};
use forensics_core::case::timeline::{catalog, dates, filter, rows, views, Family, Index};
use forensics_core::case::{Case, CaseError};
use forensics_core::job::CancellationToken;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use super::tag_commands::TagDto;
use crate::state::{AppState, JobId};

const PROGRESS_EVERY: Duration = Duration::from_millis(200);
/// How long closing the case waits for the jobs it stopped.
const STOP_WAIT: Duration = Duration::from_secs(20);

/// What the application keeps of the open case's Timeline.
#[derive(Default)]
pub struct Session {
    index: Option<(PathBuf, Arc<Index>)>,
    /// The sources in the case when last asked, for a question asked while a
    /// treatment holds the case.
    live: Option<Vec<i64>>,
    build: Option<Running>,
    /// The jobs in flight, to their very end: a build's save, a search, and those
    /// of [`only_saves`].
    jobs: HashMap<JobId, CancellationToken>,
}

struct Running {
    job: JobId,
    /// Something changed since it started: another pass once it is done.
    again: bool,
}

/// A job of the case that closing it stops and waits for ([`stop`]).
fn begin_job(state: &AppState, session: &mut Session) -> (JobId, CancellationToken) {
    let (job, cancel) = state.start_job();
    session.jobs.insert(job, cancel.clone());
    (job, cancel)
}

/// `job`, said to be over, only has the case to save: closing the case waits for it
/// ([`stop`]), where it was refused. Ended by [`end_job`].
pub(crate) fn only_saves(state: &AppState, job: JobId, cancel: &CancellationToken) {
    session(state).jobs.insert(job, cancel.clone());
}

pub(crate) fn end_job(state: &AppState, job: JobId) {
    state.finish_job(job);
    session(state).jobs.remove(&job);
}

fn session(state: &AppState) -> std::sync::MutexGuard<'_, Session> {
    let session: &Mutex<Session> = state.timeline();
    session.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The open case's index; `create`: made when there is none.
fn index_of(state: &AppState, create: bool) -> Result<Option<Arc<Index>>, String> {
    let path = state
        .with_case(|case| case.path().to_path_buf())
        .map_err(|e| e.to_string())?;
    let mut session = session(state);
    if let Some((of, index)) = &session.index {
        if *of == path {
            return Ok(Some(index.clone()));
        }
    }
    if !create && !Index::exists(&path) {
        return Ok(None);
    }
    let index = Arc::new(Index::open(&path).map_err(|e| e.to_string())?);
    session.index = Some((path, index.clone()));
    Ok(Some(index))
}

fn existing(state: &AppState) -> Result<Arc<Index>, String> {
    // Asked again and again while the case may be held: the one open is it.
    if let Some((_, index)) = &session(state).index {
        return Ok(index.clone());
    }
    index_of(state, false)?.ok_or_else(|| "timeline: not prepared".to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelinePartDto {
    pub source_id: i64,
    pub family: &'static str,
    /// `missing`, `stale` or `ready`.
    pub state: &'static str,
    pub rows: u64,
    pub events: u64,
    pub odd: u64,
    pub undated: u64,
    pub built_on: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineStateDto {
    /// Prepared once: kept up to date by itself from then on.
    pub prepared: bool,
    /// Changes each time the index does: part of the key of every answer.
    pub revision: i64,
    /// The build running, if any.
    pub job_id: Option<JobId>,
    pub size_bytes: u64,
    pub parts: Vec<TimelinePartDto>,
}

fn live_sources(case: &Case) -> Result<Vec<i64>, CaseError> {
    let mut stmt = case
        .connection()
        .prepare_cached("SELECT id FROM source WHERE deleted_on IS NULL")?;
    let ids = stmt.query_map([], |r| r.get(0))?;
    Ok(ids.collect::<Result<_, _>>()?)
}

#[tauri::command(async)]
pub fn get_timeline_state(state: State<'_, AppState>) -> Result<TimelineStateDto, String> {
    timeline_state(&state)
}

fn timeline_state(state: &AppState) -> Result<TimelineStateDto, String> {
    let index = index_of(state, false)?;
    let job_id = session(state).build.as_ref().map(|b| b.job);
    let Some(index) = index else {
        return Ok(TimelineStateDto {
            prepared: false,
            revision: 0,
            job_id,
            size_bytes: 0,
            parts: Vec::new(),
        });
    };
    let built = index.built().map_err(|e| e.to_string())?;
    let parts = state
        .with_case(|case| build::coverage(case.connection(), &built))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(TimelineStateDto {
        prepared: true,
        revision: built.revision,
        job_id,
        size_bytes: index.size(),
        parts: parts
            .into_iter()
            .map(|p| TimelinePartDto {
                source_id: p.source,
                family: p.family.as_str(),
                state: match p.state {
                    PartState::Missing => "missing",
                    PartState::Stale => "stale",
                    PartState::Ready => "ready",
                },
                rows: p.rows,
                events: p.events,
                odd: p.odd,
                undated: p.undated,
                built_on: p.built_on,
            })
            .collect(),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProgressPayload {
    job_id: JobId,
    /// `build`, or `search` (a filter on the text).
    phase: &'static str,
    done: u64,
    total: u64,
    source_id: i64,
    family: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DonePayload {
    job_id: JobId,
    phase: &'static str,
    cancelled: bool,
    error: Option<String>,
}

/// Prepares the Timeline, or brings it up to date: only what is missing or
/// out of date is built. The build already running is joined.
#[tauri::command(async)]
pub fn start_timeline(app: AppHandle, state: State<'_, AppState>) -> Result<JobId, String> {
    index_of(&state, true)?;
    Ok(launch(&app, &state))
}

/// After an inventory, a treatment or the removal of a source: brings a Timeline
/// the case already has up to date. One never asked for is not made. Called while
/// the job that ends still holds the case.
pub(crate) fn refresh(app: &AppHandle, state: &AppState) {
    if let Ok(Some(_)) = index_of(state, false) {
        launch(app, state);
    }
}

fn launch(app: &AppHandle, state: &AppState) -> JobId {
    let mut session = session(state);
    if let Some(build) = &mut session.build {
        build.again = true;
        return build.job;
    }
    let (job, cancel) = begin_job(state, &mut session);
    session.build = Some(Running { job, again: false });
    drop(session);
    let (app, state) = (app.clone(), state.clone());
    std::thread::spawn(move || {
        let error = loop {
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                build_all(&state, &cancel, &mut |p| {
                    let _ = app.emit("timeline://progress", ProgressPayload { job_id: job, ..p });
                })
            }))
            .unwrap_or_else(|_| Err("la préparation de la Timeline a planté".into()));
            let mut session = self::session(&state);
            let again = session
                .build
                .as_mut()
                .is_some_and(|b| std::mem::take(&mut b.again));
            if again && done.is_ok() && !cancel.is_cancelled() {
                continue;
            }
            session.build = None;
            break done.err().filter(|_| !cancel.is_cancelled());
        };
        let cancelled = cancel.is_cancelled();
        if error.is_none() && !cancelled {
            // What says the index is up to date is in the case.
            super::case_commands::autosave(&app, &state, "timeline");
        }
        end_job(&state, job);
        let _ = app.emit(
            "timeline://done",
            DonePayload {
                job_id: job,
                phase: "build",
                cancelled,
                error,
            },
        );
    });
    job
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn build_all(
    state: &AppState,
    cancel: &CancellationToken,
    say: &mut dyn FnMut(ProgressPayload),
) -> Result<(), String> {
    let index = index_of(state, true)?.ok_or("timeline: no case")?;
    let built = index.built().map_err(|e| e.to_string())?;
    let (parts, live) = state
        .with_case(|case| {
            Ok::<_, CaseError>((
                build::coverage(case.connection(), &built)?,
                live_sources(case)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let parts: Vec<_> = parts
        .into_iter()
        .filter(|p| p.state != PartState::Ready)
        .collect();
    let mut builder = Builder::new(&index).map_err(|e| e.to_string())?;
    builder.keep_only(&live).map_err(|e| e.to_string())?;
    let total = parts.iter().map(|p| p.rows).sum();
    let mut done = 0;
    let mut said = Instant::now();
    for part in &parts {
        let mut say = |read: u64| {
            say(ProgressPayload {
                job_id: 0,
                phase: "build",
                done: done + read.min(part.rows),
                total,
                source_id: part.source,
                family: part.family.as_str(),
            })
        };
        // An error says where: what the others have is there, this one's is not.
        let whole =
            build_part(state, &mut builder, part, cancel, &mut said, &mut say).map_err(|e| {
                format!(
                    "{} ({}) : {e}",
                    source_name(state, part),
                    part.family.as_str()
                )
            })?;
        if !whole {
            return Ok(());
        }
        done += part.rows;
    }
    builder.close();
    Ok(())
}

/// `false`: cancelled on the way.
fn build_part(
    state: &AppState,
    builder: &mut Builder,
    part: &build::Part,
    cancel: &CancellationToken,
    said: &mut Instant,
    say: &mut dyn FnMut(u64),
) -> Result<bool, String> {
    say(0);
    let now = now();
    state
        .with_case_mut(|case| builder.begin(case.connection(), part.source, part.family))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    builder.clear().map_err(|e| e.to_string())?;
    let mut cursor = state
        .with_case_retrying(|case| Cursor::new(case.connection(), part.source, part.family))
        .map_err(|e| e.to_string())?;
    let mut read = 0;
    while !cursor.done() {
        if cancel.is_cancelled() {
            return Ok(false);
        }
        let (rows, next) = state
            .with_case_retrying(|case| {
                let mut cursor = cursor.clone();
                let rows = build::read_chunk(
                    case.connection(),
                    part.source,
                    part.family,
                    &mut cursor,
                    now,
                )?;
                Ok((rows, cursor))
            })
            .map_err(|e| e.to_string())?;
        cursor = next;
        read += rows.read;
        builder.add(rows).map_err(|e| e.to_string())?;
        if said.elapsed() >= PROGRESS_EVERY {
            *said = Instant::now();
            say(read);
        }
        state.let_others_pass();
    }
    builder.finish().map_err(|e| e.to_string())?;
    Ok(true)
}

fn source_name(state: &AppState, part: &build::Part) -> String {
    state
        .with_case(|case| {
            let sql = "SELECT display_name FROM source WHERE id = ?1";
            case.connection()
                .query_row(sql, [part.source], |r| r.get(0))
        })
        .ok()
        .and_then(Result::ok)
        .unwrap_or_else(|| format!("#{}", part.source))
}

/// Before the case is closed or replaced: a build is stopped (what it had of
/// the part it was at is redone next time), a search too, and the index let go of.
pub(crate) fn stop(state: &AppState) {
    let since = Instant::now();
    loop {
        let mut session = session(state);
        if session.jobs.is_empty() || since.elapsed() >= STOP_WAIT {
            session.index = None;
            session.live = None;
            return;
        }
        session.jobs.values().for_each(CancellationToken::cancel);
        drop(session);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What is looked at (`Filter`), when, and in which zone.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineQueryDto {
    /// `null`: all; empty: none.
    pub source_ids: Option<Vec<i64>>,
    pub event_types: Option<Vec<String>>,
    pub users: Option<Vec<String>>,
    /// The name [`prepare_timeline_filter`] gave a filter on text or tags.
    pub matched: Option<String>,
    /// An IANA zone; `null`: UTC.
    pub zone: Option<String>,
    pub start: i64,
    pub end: i64,
}

impl TimelineQueryDto {
    fn parts(self, state: &AppState) -> Result<(Filter, Window, Zone), String> {
        let zone = Zone::new(self.zone.as_deref())
            .ok_or_else(|| format!("fuseau inconnu : {}", self.zone.unwrap_or_default()))?;
        // A source taken out of the case is in the index until its next build.
        // Asked for only if the case is free: a chart never waits for it.
        let live = state.try_with_case(live_sources);
        let mut session = session(state);
        if let Some(Ok(live)) = live {
            session.live = Some(live);
        }
        let sources = match (self.source_ids, &session.live) {
            (asked, None) => asked,
            (None, live) => live.clone(),
            (Some(ids), Some(live)) => Some(ids.into_iter().filter(|s| live.contains(s)).collect()),
        };
        Ok((
            Filter {
                sources,
                types: self.event_types,
                users: self.users,
                matched: self.matched,
            },
            Window::new(self.start, self.end),
            zone,
        ))
    }
}

/// The period the events chosen cover, `[start, end[`; `None`: no event.
#[tauri::command(async)]
pub fn get_timeline_bounds(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
) -> Result<Option<(i64, i64)>, String> {
    let index = existing(&state)?;
    let (filter, _, zone) = query.parts(&state)?;
    let reader = index.reader();
    reader
        .bounds(&filter, &zone)
        .map(|w| w.map(|w| (w.start, w.end)))
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineSeriesDto {
    pub key: String,
    pub counts: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineChartDto {
    /// The unit drawn: the one asked for, or the finest that fits.
    pub unit: &'static str,
    /// The unit asked for gave more bars than can be drawn.
    pub too_fine: bool,
    /// `n + 1` instants for `n` bars.
    pub bounds: Vec<i64>,
    pub series: Vec<TimelineSeriesDto>,
    pub total: u64,
}

/// The bars of a window: `unit` is one of `zones::UNITS`, or `null` for the
/// finest giving at most `bars` of them.
#[tauri::command(async)]
pub fn get_timeline_chart(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
    unit: Option<String>,
    by: String,
    bars: usize,
) -> Result<TimelineChartDto, String> {
    let index = existing(&state)?;
    let (filter, window, zone) = query.parts(&state)?;
    chart(&index, &filter, window, &zone, unit.as_deref(), &by, bars)
}

fn chart(
    index: &Index,
    filter: &Filter,
    window: Window,
    zone: &Zone,
    unit: Option<&str>,
    by: &str,
    bars: usize,
) -> Result<TimelineChartDto, String> {
    let by = match by {
        "category" => By::Category,
        "source" => By::Source,
        "type" => By::Type,
        _ => By::Nothing,
    };
    let end = window.end.max(window.start + 1);
    let auto = zones::auto(window.start, end, bars.clamp(1, zones::MAX_BARS / 2));
    let asked = unit.and_then(|u| zones::UNITS.iter().find(|(name, _)| *name == u));
    let of = |name: &str| zones::unit(name).and_then(|u| zones::bounds(zone, u, window.start, end));
    let (unit, bounds) = match asked.and_then(|(name, _)| Some((*name, of(name)?))) {
        Some(found) => found,
        None => (auto, of(auto).ok_or("timeline: no bars for this period")?),
    };
    let h = index
        .reader()
        .histogram(filter, window, zone, bounds, by)
        .map_err(|e| e.to_string())?;
    Ok(TimelineChartDto {
        unit,
        too_fine: asked.is_some_and(|(name, _)| *name != unit),
        bounds: h.bounds,
        series: h
            .series
            .into_iter()
            .map(|(key, counts)| TimelineSeriesDto { key, counts })
            .collect(),
        total: h.total,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCountDto {
    pub source_id: i64,
    pub event_type: String,
    pub category: &'static str,
    pub user: String,
    pub count: u64,
}

/// How many events of each source, type and user a window has.
#[tauri::command(async)]
pub fn get_timeline_counts(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
) -> Result<Vec<TimelineCountDto>, String> {
    let index = existing(&state)?;
    let (filter, window, zone) = query.parts(&state)?;
    let counts = index
        .reader()
        .counts(&filter, window, &zone)
        .map_err(|e| e.to_string())?;
    Ok(counts
        .into_iter()
        .map(|c| TimelineCountDto {
            source_id: c.source,
            category: catalog::category(&c.event_type).as_str(),
            event_type: c.event_type,
            user: c.user,
            count: c.n,
        })
        .collect())
}

/// An event: enough to find it again in the index.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEventKeyDto {
    pub event_type: String,
    /// Its row in the case, in the table of its family.
    pub row_id: i64,
    pub local: bool,
    /// As written: UTC, or the machine's clock when `local`.
    pub ts: i64,
    pub ns: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRowDto {
    pub key: TimelineEventKeyDto,
    /// The same from one build to the next (`rows::Row::id`).
    pub id: String,
    /// Where it is on the axis.
    pub utc: i64,
    /// `ambiguous` or `missing`: a local time of the hour the clocks change.
    pub fall: Option<&'static str>,
    pub family: &'static str,
    pub category: &'static str,
    pub source_id: i64,
    pub user: String,
    pub title: String,
    pub detail: Option<String>,
    pub path: Option<String>,
    pub file_id: Option<i64>,
    pub address: Option<String>,
    pub locator: Option<String>,
    /// The date as the case has it.
    pub raw: Option<String>,
    pub precision: Option<&'static str>,
    /// Dated by another clock than the device's: a mail, a message received.
    pub elsewhere: bool,
    pub deleted: bool,
    pub is_dir: bool,
    pub tags: Vec<TagDto>,
    /// No longer in the case: the index is behind it.
    pub gone: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelinePageDto {
    pub revision: i64,
    pub total: u64,
    pub rows: Vec<TimelineRowDto>,
}

/// Rows asked for at a time at most.
const MAX_PAGE: usize = 1_000;

#[tauri::command(async)]
pub fn get_timeline_page(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
    desc: bool,
    offset: u64,
    limit: usize,
) -> Result<TimelinePageDto, String> {
    let index = existing(&state)?;
    let (filter, window, zone) = query.parts(&state)?;
    let (revision, total, events) = {
        let mut reader = index.reader();
        let (total, events) = reader
            .page(&filter, window, &zone, desc, offset, limit.min(MAX_PAGE))
            .map_err(|e| e.to_string())?;
        let revision = reader.revision_of(&filter).map_err(|e| e.to_string())?;
        (revision, total, events)
    };
    let found = state
        .with_case(|case| rows::rows(case.connection(), &events))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(TimelinePageDto {
        revision,
        total,
        rows: events.into_iter().zip(found).map(row_dto).collect(),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineOddCountDto {
    pub reason: &'static str,
    pub count: u64,
}

/// The dates listed apart, by reason, of the sources and types asked for.
#[tauri::command(async)]
pub fn get_timeline_odd_counts(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
) -> Result<Vec<TimelineOddCountDto>, String> {
    let index = existing(&state)?;
    let (filter, _, _) = query.parts(&state)?;
    let counts = index
        .reader()
        .odd_counts(&filter)
        .map_err(|e| e.to_string())?;
    Ok(counts
        .into_iter()
        .map(|(odd, count)| TimelineOddCountDto {
            reason: odd.as_str(),
            count,
        })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineOddRowDto {
    pub reason: &'static str,
    /// `raw` is the date as the case has it; its instants mean nothing.
    pub row: TimelineRowDto,
}

#[tauri::command(async)]
pub fn get_timeline_odd(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
    reason: Option<String>,
    offset: u64,
    limit: usize,
) -> Result<Vec<TimelineOddRowDto>, String> {
    let index = existing(&state)?;
    let (filter, _, _) = query.parts(&state)?;
    let reason = match reason {
        None => None,
        Some(name) => Some(
            dates::Odd::ALL
                .into_iter()
                .find(|o| o.as_str() == name)
                .ok_or_else(|| format!("timeline: {name}"))?,
        ),
    };
    let found = index
        .reader()
        .odd(&filter, reason, offset, limit.min(MAX_PAGE))
        .map_err(|e| e.to_string())?;
    let (reasons, events): (Vec<_>, Vec<_>) = found
        .into_iter()
        .map(|o| {
            let event = Event {
                utc: 0,
                fall: Fall::Exact,
                local: o.local,
                ts: 0,
                ns: 0,
                event_type: o.event_type,
                row: o.row,
                source: o.source,
                user: String::new(),
            };
            (o.reason.as_str(), event)
        })
        .unzip();
    let rows = state
        .with_case(|case| rows::rows(case.connection(), &events))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(reasons
        .into_iter()
        .zip(events.into_iter().zip(rows).map(row_dto))
        .map(|(reason, row)| TimelineOddRowDto { reason, row })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineViewDto {
    pub id: i64,
    pub name: String,
    /// The interface's own JSON.
    pub config: String,
    pub created_on: String,
    pub updated_on: String,
}

impl From<views::View> for TimelineViewDto {
    fn from(v: views::View) -> Self {
        TimelineViewDto {
            id: v.id,
            name: v.name,
            config: v.config,
            created_on: v.created_on,
            updated_on: v.updated_on,
        }
    }
}

#[tauri::command(async)]
pub fn list_timeline_views(state: State<'_, AppState>) -> Result<Vec<TimelineViewDto>, String> {
    let all = state
        .with_case(|case| views::list(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(all.into_iter().map(TimelineViewDto::from).collect())
}

/// Saves what the tab shows: a new chronology, or (`id`) another name or
/// content of one there is.
#[tauri::command(async)]
pub fn save_timeline_view(
    state: State<'_, AppState>,
    id: Option<i64>,
    name: Option<String>,
    config: Option<String>,
) -> Result<TimelineViewDto, String> {
    let name = name.map(|n| n.trim().to_string());
    if name.as_deref() == Some("") || (id.is_none() && (name.is_none() || config.is_none())) {
        return Err("timeline: no name".into());
    }
    state
        .with_case_mut(|case| {
            let conn = case.connection();
            match id {
                Some(id) => views::update(conn, id, name.as_deref(), config.as_deref()),
                None => views::create(
                    conn,
                    name.as_deref().unwrap_or_default(),
                    config.as_deref().unwrap_or_default(),
                )
                .map(Some),
            }
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
        .map(TimelineViewDto::from)
        .ok_or_else(|| "timeline: no such view".into())
}

#[tauri::command(async)]
pub fn delete_timeline_view(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state
        .with_case_mut(|case| views::delete(case.connection(), id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn row_dto((e, row): (Event, Option<rows::Row>)) -> TimelineRowDto {
    let gone = row.is_none();
    let mut dto = TimelineRowDto {
        id: String::new(),
        utc: e.utc,
        fall: match e.fall {
            Fall::Exact => None,
            Fall::Ambiguous => Some("ambiguous"),
            Fall::Missing => Some("missing"),
        },
        family: Family::of_type(&e.event_type).as_str(),
        category: catalog::category(&e.event_type).as_str(),
        source_id: e.source,
        user: e.user,
        title: String::new(),
        detail: None,
        path: None,
        file_id: None,
        address: None,
        locator: None,
        raw: None,
        precision: None,
        elsewhere: false,
        deleted: false,
        is_dir: false,
        tags: Vec::new(),
        gone,
        key: TimelineEventKeyDto {
            event_type: e.event_type,
            row_id: e.row,
            local: e.local,
            ts: e.ts,
            ns: e.ns,
        },
    };
    if let Some(row) = row {
        dto.id = row.id;
        dto.title = super::item_tag_commands::excerpt(&row.title);
        dto.detail = row.detail;
        dto.path = row.path;
        dto.file_id = row.file_id;
        dto.address = row.address;
        dto.locator = row.locator;
        dto.raw = row.raw;
        dto.precision = row.precision.map(|p| p.as_str());
        dto.elsewhere = row.elsewhere;
        dto.deleted = row.deleted;
        dto.is_dir = row.is_dir;
        dto.tags = row.tags.into_iter().map(TagDto::from).collect();
    }
    dto
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineElementDateDto {
    pub event_type: String,
    /// The first and the last of the elements asked for, on the axis.
    pub first: i64,
    pub last: i64,
    pub count: u64,
    /// The event of the first.
    pub key: TimelineEventKeyDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineElementDatesDto {
    pub dates: Vec<TimelineElementDateDto>,
    /// Dates there are but that nothing can rest on ("à vérifier").
    pub odd: u64,
}

/// Elements asked for at a time at most, and read each time the case is held.
const MAX_ELEMENTS: usize = 5_000;
const ELEMENTS: usize = 500;

/// The dates of elements of the case (a file, an artefact, a message), by
/// type: where to look around in the Timeline. Read from the case.
#[tauri::command(async)]
pub fn get_timeline_dates(
    state: State<'_, AppState>,
    family: String,
    ids: Vec<i64>,
    zone: Option<String>,
) -> Result<TimelineElementDatesDto, String> {
    element_dates(&state, &family, &ids, zone.as_deref())
}

fn element_dates(
    state: &AppState,
    family: &str,
    ids: &[i64],
    zone: Option<&str>,
) -> Result<TimelineElementDatesDto, String> {
    let family = Family::ALL
        .into_iter()
        .find(|f| f.as_str() == family)
        .ok_or_else(|| format!("timeline: {family}"))?;
    if ids.len() > MAX_ELEMENTS {
        return Err(format!("timeline: {} > {MAX_ELEMENTS}", ids.len()));
    }
    let zone = Zone::new(zone).ok_or("timeline: zone")?;
    let now = now();
    let mut out = TimelineElementDatesDto {
        dates: Vec::new(),
        odd: 0,
    };
    let mut found = Vec::new();
    for ids in ids.chunks(ELEMENTS) {
        state
            .with_case(|case| {
                for id in ids {
                    let dates = build::dates_of(case.connection(), family, *id, now)?;
                    found.extend(dates.into_iter().map(|d| (*id, d)));
                }
                Ok::<_, CaseError>(())
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    }
    for (id, d) in found {
        let Ok(at) = d.at else {
            out.odd += 1;
            continue;
        };
        let utc = if d.local {
            zone.of_local(at.ts).0
        } else {
            at.ts
        };
        let key = TimelineEventKeyDto {
            event_type: d.event_type.clone(),
            row_id: id,
            local: d.local,
            ts: at.ts,
            ns: at.ns,
        };
        match out.dates.iter_mut().find(|o| o.event_type == d.event_type) {
            Some(o) => {
                o.count += 1;
                o.last = o.last.max(utc);
                if utc < o.first {
                    (o.first, o.key) = (utc, key);
                }
            }
            None => out.dates.push(TimelineElementDateDto {
                event_type: d.event_type,
                first: utc,
                last: utc,
                count: 1,
                key,
            }),
        }
    }
    Ok(out)
}

/// The rank of an event in the table; `None`: filtered out.
#[tauri::command(async)]
pub fn get_timeline_position(
    state: State<'_, AppState>,
    query: TimelineQueryDto,
    desc: bool,
    event: TimelineEventKeyDto,
) -> Result<Option<u64>, String> {
    let index = existing(&state)?;
    let (filter, window, zone) = query.parts(&state)?;
    let event = Event {
        utc: 0,
        fall: Fall::Exact,
        local: event.local,
        ts: event.ts,
        ns: event.ns,
        event_type: event.event_type,
        row: event.row_id,
        source: 0,
        user: String::new(),
    };
    let mut reader = index.reader();
    reader
        .position(&filter, window, &zone, desc, &event)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineFilterDto {
    /// What the queries name it (`TimelineQueryDto::matched`).
    pub name: String,
    /// The search running; `null`: ready.
    pub job_id: Option<JobId>,
}

/// Finds the rows holding `text` and carrying one of `tags` (each when
/// given), for the queries that then name the answer. Searching the case takes
/// seconds: a job (`timeline://progress`, phase `search`), to cancel when the
/// text changes. `words`: this application's own words that `text` is found in
/// once translated, looked for in the artefacts of `kinds`, which hold some.
#[tauri::command(async)]
pub fn prepare_timeline_filter(
    app: AppHandle,
    state: State<'_, AppState>,
    text: String,
    kinds: Vec<String>,
    words: Vec<String>,
    tags: Vec<i64>,
) -> Result<TimelineFilterDto, String> {
    let index = existing(&state)?;
    let marks = if tags.is_empty() {
        String::new()
    } else {
        state
            .with_case(|case| filter::marks_state(case.connection()))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
    };
    let name = format!("{}\n{words:?}\n{tags:?}\n{marks}", text.trim());
    // While a build goes on, the index changes again and again: what was found once
    // is kept until it ends.
    let building = session(&state).build.is_some();
    let known = index.reader().has_matched(&name, building);
    if known.map_err(|e| e.to_string())? {
        return Ok(TimelineFilterDto { name, job_id: None });
    }
    let (job, cancel) = begin_job(&state, &mut session(&state));
    let owned = (*state).clone();
    let named = name.clone();
    std::thread::spawn(move || {
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let needle = filter::Needle::new(&text).map(|n| n.or_words(kinds, &words));
            search(&owned, &index, &named, needle, &tags, &cancel, &mut |p| {
                let _ = app.emit("timeline://progress", ProgressPayload { job_id: job, ..p });
            })
        }))
        .unwrap_or_else(|_| Err("le filtre de la Timeline a planté".into()));
        end_job(&owned, job);
        let _ = app.emit(
            "timeline://done",
            DonePayload {
                job_id: job,
                phase: "search",
                cancelled: cancel.is_cancelled(),
                error: done.err(),
            },
        );
    });
    Ok(TimelineFilterDto {
        name,
        job_id: Some(job),
    })
}

fn search(
    state: &AppState,
    index: &Index,
    name: &str,
    needle: Option<filter::Needle>,
    tags: &[i64],
    cancel: &CancellationToken,
    say: &mut dyn FnMut(ProgressPayload),
) -> Result<(), String> {
    let mut found: Option<HashMap<Family, Refs>> = None;
    if !tags.is_empty() {
        found = Some(
            state
                .with_case(|case| filter::tagged(case.connection(), tags))
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?,
        );
    }
    if let Some(needle) = needle {
        let built = index.built().map_err(|e| e.to_string())?;
        let parts = state
            .with_case(|case| build::coverage(case.connection(), &built))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let total = parts.iter().map(|p| p.rows).sum();
        let mut texts: HashMap<Family, Refs> = HashMap::new();
        let (mut done, mut said) = (0, Instant::now());
        for part in &parts {
            let refs = texts.entry(part.family).or_default();
            let mut cursor = state
                .with_case_retrying(|case| Cursor::new(case.connection(), part.source, part.family))
                .map_err(|e| e.to_string())?;
            while !cursor.done() {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                done += state
                    .with_case_mut(|case| {
                        filter::search_chunk(
                            case.connection(),
                            part.source,
                            part.family,
                            &mut cursor,
                            &needle,
                            refs,
                        )
                    })
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
                if said.elapsed() >= PROGRESS_EVERY {
                    said = Instant::now();
                    say(ProgressPayload {
                        job_id: 0,
                        phase: "search",
                        done,
                        total,
                        source_id: part.source,
                        family: part.family.as_str(),
                    });
                }
                state.let_others_pass();
            }
        }
        found = Some(match found {
            None => texts,
            Some(mut tagged) => {
                for (family, refs) in &mut tagged {
                    refs.intersect(texts.get(family).unwrap_or(&Refs::default()));
                }
                tagged
            }
        });
    }
    index
        .reader()
        .match_rows(name, &found.unwrap_or_default(), &|| cancel.is_cancelled())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use forensics_core::case::file_refs::{upsert_files, NewFile};
    use forensics_core::case::{hosts, sources};

    use super::*;

    fn state_with_files(dir: &std::path::Path, n: i64) -> (AppState, i64) {
        let case = Case::create(dir, "T", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let source = sources::add_source(
            conn,
            &sources::NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        let files: Vec<NewFile> = (0..n)
            .map(|i| NewFile {
                address: format!("ntfs:{i}"),
                name: format!("f{i}.txt"),
                path: format!("/f{i}.txt"),
                created: Some(format!("2026-01-{:02} 10:00:00", i % 28 + 1)),
                ..Default::default()
            })
            .collect();
        upsert_files(conn, source, None, &files).unwrap();
        let state = AppState::new();
        state.replace_current_case(case);
        (state, source)
    }

    fn query(source_ids: Option<Vec<i64>>, matched: Option<String>) -> TimelineQueryDto {
        TimelineQueryDto {
            source_ids,
            event_types: None,
            users: None,
            matched,
            zone: Some("Europe/Paris".into()),
            start: 0,
            end: 4_000_000_000,
        }
    }

    fn total(state: &AppState, q: TimelineQueryDto) -> u64 {
        let index = existing(state).unwrap();
        let (filter, window, zone) = q.parts(state).unwrap();
        chart(&index, &filter, window, &zone, None, "category", 250)
            .unwrap()
            .total
    }

    #[test]
    fn a_timeline_is_built_asked_and_brought_up_to_date() {
        let dir = tempfile::tempdir().unwrap();
        let (state, source) = state_with_files(dir.path(), 12_000);
        assert!(!timeline_state(&state).unwrap().prepared);
        assert!(existing(&state).is_err());

        let cancel = CancellationToken::new();
        index_of(&state, true).unwrap();
        let parts = timeline_state(&state).unwrap().parts;
        assert_eq!((parts.len(), parts[0].state), (1, "missing"));
        build_all(&state, &cancel, &mut |_| {}).unwrap();
        let ready = timeline_state(&state).unwrap();
        assert_eq!(
            (ready.parts[0].state, ready.parts[0].events),
            ("ready", 12_000)
        );
        assert_eq!(total(&state, query(None, None)), 12_000);
        assert_eq!(total(&state, query(Some(vec![]), None)), 0);

        let ids: Vec<i64> = state
            .with_case(|case| {
                let mut stmt = case
                    .connection()
                    .prepare("SELECT id FROM file_ref ORDER BY id LIMIT 28")
                    .unwrap();
                let ids = stmt.query_map([], |r| r.get(0)).unwrap();
                ids.map(Result::unwrap).collect()
            })
            .unwrap();
        let dates = element_dates(&state, "file", &ids, None).unwrap().dates;
        assert_eq!((dates.len(), dates[0].count), (1, 28));
        assert_eq!(dates[0].last - dates[0].first, 27 * 86_400);
        assert_eq!(dates[0].key.row_id, ids[0]);

        // The text, then a source taken out of the case.
        let index = existing(&state).unwrap();
        let needle = filter::Needle::new("F11.TXT");
        search(&state, &index, "x", needle, &[], &cancel, &mut |_| {}).unwrap();
        assert_eq!(total(&state, query(None, Some("x".into()))), 1);
        state
            .with_case(|case| {
                case.connection()
                    .execute("UPDATE source SET deleted_on = 'x' WHERE id = ?1", [source])
                    .unwrap()
            })
            .unwrap();
        assert_eq!(total(&state, query(None, None)), 0);
    }

    /// Refused for as long as the save took, by a treatment that had said it was over.
    #[test]
    fn closing_the_case_waits_for_a_job_that_only_saves_it() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = state_with_files(dir.path(), 1);
        let (job, cancel) = state.start_job();
        only_saves(&state, job, &cancel);
        let saving = {
            let state = state.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                end_job(&state, job);
            })
        };
        stop(&state);
        assert!(state.take_current_case_if_idle().unwrap().is_some());
        saving.join().unwrap();
    }

    #[test]
    fn a_cancelled_build_leaves_the_part_to_be_built_and_the_case_free() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = state_with_files(dir.path(), 12_000);
        index_of(&state, true).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        build_all(&state, &cancel, &mut |_| {}).unwrap();
        assert_eq!(timeline_state(&state).unwrap().parts[0].state, "missing");
        stop(&state);
        assert!(session(&state).index.is_none());
        assert!(state.take_current_case_if_idle().unwrap().is_some());
        // Nothing holds the index any more.
        std::fs::remove_dir_all(dir.path()).unwrap();
    }
}
