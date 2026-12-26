//! "Recherche simple": a text or bytes looked for in the bytes of the chosen
//! sources (`forensics_core::search`), each hit given the volume and file it
//! lies in (`search::owners`, over the case's file table), all kept in the
//! case (`case::raw_search`) until the user deletes the search.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use forensics_core::case::item_tags::{self, SearchHitKind};
use forensics_core::case::parts::{Connection, Parts};
use forensics_core::case::raw_search::{self, NewRawHit, Place};
use forensics_core::case::{artifact_query, file_refs, sources, CaseError};
use forensics_core::filesystem::FileSystem;
use forensics_core::search::owners::{Owner, VolumeMap};
use forensics_core::search::{self, parse_hex_pattern, RawHit, RawQuery};
use forensics_core::ForensicsError;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::commands::filesystem_commands::mount_volume;
use crate::commands::tag_commands::TagDto;
use crate::events::{RawSearchDonePayload, RawSearchProgressPayload};
use crate::state::{AppState, JobId, SourceId};

/// Hits kept at most by one search: a common word over a whole disk would
/// otherwise fill the case. The search says it stopped there.
// ponytail: fixed cap; a setting if real cases need more.
const MAX_HITS: usize = 100_000;
/// Bytes kept on each side of a hit, shown around it.
const CONTEXT: u64 = 64;
/// Hits written per transaction.
const WRITE_ROWS: usize = 2_000;
/// Progress events at most this often.
const PROGRESS_EVERY: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchRequest {
    /// `text` or `hex`.
    pub kind: String,
    pub query: String,
    pub case_sensitive: bool,
    /// Ids of `search::ENCODINGS` (text only).
    pub encodings: Vec<String>,
}

/// A case source open in this session.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSource {
    pub row_id: i64,
    pub source_id: SourceId,
}

/// Starts a raw search of `sources` and returns its job id at once; the
/// search is created in the case by the job (`raw-search://progress` says
/// its id), then `raw-search://done`. `volumes`: the open volumes under the
/// sources, whose files the hits are given.
#[tauri::command]
pub fn start_raw_search(
    app: AppHandle,
    state: State<'_, AppState>,
    request: RawSearchRequest,
    sources: Vec<OpenSource>,
    volumes: Vec<OpenSource>,
) -> Result<JobId, String> {
    let query = compile(&request).map_err(|e| e.to_string())?;
    // Its files given while the volume's table is still being written would
    // say "no file" for files not listed yet.
    if let Some(busy) = sources
        .iter()
        .chain(&volumes)
        .find(|s| state.inventory_running(s.row_id))
    {
        let name = state
            .with_case(|c| sources::list_sources(c.connection()))
            .ok()
            .and_then(Result::ok)
            .and_then(|all| all.into_iter().find(|s| s.id == busy.row_id))
            .map_or_else(|| busy.row_id.to_string(), |s| s.display_name);
        return Err(format!(
            "inventaire en cours sur « {name} » : attendez sa fin"
        ));
    }
    let owned = (*state).clone();
    let (job_id, cancel) = owned.start_job();
    // Their volumes are not reset under the search (it holds their file ids).
    let rows: Vec<i64> = sources.iter().chain(&volumes).map(|s| s.row_id).collect();
    owned.begin_search(&rows);
    std::thread::spawn(move || {
        let emit = |event: Event| {
            let _ = match event {
                Event::Progress(p) => app.emit("raw-search://progress", p),
                Event::Done(d) => app.emit("raw-search://done", d),
            };
        };
        run(
            &emit, &owned, job_id, &cancel, &request, &query, &sources, &volumes,
        );
        owned.end_search(&rows);
        owned.finish_job(job_id);
    });
    Ok(job_id)
}

fn compile(request: &RawSearchRequest) -> Result<RawQuery, ForensicsError> {
    if request.kind == "hex" {
        RawQuery::hex(&parse_hex_pattern(&request.query)?)
    } else {
        RawQuery::text(&request.query, request.case_sensitive, &request.encodings)
    }
}

/// What a running search tells the window.
enum Event {
    Progress(RawSearchProgressPayload),
    Done(RawSearchDonePayload),
}

type Emit<'a> = &'a (dyn Fn(Event) + Sync);

#[allow(clippy::too_many_arguments)]
fn run(
    app: Emit,
    state: &AppState,
    job_id: JobId,
    cancel: &forensics_core::job::CancellationToken,
    request: &RawSearchRequest,
    query: &RawQuery,
    open: &[OpenSource],
    volumes: &[OpenSource],
) {
    // A source inside another one chosen (a partition of an image) is read
    // with it, once: kept only to give hits their files. Not an unlocked
    // BitLocker volume: what it reads is its plain content, not the bytes
    // laid out where it lies -- it is searched on its own.
    let inside: Vec<i64> = open
        .iter()
        .flat_map(|o| {
            let subtree = state
                .with_case(|c| sources::list_subtree(c.connection(), o.row_id))
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            raw_search::volume_bases(&subtree, o.row_id)
                .into_iter()
                .map(|(row, _)| row)
                .filter(move |&row| row != o.row_id)
        })
        .collect();
    let (covered, mut open): (Vec<OpenSource>, Vec<OpenSource>) = open
        .iter()
        .partition(|s| inside.contains(&s.row_id) && !unlocked(state, s.source_id));
    // The unlocked BitLocker volumes under the sources chosen: their plain
    // content is searched too (the bytes where they lie are encrypted).
    for v in volumes {
        if unlocked(state, v.source_id) && !open.iter().any(|o| o.row_id == v.row_id) {
            open.push(*v);
        }
    }
    let volumes: Vec<OpenSource> = volumes.iter().copied().chain(covered).collect();
    let (open, volumes) = (&open[..], &volumes[..]);

    let names: HashMap<i64, String> = state
        .with_case(|c| sources::list_sources(c.connection()))
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
        .into_iter()
        .map(|s| (s.id, s.display_name))
        .collect();
    let source_names = open
        .iter()
        .map(|s| names.get(&s.row_id).cloned().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(", ");
    // BitLocker volumes left locked: their content could not be searched.
    let mut locked: Vec<String> = volumes
        .iter()
        .chain(open)
        .filter(|v| state.bitlocker(v.source_id).is_some_and(|b| b.locked))
        .map(|v| names.get(&v.row_id).cloned().unwrap_or_default())
        .collect();
    locked.sort();
    locked.dedup();
    let encodings = if request.kind == "hex" {
        String::new()
    } else {
        request.encodings.join(",")
    };
    let search_id = match state.with_case_retrying(|c| {
        raw_search::create(
            c.connection(),
            &raw_search::NewRawSearch {
                query: &request.query,
                kind: if request.kind == "hex" { "hex" } else { "text" },
                case_sensitive: request.case_sensitive,
                encodings: &encodings,
                sources: &source_names,
            },
        )
    }) {
        Ok(id) => id,
        Err(e) => return done(app, job_id, 0, "failed", Some(e.to_string())),
    };

    let lengths: Vec<u64> = open
        .iter()
        .map(|s| {
            state
                .volume_source(s.source_id)
                .map(|d| d.len())
                .unwrap_or(0)
        })
        .collect();
    let total: u64 = lengths.iter().sum();
    // Hits found so far, all sources together: also what the progress shows.
    let found = AtomicUsize::new(0);
    let progress = Progress::new(app, job_id, search_id, total, &found);
    progress.emit(0, "scan", true);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8);
    // The cap reached with sources left unread.
    let mut capped = false;
    let mut unreadable = 0u64;
    let mut error: Option<String> = None;
    let mut before = 0u64;
    for (src, len) in open.iter().zip(&lengths) {
        if cancel.is_cancelled() {
            break;
        }
        if found.load(Ordering::Relaxed) >= MAX_HITS {
            capped = true;
            break;
        }
        let data = match state.volume_source(src.source_id) {
            Ok(d) => d,
            Err(e) => {
                error = Some(e.to_string());
                continue;
            }
        };
        // The scan hands each hit on as it finds it; one writer places it
        // (mapping a volume the first time a hit falls in it, while the scan
        // goes on), reads its context and stores it -- so the hits show while
        // the search runs.
        let placer = Placer::new(state, src, volumes, cancel);
        // A wholly encrypted image or disk is read through its decrypted
        // view (`volume_source`): its hits' offsets are of that view.
        let decrypted = state
            .bitlocker(src.source_id)
            .is_some_and(|b| b.decrypted.is_some());
        let (tx, rx) = std::sync::mpsc::sync_channel::<RawHit>(4_096);
        let (scanned, written) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                write_hits(
                    state,
                    search_id,
                    Read {
                        src,
                        data: data.as_ref(),
                        decrypted,
                    },
                    placer,
                    rx,
                    cancel,
                )
            });
            let scanned = search::scan(
                data.as_ref(),
                0..*len,
                query,
                threads,
                cancel,
                &|hit| {
                    if found.fetch_add(1, Ordering::Relaxed) >= MAX_HITS {
                        return false;
                    }
                    // The writer gone (cancelled, or the case refused a
                    // write): stop.
                    tx.send(hit).is_ok()
                },
                &|d| progress.emit(before + d, "scan", false),
            );
            drop(tx);
            progress.emit(before + len, "files", true);
            let written = writer
                .join()
                .unwrap_or_else(|_| Err("l'écriture des résultats a planté".into()));
            (scanned, written)
        });
        if let Err(e) = written {
            error = Some(e);
        }
        match scanned {
            Ok(n) => unreadable += n,
            Err(ForensicsError::Cancelled) => break,
            Err(e) => error = Some(e.to_string()),
        }
        before += len;
    }

    let stored = found.load(Ordering::Relaxed).min(MAX_HITS);
    let end = if cancel.is_cancelled() {
        "cancelled"
    } else if error.is_some() {
        "failed"
    } else if capped || found.load(Ordering::Relaxed) > MAX_HITS {
        "capped"
    } else {
        "done"
    };
    let mut notes = Vec::new();
    if !query.skipped.is_empty() {
        notes.push(format!("skipped:{}", query.skipped.join(",")));
    }
    if unreadable > 0 {
        notes.push(format!("unreadable:{unreadable}"));
    }
    if !locked.is_empty() {
        notes.push(format!("locked:{}", locked.join(", ")));
    }
    if let Some(e) = &error {
        notes.push(format!("error:{e}"));
    }
    let note = (!notes.is_empty()).then(|| notes.join("\n"));
    let _ = state.with_case_retrying(|c| {
        raw_search::finish(c.connection(), search_id, end, note.as_deref())
    });
    crate::journal::raw_search_performed(
        state,
        search_id,
        &request.kind,
        &source_names,
        stored,
        end,
    );
    done(app, job_id, search_id, end, note);
}

fn done(app: Emit, job_id: JobId, search_id: i64, state: &str, note: Option<String>) {
    app(Event::Done(RawSearchDonePayload {
        job_id,
        search_id,
        state: state.to_string(),
        note,
    }));
}

/// Progress, sent at most every `PROGRESS_EVERY` unless forced.
struct Progress<'a> {
    app: Emit<'a>,
    job_id: JobId,
    search_id: i64,
    total: u64,
    /// The hits found so far.
    found: &'a AtomicUsize,
    last: Mutex<Option<Instant>>,
}

impl<'a> Progress<'a> {
    fn new(
        app: Emit<'a>,
        job_id: JobId,
        search_id: i64,
        total: u64,
        found: &'a AtomicUsize,
    ) -> Self {
        Self {
            app,
            job_id,
            search_id,
            total,
            found,
            last: Mutex::new(None),
        }
    }

    fn emit(&self, done: u64, phase: &str, force: bool) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if !force && last.is_some_and(|t| t.elapsed() < PROGRESS_EVERY) {
            return;
        }
        *last = Some(Instant::now());
        (self.app)(Event::Progress(RawSearchProgressPayload {
            job_id: self.job_id,
            search_id: self.search_id,
            done,
            total: self.total,
            phase: phase.to_string(),
            // Past the cap the count goes on a little: what is kept is the cap.
            hits: self.found.load(Ordering::Relaxed).min(MAX_HITS) as u64,
        }));
    }
}

/// Hits are stored in batches at most this long after they were found.
const FLUSH_EVERY: Duration = Duration::from_secs(1);

/// Whether `source_id` is an unlocked BitLocker volume -- a partition
/// registered as its decrypted view, or an image or disk whose decrypted view
/// is kept apart: what it reads, or mounts, is its plain content.
fn unlocked(state: &AppState, source_id: SourceId) -> bool {
    state.bitlocker(source_id).is_some_and(|b| !b.locked)
}

/// What a source's hits were read from: the source, the bytes read, whether
/// those are its decrypted view.
struct Read<'a> {
    src: &'a OpenSource,
    data: &'a dyn forensics_core::datasource::DataSource,
    decrypted: bool,
}

/// The writer of a source's hits: placed, given their context, stored in
/// batches. A hit is never stored placed with half a map: cancelled, the
/// batch being placed is dropped; those stored before stay.
fn write_hits(
    state: &AppState,
    search_id: i64,
    read: Read,
    mut placer: Placer,
    rx: std::sync::mpsc::Receiver<RawHit>,
    cancel: &forensics_core::job::CancellationToken,
) -> Result<(), String> {
    let Read {
        src,
        data,
        decrypted,
    } = read;
    use std::sync::mpsc::RecvTimeoutError;
    let len = data.len();
    let mut batch: Vec<RawHit> = Vec::new();
    let mut since = Instant::now();
    loop {
        let open = match rx.recv_timeout(FLUSH_EVERY) {
            Ok(hit) => {
                batch.push(hit);
                true
            }
            Err(RecvTimeoutError::Timeout) => true,
            Err(RecvTimeoutError::Disconnected) => false,
        };
        let due = batch.len() >= WRITE_ROWS || !open || since.elapsed() >= FLUSH_EVERY;
        if due && !batch.is_empty() {
            let mut rows = Vec::with_capacity(batch.len());
            for hit in batch.drain(..) {
                let Some((volume_id, owner, place)) = placer.place(hit.offset) else {
                    return Ok(()); // cancelled while a volume was mapped
                };
                let start = hit.offset.saturating_sub(CONTEXT);
                let end = (hit.offset + hit.len as u64 + CONTEXT).min(len);
                rows.push(NewRawHit {
                    source_id: src.row_id,
                    offset: hit.offset,
                    length: hit.len as u64,
                    encodings: hit.encodings,
                    context: data.read_range(start..end).unwrap_or_default(),
                    context_start: start,
                    volume_id,
                    file_id: owner.map(|o| o.file_id),
                    file_offset: owner.map(|o| o.file_offset),
                    place,
                    decrypted,
                });
            }
            if cancel.is_cancelled() {
                return Ok(());
            }
            state
                .with_case_retrying(|c| raw_search::add_hits(c.connection(), search_id, &rows))
                .map_err(|e| e.to_string())?;
            since = Instant::now();
        }
        if !open {
            return Ok(());
        }
    }
}

/// A volume mounted and its map.
type Mapped = (Arc<dyn FileSystem>, Arc<VolumeMap>);

/// A volume laid out in the source searched, and its map once a hit fell in
/// it (`None` inside: it has none -- not mountable, no file table).
struct PlacedVolume {
    row: i64,
    source_id: SourceId,
    base: u64,
    end: u64,
    map: Option<Option<Mapped>>,
}

/// Where the hits of one source lie: the open volumes under it whose bytes
/// are laid out in it (`raw_search::volume_bases`), innermost last.
struct Placer<'a> {
    state: &'a AppState,
    cancel: &'a forensics_core::job::CancellationToken,
    volumes: Vec<PlacedVolume>,
}

impl<'a> Placer<'a> {
    fn new(
        state: &'a AppState,
        src: &OpenSource,
        volumes: &[OpenSource],
        cancel: &'a forensics_core::job::CancellationToken,
    ) -> Self {
        let subtree = state
            .with_case(|c| sources::list_subtree(c.connection(), src.row_id))
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let sizes: HashMap<i64, (Option<i64>, Option<u64>)> = subtree
            .iter()
            .map(|s| (s.id, (s.parent_id, s.size_bytes)))
            .collect();
        // A volume's size, else its container's (an APFS volume has none).
        let size_of = |mut row: i64| loop {
            match sizes.get(&row) {
                Some((_, Some(size))) => return Some(*size),
                Some((Some(parent), None)) => row = *parent,
                _ => return None,
            }
        };
        let mut bases = raw_search::volume_bases(&subtree, src.row_id);
        // The innermost volumes last: a file found there wins.
        bases.sort_by_key(|&(_, base)| base);
        let placed = bases
            .into_iter()
            .filter_map(|(row, base)| {
                let volume = volumes.iter().chain([src]).find(|v| v.row_id == row)?;
                // An unlocked BitLocker volume under the source: its bytes
                // there are encrypted -- a hit in them lies in the volume, in
                // no file (its files are those of its plain content, searched
                // on its own).
                let encrypted = row != src.row_id && unlocked(state, volume.source_id);
                // The case's size, else what the open source reads (an image
                // added as is has none recorded).
                let opened = state
                    .volume_source(volume.source_id)
                    .map(|d| d.len())
                    .unwrap_or(0);
                let size = size_of(row)
                    .filter(|&s| s > 0)
                    .or((opened > 0).then_some(opened))?;
                Some(PlacedVolume {
                    row,
                    source_id: volume.source_id,
                    base,
                    end: base + size,
                    map: encrypted.then_some(None),
                })
            })
            .collect();
        Self {
            state,
            cancel,
            volumes: placed,
        }
    }

    /// The volume and file at `offset`; `None` when cancelled while a
    /// volume was being mapped (the hit can't be placed right).
    fn place(&mut self, offset: u64) -> Option<(Option<i64>, Option<Owner>, Place)> {
        let mut out = (None, None, Place::Outside);
        for v in &mut self.volumes {
            if offset < v.base || offset >= v.end {
                continue;
            }
            if v.map.is_none() {
                let map = mapped(self.state, v.row, v.source_id, self.cancel);
                if self.cancel.is_cancelled() {
                    return None;
                }
                v.map = Some(map);
            }
            let owner = match &v.map {
                Some(Some((fs, map))) => map.find(fs.as_ref(), offset - v.base),
                _ => None,
            };
            match owner {
                Some(o) => {
                    let place = if o.in_record {
                        Place::Record
                    } else if o.slack {
                        Place::Slack
                    } else {
                        Place::File
                    };
                    out = (Some(v.row), Some(o), place);
                }
                None if out.1.is_none() => out = (Some(v.row), None, Place::Volume),
                None => {}
            }
        }
        Some(out)
    }
}

/// Volume `row` mounted and mapped: the map kept by the app while the
/// volume's file table is the same (`AppState::volume_map`), so the next
/// search over it needn't open every file again.
fn mapped(
    state: &AppState,
    row: i64,
    source_id: SourceId,
    cancel: &forensics_core::job::CancellationToken,
) -> Option<Mapped> {
    let fs = mount_volume(state, source_id).ok()?;
    let table = state
        .with_case(|c| file_refs::table_state(c.connection(), row))
        .ok()
        .and_then(Result::ok)?;
    let key = format!("{row}:{table}");
    let map = state.volume_map(row, &key, || {
        let files = state
            .with_case(|c| file_refs::list_files_for_map(c.connection(), row))
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        if files.is_empty() {
            return None;
        }
        VolumeMap::build(fs.as_ref(), &files, cancel)
    })?;
    Some((fs, map))
}

/// A search, as the tree lists it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchDto {
    pub id: i64,
    pub query: String,
    pub kind: String,
    pub case_sensitive: bool,
    pub encodings: Vec<String>,
    pub sources: String,
    pub hits: i64,
    pub state: String,
    pub note: Option<String>,
    pub created_on: String,
}

impl From<raw_search::RawSearchRow> for RawSearchDto {
    fn from(r: raw_search::RawSearchRow) -> Self {
        Self {
            id: r.id,
            query: r.query,
            kind: r.kind,
            case_sensitive: r.case_sensitive,
            encodings: r
                .encodings
                .split(',')
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect(),
            sources: r.sources,
            hits: r.hits,
            state: r.state,
            note: r.note,
            created_on: r.created_on,
        }
    }
}

/// A hit, as the table shows it: the text around it decoded in the encoding
/// it was found in, split so the hit itself can be marked.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawHitDto {
    pub id: i64,
    pub search_id: i64,
    /// Found in the source's decrypted view: its hex view reads that view.
    pub decrypted: bool,
    pub source_row_id: i64,
    pub source_name: String,
    pub offset: u64,
    pub length: u64,
    pub encodings: Vec<String>,
    pub before: String,
    pub matched: String,
    pub after: String,
    pub volume_row_id: Option<i64>,
    pub volume_name: Option<String>,
    pub file_id: Option<i64>,
    pub file_name: Option<String>,
    pub file_path: Option<String>,
    pub file_address: Option<String>,
    pub file_offset: Option<u64>,
    pub place: String,
    /// The hit's own tags.
    pub tags: Vec<TagDto>,
}

impl From<raw_search::RawHitRow> for RawHitDto {
    fn from(r: raw_search::RawHitRow) -> Self {
        let (before, matched, after) = r.context_parts();
        let encodings: Vec<String> = r.encodings.split(',').map(str::to_string).collect();
        Self {
            id: r.id,
            search_id: r.search_id,
            decrypted: r.decrypted,
            source_row_id: r.source_id,
            source_name: r.source_name,
            offset: r.offset,
            length: r.length,
            before,
            matched,
            after,
            encodings,
            volume_row_id: r.volume_id,
            volume_name: r.volume_name,
            file_id: r.file_id,
            file_name: r.file_name,
            file_path: r.file_path,
            file_address: r.file_address,
            file_offset: r.file_offset,
            place: r.place,
            tags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawHitPageDto {
    pub items: Vec<RawHitDto>,
    /// The hits the query keeps, of `total`.
    pub matched: u64,
    pub total: u64,
}

#[tauri::command(async)]
pub fn list_raw_searches(state: State<'_, AppState>) -> Result<Vec<RawSearchDto>, String> {
    state
        .with_case(|c| raw_search::list(c.connection()))
        .map_err(|e| e.to_string())?
        .map(|rows| rows.into_iter().map(RawSearchDto::from).collect())
        .map_err(|e| e.to_string())
}

/// One page (`offset`, `limit`) of search `search_id`'s hits under `query`
/// (the table's column filters, search box, sort, tag -- the Windows
/// artefact tables' rules). The ordered ids are kept, so turning a page reads
/// only that page.
#[tauri::command(async)]
pub fn get_raw_search_hits(
    state: State<'_, AppState>,
    search_id: i64,
    query: serde_json::Value,
    offset: u64,
    limit: u64,
) -> Result<RawHitPageDto, String> {
    let parsed: artifact_query::Query =
        serde_json::from_value(query.clone()).map_err(|e| e.to_string())?;
    let limit = limit.min(1_000);
    if artifact_query::is_plain(&parsed) {
        return state
            .with_case(|c| -> Result<RawHitPageDto, CaseError> {
                let conn = c.connection();
                let (items, total) = raw_search::hits(conn, search_id, offset, limit)?;
                Ok(RawHitPageDto {
                    items: with_tags(conn, items)?,
                    matched: total,
                    total,
                })
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string());
    }
    let total = Cell::new(0);
    let key = |conn: &Connection| {
        total.set(raw_search::hit_count(conn, search_id)?);
        search_key(conn, "raw", search_id, total.get(), &parsed, &query)
    };
    let look = |case: Parts| raw_search::matching_ids(case, search_id, &parsed);
    state.answered(state.search_ids(), key, look, |conn, ids| {
        let page = page_of(ids, offset, limit);
        let rows = in_order(page, raw_search::hits_by_ids(conn, page)?, |r| r.id);
        Ok(RawHitPageDto {
            items: with_tags(conn, rows)?,
            matched: ids.len() as u64,
            total: total.get(),
        })
    })
}

/// What the results kept by `query` were found from (`AppState::answered`): those of
/// `kind` that `of` (a search, a term) had, and their marks when a tag is asked for
/// (a tag filter's result changes with them, not with the results).
pub(crate) fn search_key(
    conn: &Connection,
    kind: &str,
    of: i64,
    total: u64,
    parsed: &artifact_query::Query,
    query: &serde_json::Value,
) -> Result<String, CaseError> {
    let marks = if parsed.tags.is_empty() {
        String::new()
    } else {
        item_tags::search_marks_state(conn)?
    };
    Ok(format!(
        "{kind}\u{1}{of}\u{1}{total}\u{1}{marks}\u{1}{query}"
    ))
}

/// The `limit` ids from `offset`.
pub(crate) fn page_of(ids: &[i64], offset: u64, limit: u64) -> &[i64] {
    let start = (offset as usize).min(ids.len());
    let end = start.saturating_add(limit as usize).min(ids.len());
    &ids[start..end]
}

/// `rows` in the order of `ids` (those missing left out).
pub(crate) fn in_order<T>(ids: &[i64], rows: Vec<T>, id: impl Fn(&T) -> i64) -> Vec<T> {
    let mut by_id: HashMap<i64, T> = rows.into_iter().map(|r| (id(&r), r)).collect();
    ids.iter().filter_map(|i| by_id.remove(i)).collect()
}

/// Hit `id` as the table shows it, for the bottom of the tag view.
#[tauri::command(async)]
pub fn get_raw_search_hit(
    state: State<'_, AppState>,
    id: i64,
) -> Result<Option<RawHitDto>, String> {
    state
        .with_case(|c| -> Result<Option<RawHitDto>, CaseError> {
            let conn = c.connection();
            Ok(with_tags(conn, raw_search::hits_by_ids(conn, &[id])?)?.pop())
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn with_tags(
    conn: &Connection,
    rows: Vec<raw_search::RawHitRow>,
) -> Result<Vec<RawHitDto>, CaseError> {
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let mut tags = item_tags::search_hit_tags_of(conn, SearchHitKind::Raw, &ids)?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let own = tags.remove(&r.id).unwrap_or_default();
            RawHitDto {
                tags: own.into_iter().map(TagDto::from).collect(),
                ..RawHitDto::from(r)
            }
        })
        .collect())
}

#[tauri::command]
pub fn delete_raw_search(state: State<'_, AppState>, search_id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|c| raw_search::delete(c.connection(), search_id))
        .map_err(|e| e.to_string())?;
    crate::journal::raw_search_deleted(&state, search_id);
    Ok(())
}

/// An encoding the search window offers.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncodingDto {
    pub id: &'static str,
    pub label: &'static str,
    pub default: bool,
}

#[tauri::command]
pub fn list_search_encodings() -> Vec<EncodingDto> {
    search::ENCODINGS
        .iter()
        .map(|e| EncodingDto {
            id: e.id,
            label: e.label,
            default: e.default,
        })
        .collect()
}

#[tauri::command]
pub fn cancel_job(state: State<'_, AppState>, job_id: JobId) -> Result<(), String> {
    state.cancel_job(job_id).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensics_core::case::file_refs::NewFile;
    use forensics_core::datasource::file_source::FileDataSource;
    use forensics_core::inventory::InventorySink;

    struct Sink<'a> {
        case: &'a forensics_core::case::Case,
        source_id: i64,
    }

    impl InventorySink for Sink<'_> {
        fn write_dir(
            &mut self,
            parent: Option<i64>,
            files: &[NewFile],
        ) -> Result<Vec<i64>, String> {
            file_refs::upsert_files(self.case.connection(), self.source_id, parent, files)
                .map_err(|e| e.to_string())
        }
    }

    /// The whole path on a real NTFS image: its bytes searched, each hit
    /// given its file through the case's inventory and stored -- a small
    /// file's content in its own MFT record, a large one's in its clusters.
    #[test]
    fn a_raw_search_stores_each_hit_with_its_file() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/ntfs_basic.img"
        );
        let dir = tempfile::tempdir().unwrap();
        let case = forensics_core::case::Case::create(
            dir.path(),
            "RAW",
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap();
        let state = AppState::new();
        state.replace_current_case(case);
        let source = std::sync::Arc::new(FileDataSource::open(path.as_ref()).unwrap());
        let row = state
            .with_case(|c| {
                let conn = c.connection();
                let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
                sources::add_source(
                    conn,
                    &sources::NewSource {
                        host_id: host,
                        display_name: "ntfs_basic.img",
                        backend_kind: "raw_image",
                        origin_path: Some(path),
                        ..Default::default()
                    },
                )
                .unwrap()
            })
            .unwrap();
        let source_id = state.insert_source_arc(source);
        state.set_source_case_meta(source_id, 1, row, None);
        let fs = mount_volume(&state, source_id).unwrap();
        state
            .with_case(|c| {
                forensics_core::inventory::inventory_volume(
                    fs.as_ref(),
                    &mut Sink {
                        case: c,
                        source_id: row,
                    },
                    &forensics_core::job::CancellationToken::new(),
                    None,
                    &mut |_| {},
                )
                .unwrap()
            })
            .unwrap();
        let big = fs
            .open_file("/1000-bytes-file")
            .unwrap()
            .read_range(0..12)
            .unwrap();

        let search = |kind: &str, query: String| {
            let request = RawSearchRequest {
                kind: kind.into(),
                query,
                case_sensitive: true,
                encodings: vec!["utf-8".into()],
            };
            let compiled = compile(&request).unwrap();
            let open = [OpenSource {
                row_id: row,
                source_id,
            }];
            let cancel = forensics_core::job::CancellationToken::new();
            run(&|_| {}, &state, 1, &cancel, &request, &compiled, &open, &[]);
            let id = state
                .with_case(|c| raw_search::list(c.connection()).unwrap()[0].id)
                .unwrap();
            state
                .with_case(|c| raw_search::hits(c.connection(), id, 0, 100).unwrap().0)
                .unwrap()
        };

        let small = search("text", "12345".into());
        let in_record = small
            .iter()
            .find(|h| h.place == "record")
            .expect("a hit in the file's MFT record");
        assert_eq!(in_record.file_path.as_deref(), Some("/file-with-12345"));

        // The volume's map is kept for the next search over it.
        let table = state
            .with_case(|c| file_refs::table_state(c.connection(), row).unwrap())
            .unwrap();
        assert!(state
            .volume_map(row, &format!("{row}:{table}"), || panic!("mapped again"))
            .is_some());

        // Cancelled: the search says so and keeps nothing half placed.
        let request = RawSearchRequest {
            kind: "text".into(),
            query: "12345".into(),
            case_sensitive: true,
            encodings: vec!["utf-8".into()],
        };
        let cancel = forensics_core::job::CancellationToken::new();
        cancel.cancel();
        let open = [OpenSource {
            row_id: row,
            source_id,
        }];
        run(
            &|_| {},
            &state,
            1,
            &cancel,
            &request,
            &compile(&request).unwrap(),
            &open,
            &[],
        );
        let (state_of, hits) = state
            .with_case(|c| {
                let s = raw_search::list(c.connection()).unwrap().remove(0);
                (s.state, s.hits)
            })
            .unwrap();
        assert_eq!((state_of.as_str(), hits), ("cancelled", 0));

        let hex: String = big.iter().map(|b| format!("{b:02X}")).collect();
        let large = search("hex", hex);
        let in_file = large
            .iter()
            .find(|h| h.place == "file")
            .expect("a hit in the file's clusters");
        assert_eq!(in_file.file_path.as_deref(), Some("/1000-bytes-file"));
        assert_eq!(in_file.file_offset, Some(0));
        let at = (in_file.offset - in_file.context_start) as usize;
        assert_eq!(&in_file.context[at..at + 12], &big[..]);
    }

    /// A BitLocker volume is searched in its plain content, whichever way
    /// it is open: a partition registered as its decrypted view (its bytes in
    /// the image are encrypted: a hit there lies in the volume, in no file),
    /// an image wholly encrypted (read through its decrypted view, the hit
    /// says so for its hex view); one left locked is named in the note.
    #[test]
    fn an_unlocked_bitlocker_volume_is_searched_in_its_plain_content() {
        use crate::state::BitLockerState;
        use forensics_core::datasource::memory::BytesSource;
        let dir = tempfile::tempdir().unwrap();
        let case = forensics_core::case::Case::create(
            dir.path(),
            "BL",
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap();
        let state = AppState::new();
        state.replace_current_case(case);
        let add = |name: &str, kind: &str, parent: Option<i64>, offset: Option<u64>| {
            state
                .with_case(|c| {
                    let conn = c.connection();
                    let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
                    sources::add_source(
                        conn,
                        &sources::NewSource {
                            host_id: host,
                            display_name: name,
                            backend_kind: kind,
                            origin_path: Some("/x"),
                            size_bytes: Some(8_192),
                            parent_source_id: parent,
                            partition_offset: offset,
                            ..Default::default()
                        },
                    )
                    .unwrap()
                })
                .unwrap()
        };
        let open = |row: i64, bytes: Vec<u8>| {
            let id = state.insert_source_arc(std::sync::Arc::new(BytesSource::new(bytes)));
            state.set_source_case_meta(id, 1, row, None);
            OpenSource {
                row_id: row,
                source_id: id,
            }
        };
        let unlocked = |decrypted: Option<Vec<u8>>| BitLockerState {
            decrypted: decrypted.map(|b| {
                std::sync::Arc::new(BytesSource::new(b))
                    as std::sync::Arc<dyn forensics_core::datasource::DataSource>
            }),
            info: None,
            locked: false,
            secrets_tried: 0,
            ps4_first_lba: None,
        };
        let with_word = |len: usize, at: usize| {
            let mut b = vec![b'.'; len];
            b[at..at + 6].copy_from_slice(b"secret");
            b
        };
        let search = |open: &[OpenSource], volumes: &[OpenSource]| {
            let request = RawSearchRequest {
                kind: "text".into(),
                query: "secret".into(),
                case_sensitive: true,
                encodings: vec!["utf-8".into()],
            };
            let cancel = forensics_core::job::CancellationToken::new();
            run(
                &|_| {},
                &state,
                1,
                &cancel,
                &request,
                &compile(&request).unwrap(),
                open,
                volumes,
            );
            state
                .with_case(|c| {
                    let s = raw_search::list(c.connection()).unwrap().remove(0);
                    let hits = raw_search::hits(c.connection(), s.id, 0, 100).unwrap().0;
                    (s.note, hits)
                })
                .unwrap()
        };

        // An image with a BitLocker partition at 4096: in the image's bytes
        // the word lies in the encrypted part (as if by chance), in the
        // partition's plain content at 50.
        let image = add("disk.img", "raw_image", None, None);
        let part = add("Basic data", "partition", Some(image), Some(4_096));
        let image_src = open(image, with_word(16_384, 5_000));
        let part_src = open(part, with_word(8_192, 50));
        state.set_bitlocker(part_src.source_id, unlocked(None));
        let (_, hits) = search(&[image_src], &[part_src]);
        let in_image = hits.iter().find(|h| h.source_id == image).unwrap();
        assert_eq!(
            (in_image.offset, in_image.place.as_str(), in_image.volume_id),
            (5_000, "volume", Some(part))
        );
        assert_eq!(in_image.file_id, None, "encrypted bytes: no file");
        let in_plain = hits.iter().find(|h| h.source_id == part).unwrap();
        assert_eq!((in_plain.offset, in_plain.decrypted), (50, false));
        assert_eq!(hits.len(), 2);

        // An image wholly encrypted: searched through its decrypted view.
        let whole = add("key.img", "raw_image", None, None);
        let whole_src = open(whole, vec![b'.'; 8_192]);
        state.set_bitlocker(whole_src.source_id, unlocked(Some(with_word(8_192, 700))));
        let (_, hits) = search(&[whole_src], &[]);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].offset, hits[0].decrypted), (700, true));

        // Left locked: said.
        let locked = add("Locked", "partition", Some(image), Some(12_288));
        let locked_src = open(locked, vec![b'.'; 4_096]);
        state.set_bitlocker(
            locked_src.source_id,
            BitLockerState {
                locked: true,
                ..unlocked(None)
            },
        );
        let (note, _) = search(&[image_src], &[locked_src]);
        assert!(note.unwrap_or_default().contains("locked:Locked"));
    }
}
