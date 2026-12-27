//! "Traitements": case-wide jobs run over the file table (`file_ref`,
//! populated by each volume's inventory) of one or more selected sources.
//! One module per treatment -- `types` (file types), `hashing`,
//! `comparison` (hash bases), `archives` and `embedded` (inclusion of a
//! file's contents), `windows` (Windows artefacts), `extraction` -- over
//! the engine here.
//!
//! The engine ([`spawn_treatment`]): a [`Treatment`] says what to do with
//! one file and how to store the result; the engine does the rest -- for
//! each selected source in turn, a worker pool sized from the user's own
//! setting (`AppSettings::treatment_threads`, Réglages) and capped by the
//! volume (`FileSystem::preferred_read_concurrency`: NTFS 4), same
//! `std::thread::scope` + atomic-work-claiming shape as
//! `NtfsFs::scan_mft_records_with`. Files are reopened by address alone:
//! `FileSystem::open_entry` tries `address` before `path` everywhere (the
//! trait's own documented contract). Results are written back to the case
//! in bounded chunks ([`WRITE_CHUNK`]), never holding the case's one lock
//! for the whole run -- the discipline `inventory.rs`'s `TREE_WRITE_CHUNK`
//! established. Same background-job shape as `hash_commands::compute_hash`:
//! a job id back at once, `treatment://progress`/`treatment://done` events,
//! cancellable through the shared `cancel_job` command.
//!
//! **A command registers its job and returns before touching the case or a
//! volume at all** -- listing files and mounting happen inside the spawned
//! thread. A synchronous command runs on the window's main thread: a slow
//! step there froze the whole app (caught live, 2026-09-29).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use forensics_core::case::file_refs::{self, FileForTreatment};
use forensics_core::case::parts::{self, each, once, steps, Connection, Parts};
use forensics_core::case::{
    file_hashes, file_types, hash_matches, hosts, reset, sources, thumbnail_origins,
    windows_artifacts, Case, CaseError,
};
use forensics_core::datasource::counting::CountingSource;
use forensics_core::datasource::DataSource;
use forensics_core::error::ForensicsError;
use forensics_core::export;
use forensics_core::filesystem::{FileSystem, TimeBasis};
use forensics_core::hash::{self, HashAlgorithm};
use forensics_core::job::CancellationToken;
use forensics_core::scan_cache;
use forensics_core::typeid::{self, magic, TypeInfo, HEADER_READ_LEN};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::commands::filesystem_commands::mount_volume;
use crate::commands::settings_commands::get_settings;
use crate::events::{
    CurrentFilePayload, PurgeProgressPayload, TreatmentDonePayload, TreatmentPhasePayload,
    TreatmentProgressPayload,
};
use crate::state::{AppState, JobId, SourceId, VolumeKey};

/// Case-lock write batch size -- see the module doc.
const WRITE_CHUNK: usize = 200;
/// Case rows per write transaction: fewer results when each writes many
/// rows (20 000 artefacts kept the case for half a second and more). One
/// archive's rows are still written in a single transaction.
const WRITE_ROWS: usize = 5_000;
/// How often a long run saves the case, when it saves by itself (Réglages).
const SAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// ... or as soon as its WAL holds this much: a run of 138 million artefacts
/// left 59 GB in it between two saves ten minutes apart. Not more: the case is
/// held while it is committed, 0.3 s for 1 GiB (1 s in a Windows virtual
/// machine) and 7 s for 4 (2026-12-24).
const SAVE_AT_WAL_BYTES: u64 = 1 << 30;

/// Progress is emitted at most this often, across all workers together --
/// by time, not by file count: a count-based step fired ~1000 events within
/// seconds on a real volume, and a burst of them delivered in one tick
/// overflowed React's nested-update limit ("Maximum update depth
/// exceeded", 2026-09-30).
const PROGRESS_INTERVAL_MS: u64 = 150;

/// From this weight on (bytes, for a treatment weighed by size), a file in
/// progress is shown on its own under the overall bar.
const SHOWN_FILE_WEIGHT: u64 = 64 * 1024 * 1024;

/// A file running longer than this is shown under the overall bar, whatever
/// its weight (a big archive, a slow medium), with its progress when the
/// treatment reports one and its elapsed time otherwise.
const SLOW_AFTER_MS: u64 = 1500;

/// How often the ticker names slow files and refreshes the window while a
/// worker sits in one long `process` call (nothing else would emit).
const TICK_MS: u64 = 250;
/// A file on this long is written to the log once (with its address and
/// size): what to look for when a treatment never ends.
const STUCK_LOG_AFTER_S: u64 = 60;

/// Files read in part named in the case's journal, at most (all are counted).
const INCOMPLETE_LISTED: usize = 200;

/// A dummy path handed to `open_entry` when only the address matters.
const BY_ADDRESS_ONLY: &str = "/__treatment_probe__";

/// One treatment: what it does with one file, and how that's stored.
trait Treatment: Send + Sync + 'static {
    type Out: Send;
    /// Its name in the case journal.
    fn name(&self) -> &'static str;
    /// Stack each worker needs (file(1)'s rules recurse -- see
    /// `magic::MAGIC_STACK_SIZE`).
    fn stack_size(&self) -> usize {
        2 * 1024 * 1024
    }
    /// Scratch buffer handed to [`Self::process`], one per worker.
    fn buffer_len(&self) -> usize;
    /// How much of the progress bar `file` counts for: 1 per file, or its
    /// size in bytes for a treatment reading whole files.
    fn weight(&self, _file: &FileForTreatment) -> u64 {
        1
    }
    /// `on_bytes`: bytes of `file` processed so far, as they are -- only a
    /// treatment weighed by size reports any (see [`Self::weight`]).
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> Self::Out;
    /// [`Self::process`], for a file whose results may be many (an event
    /// log's): `part` hands some on as they come -- written while the rest
    /// is read, never held whole -- and the return value is the last of
    /// them. Default: everything at once.
    fn process_parts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(Self::Out),
    ) -> Self::Out {
        let _ = part;
        self.process(fs, file, buf, cancel, on_bytes)
    }
    /// Writes one result; `None` when there's nothing to store.
    fn store(&self, case: &Case, file_id: i64, out: &Self::Out) -> Result<(), CaseError>;
    /// A file whose parts ([`Self::process_parts`]) were written but whose
    /// last never came (the run cancelled while it was read): what its parts
    /// wrote must not pass for its result (a mailbox half indexed taken as
    /// indexed). Default: nothing to undo.
    fn incomplete(&self, _case: &Case, _file_id: i64) -> Result<(), CaseError> {
        Ok(())
    }
    /// The journal summary bucket `out` falls in (a type status, "ok",
    /// "unreadable", ...).
    fn tally(&self, out: &Self::Out) -> String;
    /// Extra journal details (e.g. the algorithms).
    fn details(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    /// Also visit each volume's "Free space" virtual file.
    fn free_space(&self) -> bool {
        false
    }
    /// Files of `source_row` this treatment already has a stored result for
    /// -- skipped unless the run is asked to recompute (the results *are*
    /// the cache).
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        let _ = (case, source_row);
        Ok(Default::default())
    }
    /// Whether it reads the files themselves: `false` for one working on
    /// the case's stored results only (a hash comparison) -- its volumes
    /// are then never mounted, nor refused while being inventoried.
    fn needs_volume(&self) -> bool {
        true
    }
    /// Whether it reads a file's whole content (hashing, extraction,
    /// archive and embedded inclusion): such a treatment leaves entries
    /// flagged as possible decompression bombs alone -- reading one to the
    /// end can take forever, or fill a disk.
    fn reads_whole_content(&self) -> bool {
        false
    }
    /// Called once, before anything is read: what the run needs that may not
    /// work here (an engine to start). An error refuses the whole run.
    fn ready(&self) -> Result<(), String> {
        Ok(())
    }
    /// Removes some of the results of `source_row` the run replaces: whether there
    /// was any. Asked again and again, a step of [`parts::steps`], before
    /// [`Self::prepare`]: removing millions of rows in one go kept every window
    /// waiting.
    fn clear_some(&self, case: &Connection, source_row: i64) -> Result<bool, CaseError> {
        let _ = (case, source_row);
        Ok(false)
    }
    /// Run on each source before its files are listed: what a run must reset
    /// first. The case is lent, never kept, here and in the two questions below.
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        let _ = (case, source_row);
        Ok(())
    }
    /// The only files of `source_row` this treatment can do anything with
    /// (`None`: all) -- whatever `recompute` says.
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        let _ = (case, source_row);
        Ok(None)
    }
    /// Whether `file` is worth visiting at all, told from its row alone (no
    /// read): a file this treatment can't do anything with is neither
    /// counted nor opened. Applied to every run, a selection included.
    fn wanted(&self, file: &FileForTreatment) -> bool {
        let _ = file;
        true
    }
    /// Files larger than this many bytes are left alone (counted apart, in
    /// the end event) -- `None`: no limit.
    fn size_limit(&self) -> Option<u64> {
        None
    }
    /// Whether the run adds rows to the file table (an inclusion), whose new
    /// ones the end event counts.
    fn adds_rows(&self) -> bool {
        false
    }
    /// Case rows `out` writes -- what a write batch is sized by (an
    /// archive's inclusion is up to `MAX_ARCHIVE_ROWS` of them).
    fn rows(&self, out: &Self::Out) -> usize {
        let _ = out;
        1
    }
    /// Reads what the run takes from the case's own rows (its artefacts, its
    /// messages) rather than from the files, once their results are written:
    /// a chunk at a time, saying how far it is ([`say_phase`]) and calling
    /// `between` between two writes -- it saves a long run as it goes. Not
    /// called when the run was cancelled; an error is the run's.
    fn case_rows(
        &self,
        state: &AppState,
        source_row: i64,
        cancel: &CancellationToken,
        between: &mut dyn FnMut(),
    ) -> Result<(), String> {
        let _ = (state, source_row, cancel, between);
        Ok(())
    }
    /// Called once a source's results are all written -- also when the run
    /// was cancelled (what must be closed is): long work checks `cancel`. An
    /// error (a write that failed) makes the run's: never recorded as done.
    fn finished(
        &self,
        state: &AppState,
        source_row: i64,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        let _ = (state, source_row);
        Ok(())
    }
    /// How many results the run has found so far, for the progress window
    /// (`None`: it finds none -- only a search does).
    fn hits(&self) -> Option<u64> {
        None
    }
    /// Called once the whole run is over, with how it ended (an advanced
    /// search records its end in the case).
    fn ended(&self, _state: &AppState, _cancelled: bool, _error: Option<&str>) {}
    /// Called once the whole run is over (cancelled or not): closes what it
    /// produced outside the case and says where it is, for the end event
    /// (an extraction's report), and what went wrong closing it (an archive
    /// that could not be finished: the run is then not a success).
    fn conclude(&self) -> (Option<String>, Option<String>) {
        (None, None)
    }
}

mod archives;
mod case_rows;
mod comparison;
mod embedded;
mod extraction;
mod hashing;
mod indexing;
mod mail;
mod messengers;
mod perceptual;
mod text_search;
mod thumbnails;
#[cfg(test)]
use text_search as text_search_treatment;
pub(crate) use text_search::item_matches;
mod types;
mod windows;

/// `files` without those larger than `max` bytes (`None`: no limit), and how
/// many that left out.
fn apply_size_limit(
    mut files: Vec<FileForTreatment>,
    max: Option<u64>,
) -> (Vec<FileForTreatment>, u64) {
    let Some(max) = max else {
        return (files, 0);
    };
    let before = files.len();
    files.retain(|f| f.size <= max);
    let left_out = (before - files.len()) as u64;
    (files, left_out)
}

/// What a run did, beyond the errors.
#[derive(Debug, Clone, Copy, Default)]
struct RunCounts {
    processed: u64,
    skipped_by_size: u64,
    added: Option<u64>,
    /// Files read in part only (`job::left_out`).
    incomplete: u64,
}

use archives::{
    archive_rows, store_element_rows, with_read_progress, ArchiveInclusion, ArchiveOutcome,
};
use comparison::HashComparison;
use embedded::EmbeddedInclusion;
use extraction::{Extraction, ExtractionArchive};
use hashing::{FileHashing, HASH_BUFFER};
use mail::MailArtifacts;
use messengers::Messengers;
use perceptual::{PerceptualComparison, PerceptualHashing};
use thumbnails::Thumbnails;
use types::TypeIdentification;
use windows::WindowsArtifacts;

// --- Commands -------------------------------------------------------------------

/// A case source a treatment can run on (it has an inventoried file table),
/// with how many files it would visit.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreatableSourceDto {
    pub source_row_id: i64,
    pub files: u64,
    /// Not inventoried yet (a folder of this machine), or to be again: it is
    /// opened and inventoried when the treatment starts.
    pub pending: bool,
    /// Read through this machine's own filesystem (`open_host_source`): a
    /// folder, or a plain file whose table was made that way.
    pub host: bool,
}

#[tauri::command(async)]
pub fn list_treatable_sources(
    state: State<'_, AppState>,
) -> Result<Vec<TreatableSourceDto>, String> {
    let case = &state.in_parts();
    let list = || -> Result<Vec<TreatableSourceDto>, CaseError> {
        let files = file_refs::treatable_sources(case)?;
        once(case, |conn| {
            let host = file_refs::host_sources(conn)?;
            let again = file_refs::sources_to_list_again(conn)?;
            let mut out: Vec<TreatableSourceDto> = files
                .iter()
                .map(|&(source_row_id, files)| TreatableSourceDto {
                    source_row_id,
                    files,
                    pending: again.contains(&source_row_id),
                    host: host.contains(&source_row_id),
                })
                .collect();
            for source_row_id in file_refs::host_sources_to_inventory(conn)? {
                if !out.iter().any(|t| t.source_row_id == source_row_id) {
                    out.push(TreatableSourceDto {
                        source_row_id,
                        files: 0,
                        pending: true,
                        host: true,
                    });
                }
            }
            Ok(out)
        })
    };
    list().map_err(|e| e.to_string())
}

/// A source's files a treatment already has a result for.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreatmentDoneDto {
    pub source_row_id: i64,
    pub done: i64,
}

/// The perceptual run's fields, for the count of files it would skip.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerceptualDoneParams {
    pub algorithms: Vec<String>,
    pub frames: u32,
    pub orientations: bool,
    pub min_side: u32,
}

/// For the treatment window: how many files of each treatable source the
/// treatment `kind` already has a result for (`Treatment::done`, the same
/// sets a run skips). Measured on a case of 263 000 files: 0.2-0.4 s for a
/// source, cold -- counted when the window opens, no table of counts kept.
/// `algorithms`: the digests chosen, for `hashing`; `perceptual`: the run's
/// settings, for `perceptual`. A kind that keeps no result of its own
/// (comparisons, extraction, search) gives nothing, nor do the Windows
/// artefacts (a run replaces its kinds whole, nothing is skipped); OCR is an
/// option of `indexing` and is counted with it.
#[tauri::command(async)]
pub fn get_treatment_done_counts(
    state: State<'_, AppState>,
    kind: String,
    algorithms: Vec<String>,
    perceptual: Option<PerceptualDoneParams>,
) -> Result<Vec<TreatmentDoneDto>, String> {
    use forensics_core::case::{file_thumbnails, fulltext, perceptual as stored};
    let settings = perceptual
        .and_then(|p| perceptual_settings(&p.algorithms, p.frames, p.orientations, p.min_side))
        .map(|(s, _)| s);
    let case = &state.in_parts();
    let done_in = |source: i64| -> Result<Option<usize>, CaseError> {
        Ok(Some(match kind.as_str() {
            "typeId" => file_types::files_with_type(case, source)?.len(),
            "archives" => file_refs::archives_included(case, source)?.len(),
            "embedded" => {
                let mut d = file_refs::embedded_included(case, source)?;
                d.extend(once(case, |conn| {
                    thumbnail_origins::indexes_read(conn, source)
                })?);
                d.len()
            }
            "thumbnails" => file_thumbnails::files_with_thumbnail(case, source)?.len(),
            "indexing" => {
                let mut d = fulltext::indexed_files(case, source, fulltext::Kind::File)?;
                d.extend(fulltext::indexed_files(case, source, fulltext::Kind::Mail)?);
                d.len()
            }
            "hashing" => {
                let names: Vec<&str> = algorithms.iter().map(String::as_str).collect();
                file_hashes::files_with_all(case, source, &names)?.len()
            }
            "perceptual" => match &settings {
                Some(s) => stored::files_done(case, source, s)?.len(),
                None => return Ok(None),
            },
            _ => return Ok(None),
        }))
    };
    let mut out = Vec::new();
    for source_row_id in once(case, file_refs::sources_with_files).map_err(|e| e.to_string())? {
        let Some(done) = done_in(source_row_id).map_err(|e| e.to_string())? else {
            return Ok(Vec::new());
        };
        out.push(TreatmentDoneDto {
            source_row_id,
            done: done as i64,
        });
    }
    Ok(out)
}

/// The settings a perceptual run stores with each file, from the window's
/// fields (clamped as the run clamps them); `None` for an unknown or empty
/// list of algorithms.
fn perceptual_settings(
    algorithms: &[String],
    frames: u32,
    orientations: bool,
    min_side: u32,
) -> Option<(
    forensics_core::case::perceptual::Settings,
    Vec<forensics_core::perceptual::Algorithm>,
)> {
    use forensics_core::perceptual::{source::MAX_FRAMES, Algorithm, ORIENTATIONS};
    let mut resolved: Vec<Algorithm> = algorithms
        .iter()
        .map(|n| Algorithm::parse(n))
        .collect::<Option<_>>()
        .filter(|a: &Vec<Algorithm>| !a.is_empty())?;
    resolved.dedup();
    let settings = forensics_core::case::perceptual::Settings {
        algorithms: resolved.iter().map(|a| a.name().to_string()).collect(),
        frames: frames.clamp(1, MAX_FRAMES),
        orientations: if orientations { ORIENTATIONS as u32 } else { 1 },
        min_side: min_side.min(4096),
    };
    Some((settings, resolved))
}

/// "Identification des types de fichiers" over the volumes open as
/// `source_ids`. See the module doc.
#[tauri::command]
pub fn start_type_identification(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    recompute: bool,
    addresses: Option<Vec<String>>,
) -> JobId {
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        recompute,
        TypeIdentification,
    )
}

/// What [`purge`] is asked for, by case row ids.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Purge {
    /// "Réinitialiser": the source stays, to inventory again.
    Reset(i64),
    /// The source leaves the case.
    Source(i64),
    /// The host leaves the case, with every source of it.
    Host(i64),
}

/// "Réinitialiser" the case source `source_row_id` and every source read
/// through it (see [`purge`]); the sources themselves stay. Returns the case
/// rows reset, for the frontend to reload.
#[tauri::command]
pub async fn reset_source(
    app: AppHandle,
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<Vec<i64>, String> {
    purge(app, &state, Purge::Reset(source_row_id)).await
}

/// Erases from the case the file table and everything else that came from the
/// sources `what` is about and from those read through them (`case::reset`),
/// and their on-disk scan caches; marks the sources removed first when that is
/// what is asked. Refused while one of them is being inventoried or treated.
/// Returns the case rows purged.
pub(crate) async fn purge(
    app: AppHandle,
    state: &AppState,
    what: Purge,
) -> Result<Vec<i64>, String> {
    // Off Tauri's shared command pool: purging a large file table takes a
    // while, and every other command would wait behind it.
    let state = state.clone();
    tauri::async_runtime::spawn_blocking(move || purge_blocking(Some(&app), &state, what))
        .await
        .map_err(|e| e.to_string())?
}

/// `app`: none under test (nothing said, nothing saved on the way).
fn purge_blocking(
    app: Option<&AppHandle>,
    state: &AppState,
    what: Purge,
) -> Result<Vec<i64>, String> {
    let (rows, case_path) = state
        .with_case(|case| {
            let conn = case.connection();
            match what {
                Purge::Reset(id) | Purge::Source(id) => reset::with_descendants(conn, id),
                Purge::Host(id) => hosts::sources_of(conn, id),
            }
            .map(|rows| (rows, case.path().to_path_buf()))
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let busy = || {
        "un inventaire, un traitement ou une recherche est en cours sur cette source : \
         attendez sa fin ou arrêtez-le"
            .to_string()
    };
    if rows
        .iter()
        .any(|&r| state.inventory_running(r) || state.search_running(r))
    {
        return Err(busy());
    }
    // Held for the whole purge: no treatment can start on these volumes
    // meanwhile (it would write results for rows being deleted), and the case
    // cannot be replaced (a job of the case).
    let keys: Vec<VolumeKey> = rows.iter().map(|&r| VolumeKey::Case(r)).collect();
    let (job_id, _) = state.begin_treatment(&keys).map_err(|_| busy())?;
    // Another case opened between the listing and the job: its rows of the
    // same numbers are not this source's.
    if state.with_case(|case| case.path() == case_path).ok() != Some(true) {
        state.end_treatment(&keys, job_id);
        return Err("le cas a changé entre-temps : rien n'a été effacé".into());
    }
    let result = purge_held(app, state, what, rows);
    if let Some(app) = app {
        crate::commands::timeline_commands::refresh(app, state);
    }
    state.end_treatment(&keys, job_id);
    let purged = result?;
    for &row in &purged {
        // The deleted and orphaned files it was scanned for.
        let _ = std::fs::remove_dir_all(scan_cache::folder_of(&case_path, row));
        // Purged archive contents: no longer browsable.
        crate::commands::filesystem_commands::refresh_included_archives(state, row);
    }
    Ok(purged)
}

/// [`purge_blocking`], `rows` (the sources asked for) held.
fn purge_held(
    app: Option<&AppHandle>,
    state: &AppState,
    what: Purge,
    rows: Vec<i64>,
) -> Result<Vec<i64>, String> {
    // A removal marks first: out of every view at once, in the journal, and
    // what a purge cut short leaves is a removed source's, for the next one.
    match what {
        Purge::Reset(_) => {}
        Purge::Source(id) => {
            state
                .with_case_retrying(|case| sources::soft_delete(case.connection(), id))
                .map_err(|e| e.to_string())?;
            crate::journal::source_deleted(state, id);
        }
        Purge::Host(id) => {
            let n = state
                .with_case_retrying(|case| hosts::delete_host(case.connection(), id))
                .map_err(|e| e.to_string())?;
            crate::journal::host_deleted(state, id, n);
        }
    }
    let ids = match what {
        Purge::Reset(_) => rows,
        _ => state
            .with_case(|case| reset::removed(case.connection()))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?,
    };
    let left = || {
        let left = state.with_case(|case| reset::rows_left(case.connection(), &ids));
        left.ok().and_then(Result::ok).unwrap_or(0)
    };
    let total = left();
    let parts = state.in_parts();
    let saver = std::cell::RefCell::new(Saver::default());
    let said = std::cell::Cell::new(std::time::Instant::now());
    let counts = reset::purge(
        &|part| {
            parts(part)?;
            let Some(app) = app else { return Ok(()) };
            saver.borrow_mut().if_due(app, state, "purge");
            if said.get().elapsed().as_millis() as u64 >= PROGRESS_INTERVAL_MS {
                said.set(std::time::Instant::now());
                let done = total.saturating_sub(left());
                let _ = app.emit("purge://progress", PurgeProgressPayload { done, total });
            }
            Ok(())
        },
        &ids,
    );
    // Saved in part on the way: saved whole, or "Fermer sans enregistrer" would
    // go back to a purge half done.
    if let (Some(app), true) = (app, saver.borrow().saved) {
        crate::commands::case_commands::autosave(app, state, "purge");
    }
    let counts = counts.map_err(|e| e.to_string())?;
    match what {
        Purge::Reset(id) => crate::journal::source_reset(state, id, &counts),
        _ => crate::journal::removed_sources_purged(state, &counts),
    }
    Ok(ids)
}

/// "Inclure le contenu des archives" over the volumes open as
/// `source_ids`. See [`ArchiveInclusion`].
#[tauri::command]
pub fn start_archive_inclusion(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    recompute: bool,
    addresses: Option<Vec<String>>,
    max_size: Option<u64>,
) -> JobId {
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        recompute,
        ArchiveInclusion { max_size },
    )
}

/// "Inclure les fichiers incorporés" over the volumes open as
/// `source_ids`. See [`EmbeddedInclusion`].
#[tauri::command]
pub fn start_embedded_inclusion(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    recompute: bool,
    addresses: Option<Vec<String>>,
    max_size: Option<u64>,
) -> JobId {
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        recompute,
        EmbeddedInclusion { max_size },
    )
}

/// "Générer les miniatures" over the volumes open as `source_ids`. See
/// [`Thumbnails`].
#[tauri::command]
pub fn start_thumbnails(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    recompute: bool,
    addresses: Option<Vec<String>>,
) -> JobId {
    spawn_treatment(app, &state, source_ids, addresses, recompute, Thumbnails)
}

/// "Artefacts Windows" over the volumes open as `source_ids`, for the
/// artefacts `artifacts` names (catalogue ids; a group stands for its
/// children). See [`WindowsArtifacts`].
#[tauri::command]
pub fn start_windows_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
    event_channels: Option<String>,
    event_ids: Option<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand(&artifacts);
    let events_text = (
        event_channels.unwrap_or_default().trim().to_string(),
        event_ids.unwrap_or_default().trim().to_string(),
    );
    let events = match forensics_core::artifacts::EventFilter::parse(&events_text.0, &events_text.1)
    {
        Ok(f) => f,
        Err(e) => return refuse(&app, &state, e),
    };
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            events,
            events_text,
            ..Default::default()
        },
    )
}

/// "Navigateurs web" over the volumes open as `source_ids`, for the browser
/// artefacts `artifacts` names (history, cookies, ...): the engine of
/// "Artefacts Windows", run on its own. `embedded`: the embedded elements of
/// the browsers' files are included too, those already in the case left alone
/// (with no artefact chosen, only that). See [`WindowsArtifacts`].
#[tauri::command]
pub fn start_browser_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
    embedded: Option<bool>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_browsers(&artifacts);
    let embed = embedded.unwrap_or(false);
    if kinds.is_empty() && !embed {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Browsers,
            embed,
            ..Default::default()
        },
    )
}

/// "Artefacts macOS" over the volumes open as `source_ids`, for the macOS
/// artefacts `artifacts` names: the engine of "Artefacts Windows", run on its
/// own. See [`WindowsArtifacts`].
#[tauri::command]
pub fn start_macos_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_macos(&artifacts);
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Macos,
            ..Default::default()
        },
    )
}

/// "Indexer le contenu" over the volumes open as `source_ids`: the words of
/// their files (`files`), mail messages (`mail`, read by the Mail treatment
/// first) and artefacts (`artifacts`, only for a run over whole volumes).
/// `decrypt_mail`: OpenPGP messages are decrypted, with their profile's keys,
/// to index what they say. See [`indexing::ContentIndexing`].
#[allow(clippy::too_many_arguments)] // a Tauri command: its arguments are the interface's
#[tauri::command]
pub fn start_content_indexing(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    files: bool,
    mail: bool,
    artifacts: bool,
    journals: bool,
    messages: bool,
    recompute: bool,
    addresses: Option<Vec<String>>,
    ocr_languages: Option<Vec<String>>,
    decrypt_mail: Option<bool>,
) -> JobId {
    if !(files || mail || artifacts || messages) {
        return refuse(&app, &state, "rien à indexer n'est choisi".into());
    }
    let whole = addresses.is_none();
    let (artifacts, messages) = (artifacts && whole, messages && whole);
    // OCR is asked for by naming languages; it needs the engine installed.
    let ocr = match ocr_languages.filter(|l| !l.is_empty()) {
        Some(languages) => match crate::commands::ocr_commands::setup(&app, &languages) {
            Ok(setup) => Some(setup),
            Err(e) => return refuse(&app, &state, e),
        },
        None => None,
    };
    let partial = addresses.is_some();
    let treatment = indexing::ContentIndexing::new(files, mail, artifacts, ocr)
        .with_rows(messages, journals)
        .decrypting(decrypt_mail.unwrap_or(false))
        .indexing_copies_once();
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        recompute,
        if partial {
            treatment.partial()
        } else {
            treatment
        },
    )
}

/// "Recherche avancée" over the volumes open as `source_ids`: each line of
/// `terms` looked for on its own in the files' (`files`), mail messages'
/// (`mail`) and artefacts' (`artifacts`) text, with the index sparing reads
/// when `use_index`. `regex_all`: every line is a regular expression;
/// `regex_prefixed` (on unless told otherwise): a line after `re:` is one. See
/// [`text_search::TextSearch`].
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn start_text_search(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    terms: String,
    files: bool,
    mail: bool,
    artifacts: bool,
    journals: bool,
    messages: bool,
    use_index: bool,
    addresses: Option<Vec<String>>,
    regex_all: Option<bool>,
    regex_prefixed: Option<bool>,
) -> JobId {
    let mode = forensics_core::search::text::RegexMode {
        all: regex_all.unwrap_or(false),
        prefixed: regex_prefixed.unwrap_or(true),
    };
    let terms = match forensics_core::search::text::parse_terms_with(&terms, mode) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => return refuse(&app, &state, "aucun terme à rechercher".into()),
        Err(e) => return refuse(&app, &state, format!("expression régulière invalide : {e}")),
    };
    if !(files || mail || artifacts || messages) {
        return refuse(&app, &state, "rien où chercher n'est choisi".into());
    }
    let whole = addresses.is_none();
    let (artifacts, messages) = (artifacts && whole, messages && whole);
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        true,
        text_search::TextSearch::new(terms, files, mail, artifacts, use_index)
            .with_rows(messages, journals),
    )
}

/// "Mail" over the volumes open as `source_ids`: the mail clients' local
/// stores found in them. `decrypt_subjects` (on unless told otherwise): the
/// OpenPGP messages are opened, with their profile's keys, to give the list
/// their real subject -- off, no key is read and no message decrypted. See
/// [`MailArtifacts`].
#[tauri::command]
pub fn start_mail_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    decrypt_subjects: Option<bool>,
) -> JobId {
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        MailArtifacts::default().decrypting(decrypt_subjects.unwrap_or(true)),
    )
}

/// "Messageries" over the volumes open as `source_ids`: the conversations of
/// the messaging applications found in them. See [`Messengers`].
#[tauri::command]
pub fn start_messengers(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
) -> JobId {
    spawn_treatment(app, &state, source_ids, None, true, Messengers::default())
}

/// "Extractions mobiles" over the volumes open as `source_ids`: what a phone
/// extraction keeps of its own (the iPhone's Messages, with its address book).
/// See [`Messengers::phone`].
#[tauri::command]
pub fn start_phone(app: AppHandle, state: State<'_, AppState>, source_ids: Vec<SourceId>) -> JobId {
    spawn_treatment(app, &state, source_ids, None, true, Messengers::phone())
}

/// "Artefacts iOS" over the volumes open as `source_ids`: the catalogue of an
/// iPhone's system (`artifacts` names the ones asked for), the same engine as
/// the other platforms' and a treatment of its own.
#[tauri::command]
pub fn start_ios_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_ios(&artifacts);
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Ios,
            ..Default::default()
        },
    )
}

/// "Artefacts Android" over the volumes open as `source_ids`: the catalogue of
/// an Android phone's system (`artifacts` names the ones asked for), the same
/// engine as the other platforms' and a treatment of its own.
#[tauri::command]
pub fn start_android_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_android(&artifacts);
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Android,
            ..Default::default()
        },
    )
}

/// "Enregistreur vidéo" over the volumes open as `source_ids`: a video recorder's own records (a Dahua disk's
/// log, read from its reserved blocks), the artefact engine, a treatment of its own.
#[tauri::command]
pub fn start_dvr_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_dvr(&artifacts);
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Dvr,
            ..Default::default()
        },
    )
}

/// "Artefacts Linux" over the volumes open as `source_ids`: the catalogue of a
/// Linux system and its users (`artifacts` names the ones asked for), the same
/// engine as the other platforms' and a treatment of its own.
#[tauri::command]
pub fn start_linux_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_linux(&artifacts);
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Linux,
            ..Default::default()
        },
    )
}

/// "Artefacts mémoire" over the volumes open as `source_ids` (a memory image added
/// as a source): the strings, symbols and executables found in the memory, and
/// the modules, threads, handles and regions of a minidump (`artifacts` names the
/// ones asked for), the same engine as the other platforms' and a treatment of its
/// own.
#[tauri::command]
pub fn start_memory_artifacts(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    artifacts: Vec<String>,
) -> JobId {
    let kinds = forensics_core::artifacts::expand_memory(&artifacts);
    if kinds.is_empty() {
        return refuse(&app, &state, "aucun artefact à lire n'est choisi".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        None,
        true,
        WindowsArtifacts {
            kinds,
            family: windows::Family::Memory,
            ..Default::default()
        },
    )
}

/// "Comparaison de hash" of the volumes open as `source_ids` against the
/// hash bases `base_ids`. Always over every file with a usable digest: a
/// comparison's result depends on the bases chosen, it's no cache.
// `async`: it opens the hash bases (their metadata, from disk).
#[tauri::command(async)]
pub fn start_hash_comparison(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    base_ids: Vec<String>,
    addresses: Option<Vec<String>>,
) -> JobId {
    let dir = match crate::commands::hashdb_commands::folder(&app) {
        Ok(d) => d,
        Err(e) => return refuse(&app, &state, e),
    };
    let bases: Result<Vec<_>, _> = base_ids
        .iter()
        .map(|id| forensics_core::hashdb::HashDb::open(&dir, id))
        .collect();
    let bases = match bases {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => return refuse(&app, &state, "aucune base de hashs choisie".into()),
        Err(e) => return refuse(&app, &state, e.to_string()),
    };
    if bases.iter().any(|b| b.perceptual().is_some()) {
        return refuse(
            &app,
            &state,
            "une base d'empreintes perceptuelles se compare par « Comparaison d'empreintes perceptuelles »"
                .into(),
        );
    }
    let busy = match crate::commands::hashdb_commands::mark_busy(
        &base_ids,
        crate::commands::hashdb_commands::Busy::Comparing,
    ) {
        Ok(g) => g,
        Err(e) => return refuse(&app, &state, e),
    };
    let mut algorithms: Vec<String> = bases
        .iter()
        .flat_map(|b| b.info.algorithms.iter().cloned())
        .collect();
    algorithms.sort();
    algorithms.dedup();
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        true,
        HashComparison {
            bases,
            algorithms,
            _busy: Some(busy),
        },
    )
}

/// The algorithms the case's files have digests of, with how many files:
/// which hash bases a comparison can use (none: nothing to compare yet).
#[tauri::command]
pub async fn case_digest_algorithms(
    state: State<'_, AppState>,
) -> Result<Vec<DigestAlgorithmDto>, String> {
    // Off the shared command pool: a scan of every digest of the case.
    let state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        hash_matches::case_digest_algorithms(&state.in_parts())
            .map_err(|e| e.to_string())
            .map(|rows| {
                rows.into_iter()
                    .map(|(algorithm, files)| DigestAlgorithmDto { algorithm, files })
                    .collect()
            })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestAlgorithmDto {
    pub algorithm: String,
    pub files: u64,
}

/// "Calcul des hashs des fichiers" over the volumes open as `source_ids`,
/// with `algorithms` (`hash::HashAlgorithm::name`s -- the "Hash 1"/"Hash 2"
/// the user picked). An unknown name fails the job at once.
#[allow(clippy::too_many_arguments)] // the command's arguments are the interface's call
#[tauri::command]
pub fn start_file_hashing(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    algorithms: Vec<String>,
    free_space: bool,
    recompute: bool,
    addresses: Option<Vec<String>>,
    max_size: Option<u64>,
) -> JobId {
    let resolved: Option<Vec<_>> = algorithms.iter().map(|n| hash::algorithm(n)).collect();
    match resolved {
        Some(algorithms) if !algorithms.is_empty() => spawn_treatment(
            app,
            &state,
            source_ids,
            addresses,
            recompute,
            FileHashing {
                algorithms,
                free_space,
                max_size,
            },
        ),
        _ => refuse(
            &app,
            &state,
            format!("algorithmes d'empreinte inconnus ou absents : {algorithms:?}"),
        ),
    }
}

/// The perceptual algorithms the case's files have hashes of, with how many
/// files: which perceptual bases a comparison can use.
#[tauri::command]
pub async fn case_perceptual_algorithms(
    state: State<'_, AppState>,
) -> Result<Vec<DigestAlgorithmDto>, String> {
    let state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        forensics_core::case::perceptual::counts(&state.in_parts())
            .map_err(|e| e.to_string())
            .map(|rows| {
                rows.into_iter()
                    .map(|(algorithm, files)| DigestAlgorithmDto { algorithm, files })
                    .collect()
            })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// "Empreintes perceptuelles" over the volumes open as `source_ids`: the
/// pictures of their images (`images`) and recordings (`videos`, `frames`
/// pictures each) hashed by `algorithms`, in every orientation when
/// `orientations` is set; pictures with a side under `min_side` pixels are
/// left out. See [`PerceptualHashing`].
#[allow(clippy::too_many_arguments)] // the command's arguments are the interface's call
#[tauri::command]
pub fn start_perceptual_hashing(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    algorithms: Vec<String>,
    images: bool,
    videos: bool,
    frames: u32,
    orientations: bool,
    min_side: u32,
    recompute: bool,
    addresses: Option<Vec<String>>,
    max_size: Option<u64>,
) -> JobId {
    let Some((settings, resolved)) =
        perceptual_settings(&algorithms, frames, orientations, min_side)
    else {
        return refuse(
            &app,
            &state,
            format!("algorithmes d'empreinte perceptuelle inconnus ou absents : {algorithms:?}"),
        );
    };
    if !images && !videos {
        return refuse(&app, &state, "ni images ni vidéos à traiter".into());
    }
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        recompute,
        PerceptualHashing {
            settings,
            algorithms: resolved,
            images,
            videos,
            max_size,
        },
    )
}

/// "Comparaison d'empreintes perceptuelles" of the volumes open as
/// `source_ids` against the perceptual bases `base_ids`. `thresholds`: the
/// bits that may differ, per algorithm name (the algorithm's own default for
/// one not named); pictures of a quality under `min_quality` are left out.
/// Always over every file with a hash: the result depends on the bases and
/// thresholds chosen, it's no cache. See [`PerceptualComparison`].
// `async`: it opens the hash bases (their metadata, from disk).
#[tauri::command(async)]
pub fn start_perceptual_comparison(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    base_ids: Vec<String>,
    thresholds: std::collections::HashMap<String, u32>,
    min_quality: u32,
    addresses: Option<Vec<String>>,
) -> JobId {
    let dir = match crate::commands::hashdb_commands::folder(&app) {
        Ok(d) => d,
        Err(e) => return refuse(&app, &state, e),
    };
    let bases: Result<Vec<_>, _> = base_ids
        .iter()
        .map(|id| forensics_core::hashdb::HashDb::open(&dir, id))
        .collect();
    let bases = match bases {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => return refuse(&app, &state, "aucune base choisie".into()),
        Err(e) => return refuse(&app, &state, e.to_string()),
    };
    if bases.iter().any(|b| b.perceptual().is_none()) {
        return refuse(
            &app,
            &state,
            "cette comparaison ne lit que des bases d'empreintes perceptuelles".into(),
        );
    }
    let busy = match crate::commands::hashdb_commands::mark_busy(
        &base_ids,
        crate::commands::hashdb_commands::Busy::Comparing,
    ) {
        Ok(g) => g,
        Err(e) => return refuse(&app, &state, e),
    };
    let mut algorithms: Vec<String> = bases
        .iter()
        .flat_map(|b| b.info.algorithms.iter().cloned())
        .collect();
    algorithms.sort();
    algorithms.dedup();
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses,
        true,
        PerceptualComparison {
            bases,
            algorithms,
            thresholds,
            min_quality: min_quality.min(100) as u8,
            _busy: Some(busy),
        },
    )
}

/// "Extraire": the files of `source_ids` (or of the browser's selection,
/// `addresses`) copied to `destination` -- see [`Extraction`]. `layout`:
/// `selection` (from each selected item down), `full` (path from the
/// volume's root) or `flat`.
// `async`: it creates the report in the destination (a slow or unreachable
// share), never on the window's thread.
#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
pub fn start_extraction(
    app: AppHandle,
    state: State<'_, AppState>,
    source_ids: Vec<SourceId>,
    destination: String,
    layout: String,
    include_deleted: bool,
    include_elements: bool,
    algorithms: Vec<String>,
    language: String,
    addresses: Option<Vec<String>>,
    format: Option<String>,
) -> JobId {
    let resolved: Option<Vec<_>> = algorithms.iter().map(|n| hash::algorithm(n)).collect();
    let Some(algorithms) = resolved else {
        return refuse(
            &app,
            &state,
            format!("algorithmes d'empreinte inconnus : {algorithms:?}"),
        );
    };
    let destination = std::path::PathBuf::from(destination.trim());
    let kind = format.as_deref().and_then(export::ArchiveKind::parse);
    let french = language.starts_with("fr");
    // An archive is created by the run itself (none left behind by a
    // refused one), never over an existing file.
    let valid = match kind {
        Some(_) => !destination.exists() && destination.parent().is_some_and(|p| p.is_dir()),
        None => destination.is_dir(),
    };
    if !valid {
        return refuse(
            &app,
            &state,
            match kind {
                Some(_) => format!(
                    "archive impossible à créer (existe déjà, ou dossier introuvable) : {}",
                    destination.display()
                ),
                None => format!(
                    "dossier de destination introuvable : {}",
                    destination.display()
                ),
            },
        );
    }
    let report_dir = match kind {
        Some(_) => destination.parent().unwrap_or(std::path::Path::new(".")),
        None => destination.as_path(),
    };
    if let Err(e) = crate::commands::refuse_evidence_folder(&state, report_dir) {
        return refuse(&app, &state, e);
    }
    let report = match export::reserve_report(report_dir, french) {
        Ok(path) => path,
        Err(e) => {
            return refuse(
                &app,
                &state,
                format!(
                    "rapport impossible à créer dans {} : {e}",
                    report_dir.display()
                ),
            )
        }
    };
    let archive = kind.map(|k| ExtractionArchive::new(destination.clone(), k));
    let per_source_folder = source_ids.len() > 1;
    spawn_treatment(
        app,
        &state,
        source_ids,
        addresses.clone(),
        true,
        Extraction {
            destination,
            archive,
            layout: export::Layout::parse(&layout),
            include_deleted,
            include_elements,
            french,
            algorithms,
            selection: addresses,
            report,
            per_source_folder,
            source_folders: Default::default(),
            files: Default::default(),
            sources: Default::default(),
            rows: Default::default(),
        },
    )
}

/// A job that ends as soon as it starts, with `error`.
fn refuse(app: &AppHandle, state: &AppState, error: String) -> JobId {
    let (job_id, _cancel) = state.start_job();
    let _ = app.emit(
        "treatment://done",
        TreatmentDonePayload {
            job_id,
            processed: 0,
            cancelled: false,
            error: Some(error),
            output: None,
            skipped_by_size: 0,
            added: None,
            incomplete: 0,
        },
    );
    state.finish_job(job_id);
    job_id
}

/// Runs `treatment` over every volume of `source_ids`, one after the other,
/// in a background thread. Launched while a treatment already runs on one
/// of those volumes, it is refused with an error (`AppState::begin_treatment`)
/// rather than starting a second worker pool there.
///
/// **A volume still being inventoried, or whose `[orphans]` is being
/// scanned, is skipped** (the others are treated; the end event says which
/// were skipped): that scan is its own multithreaded job, and piling a
/// treatment's worker pool on top of it saturated a real machine badly
/// enough that the progress modal never painted (2026-09-30).
fn spawn_treatment<T: Treatment>(
    app: AppHandle,
    state: &AppState,
    source_ids: Vec<SourceId>,
    selection: Option<Vec<String>>,
    recompute: bool,
    treatment: T,
) -> JobId {
    if source_ids.is_empty() {
        return refuse(&app, state, "aucune source sélectionnée".into());
    }
    let keys: Vec<_> = source_ids.iter().map(|&id| state.volume_key(id)).collect();
    // Refused, never joined: following the job already running there would
    // report *its* end as this one's ("terminé", nothing done).
    let (job_id, cancel) = match state.begin_treatment(&keys) {
        Ok(started) => started,
        Err(_) => {
            return refuse(
                &app,
                state,
                "un traitement est déjà en cours sur une des sources sélectionnées".into(),
            )
        }
    };
    let owned_state = state.clone();
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_all(
                &app,
                &owned_state,
                Targets {
                    sources: &source_ids,
                    selection: selection.as_deref(),
                },
                &treatment,
                recompute,
                &cancel,
                job_id,
            )
        }));
        let (counts, error) = match result {
            Ok(done) => done,
            Err(_) => (
                RunCounts::default(),
                Some(format!("le traitement {} a planté", treatment.name())),
            ),
        };
        let (output, closing) = treatment.conclude();
        let error = match (error, closing) {
            (Some(a), Some(b)) => Some(format!("{a} ; {b}")),
            (a, b) => a.or(b),
        };
        treatment.ended(&owned_state, cancel.is_cancelled(), error.as_deref());
        let normal_end = !cancel.is_cancelled() && error.is_none();
        owned_state.free_volumes(&keys, job_id);
        crate::commands::timeline_commands::only_saves(&owned_state, job_id, &cancel);
        let _ = app.emit(
            "treatment://done",
            TreatmentDonePayload {
                job_id,
                processed: counts.processed,
                cancelled: cancel.is_cancelled(),
                error,
                output,
                skipped_by_size: counts.skipped_by_size,
                added: counts.added,
                incomplete: counts.incomplete,
            },
        );
        // Saved while the job still holds the case: ended first, another
        // case could be current by the time it saves.
        if normal_end {
            crate::commands::case_commands::autosave(&app, &owned_state, treatment.name());
            crate::commands::timeline_commands::refresh(&app, &owned_state);
        }
        crate::commands::timeline_commands::end_job(&owned_state, job_id);
    });
    job_id
}

/// What a run covers: every file of `sources`, or only those of
/// `selection` (addresses selected in the browser).
struct Targets<'a> {
    sources: &'a [SourceId],
    selection: Option<&'a [String]>,
}

/// One source's share of the job, prepared before any file is read.
struct Planned {
    source_id: SourceId,
    row_id: i64,
    /// Files this source's run leaves out for their size.
    skipped: u64,
    files: Vec<FileForTreatment>,
    fs: Arc<dyn FileSystem>,
}

/// The files of `row_id` the run reads, and how many it leaves out for their size,
/// its earlier results removed. The case is lent a moment at a time: a volume of a
/// million files takes seconds.
fn plan_files<T: Treatment>(
    state: &AppState,
    treatment: &T,
    row_id: i64,
    selection: Option<&[String]>,
    recompute: bool,
    phase: &dyn Fn(&'static str, Option<u64>),
) -> Result<(Vec<FileForTreatment>, u64), CaseError> {
    let case = &state.in_parts();
    steps(case, |conn| treatment.clear_some(conn, row_id))?;
    treatment.prepare(case, row_id)?;
    phase("listing", None);
    let mut files = file_refs::list_files_for_treatment(case, row_id, treatment.free_space())?;
    phase("selecting", Some(files.len() as u64));
    if let Some(only) = treatment.only(case, row_id)? {
        files.retain(|f| only.contains(&f.id));
    }
    files.retain(|f| treatment.wanted(f));
    if treatment.reads_whole_content() {
        let listed = files.len();
        files.retain(|f| !f.bomb);
        if files.len() < listed {
            tracing::warn!(
                treatment = treatment.name(),
                entries = listed - files.len(),
                "entries flagged as possible zip bombs left alone"
            );
        }
    }
    // Run from the browser's context menu: the files selected there (a folder
    // standing for every file below it).
    if let Some(addresses) = selection {
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let picked = file_refs::selection_files(case, row_id, &addresses)?;
        files.retain(|f| picked.contains(&f.id));
    }
    // Files that already have a result are skipped unless `recompute`: the stored
    // results are the cache.
    if !recompute {
        let done = treatment.done(case, row_id)?;
        files.retain(|f| !done.contains(&f.id));
    }
    // Last, so the count is of the files that would have been done.
    Ok(apply_size_limit(files, treatment.size_limit()))
}

/// `(what the run did, error)` -- `error` also lists the skipped sources.
fn run_all<T: Treatment>(
    app: &AppHandle,
    state: &AppState,
    targets: Targets,
    treatment: &T,
    recompute: bool,
    cancel: &CancellationToken,
    job_id: JobId,
) -> (RunCounts, Option<String>) {
    let Targets {
        sources: source_ids,
        selection,
    } = targets;
    if let Err(e) = treatment.ready() {
        tracing::error!(treatment = treatment.name(), "run refused: {e}");
        return (RunCounts::default(), Some(e));
    }
    let mut problems = Vec::new();
    let mut planned = Vec::new();
    let source_count = source_ids.len() as u32;
    for (source_index, &source_id) in source_ids.iter().enumerate() {
        let phase = |phase: &'static str, files: Option<u64>| {
            let _ = app.emit(
                "treatment://phase",
                TreatmentPhasePayload {
                    job_id,
                    phase,
                    source_index: source_index as u32,
                    source_count,
                    files,
                },
            );
        };
        let row_id = match state.get_source_case_row_id(source_id) {
            Ok(id) => id,
            Err(e) => {
                problems.push(format!("source {source_id} : {e}"));
                continue;
            }
        };
        if treatment.needs_volume() && state.inventory_running(row_id) {
            problems.push(format!("source {row_id} : inventaire en cours"));
            continue;
        }
        // The volume's whole scan (its deleted and orphan entries), started
        // by a listing of the browser, is waited for -- never refused, nor
        // run beside: both read the whole volume on every core (2026-09-30).
        if treatment.needs_volume() && state.is_orphans_busy(source_id) {
            tracing::info!(
                row_id,
                "treatment waits for the volume's deleted/orphan scan"
            );
            phase("waitingScan", None);
            while state.is_orphans_busy(source_id) && !cancel.is_cancelled() {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            if cancel.is_cancelled() {
                break;
            }
        }
        // What the run replaces is not begun on once cancelled, and never half removed.
        if cancel.is_cancelled() {
            break;
        }
        phase("preparing", None);
        let (files, skipped) =
            match plan_files(state, treatment, row_id, selection, recompute, &phase) {
                Ok(planned) => planned,
                Err(e) => {
                    problems.push(format!("source {row_id} : {e}"));
                    continue;
                }
            };
        if !treatment.needs_volume() {
            // Never read: an empty stand-in instead of a (costly) mount.
            planned.push(Planned {
                source_id,
                row_id,
                skipped,
                files,
                fs: Arc::new(forensics_core::filesystem::container::StaticContainer::new(
                    Vec::new(),
                )),
            });
            continue;
        }
        phase("mounting", Some(files.len() as u64));
        match mount_volume(state, source_id) {
            Ok(fs) => planned.push(Planned {
                source_id,
                row_id,
                skipped,
                files,
                fs,
            }),
            Err(e) => problems.push(format!("source {row_id} : {e}")),
        }
    }
    for p in &problems {
        crate::journal::treatment_finished(
            state,
            treatment.name(),
            None,
            false,
            Some(&format!("skipped: {p}")),
            0,
            serde_json::Value::Null,
        );
    }

    let threads = get_settings(app.clone())
        .map(|s| s.treatment_threads)
        .unwrap_or(0);
    let hits = || treatment.hits();
    let progress = Progress {
        app,
        hits: &hits,
        job_id,
        files_total: planned.iter().map(|p| p.files.len() as u64).sum(),
        bytes_total: planned
            .iter()
            .flat_map(|p| &p.files)
            .map(|f| treatment.weight(f))
            .sum(),
        source_count: planned.len() as u32,
        files_done: AtomicU64::new(0),
        bytes_done: AtomicU64::new(0),
        source_index: AtomicU64::new(0),
        started: std::time::Instant::now(),
        last_ms: AtomicU64::new(0),
        current: std::sync::Mutex::new(BTreeMap::new()),
        slots: (0..std::thread::available_parallelism().map_or(1, |n| n.get()))
            .map(|_| std::sync::Mutex::new(None))
            .collect(),
    };
    let mut counts = RunCounts {
        added: treatment.adds_rows().then_some(0),
        ..Default::default()
    };
    for (index, plan) in planned.into_iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        progress.source_index.store(index as u64, Ordering::Relaxed);
        counts.skipped_by_size += plan.skipped;
        let row_id = plan.row_id;
        let one = run_one(state, plan, treatment, threads, cancel, &progress);
        counts.processed += one.processed;
        counts.incomplete += one.incomplete;
        if let (Some(total), Some(added)) = (&mut counts.added, one.added) {
            *total += added;
        }
        if let Some(e) = one.error {
            problems.push(format!("source {row_id} : {e}"));
            // The case refused a write: the next source would meet it too.
            break;
        }
    }
    progress.emit();
    let error = (!problems.is_empty()).then(|| problems.join(" ; "));
    (counts, error)
}

/// A large file shown in the progress window: path, bytes done, total, start,
/// elements found.
type ShownFile = (
    String,
    u64,
    u64,
    std::time::Instant,
    Arc<AtomicU64>,
    PhaseCell,
);

/// What a treatment says it is on right now ([`phase_cell`]): a key the interface
/// translates, and how far it is when the work is a count.
#[derive(Debug, Clone, Default)]
pub(crate) struct PhaseState {
    pub key: String,
    pub done: u64,
    pub total: u64,
}

pub(crate) type PhaseCell = Arc<std::sync::Mutex<PhaseState>>;

struct Progress<'a> {
    app: &'a AppHandle,
    /// The results found so far ([`Treatment::hits`]).
    hits: &'a (dyn Fn() -> Option<u64> + Sync),
    job_id: JobId,
    files_total: u64,
    bytes_total: u64,
    source_count: u32,
    files_done: AtomicU64,
    bytes_done: AtomicU64,
    source_index: AtomicU64,
    started: std::time::Instant,
    last_ms: AtomicU64,
    /// Large files in progress, by file id.
    current: std::sync::Mutex<BTreeMap<i64, ShownFile>>,
    /// What each worker is on right now (one slot per possible worker): a
    /// file that stays there past [`SLOW_AFTER_MS`] is shown. A lock per
    /// slot, taken twice per file by its own worker only -- uncontended.
    slots: Vec<std::sync::Mutex<Option<Active>>>,
}

thread_local! {
    /// The element counter of the file this thread is processing.
    static ITEMS: std::cell::RefCell<Option<Arc<AtomicU64>>> = const { std::cell::RefCell::new(None) };
    /// What the file this thread is processing is on ([`phase_cell`]).
    static PHASE: std::cell::RefCell<Option<PhaseCell>> = const { std::cell::RefCell::new(None) };
}

/// Where a treatment says *what* it is doing in the file being processed (the strings
/// are searched, the processes, the handles of process 12 of 488...) -- shown under
/// the file in the progress window. `None` outside a treatment's worker.
pub(super) fn phase_cell() -> Option<PhaseCell> {
    PHASE.with(|c| c.borrow().clone())
}

/// Says what the file being processed is on, if the window shows it.
pub(super) fn say_phase(key: &str, done: u64, total: u64) {
    if let Some(cell) = phase_cell() {
        *cell.lock().unwrap_or_else(|p| p.into_inner()) = PhaseState {
            key: key.to_string(),
            done,
            total,
        };
    }
}

/// Where a treatment says how many elements (an archive's entries) it has
/// found so far in the file being processed -- shown beside the file in the
/// progress window, for work that gives no bytes to measure (listing what is
/// inside an archive). `None` outside a treatment's worker; a thread started
/// for the work hands it on with [`set_items_counter`].
pub(super) fn items_counter() -> Option<Arc<AtomicU64>> {
    ITEMS.with(|c| c.borrow().clone())
}

/// Makes `counter` this thread's [`items_counter`].
pub(super) fn set_items_counter(counter: Option<Arc<AtomicU64>>) {
    ITEMS.with(|c| *c.borrow_mut() = counter);
}

/// The file a worker is processing.
struct Active {
    /// Elements found so far ([`items_counter`]).
    items: Arc<AtomicU64>,
    /// What it is on ([`phase_cell`]).
    phase: PhaseCell,
    /// Its index in the source's file list, and its id.
    index: usize,
    id: i64,
    started: std::time::Instant,
    done: u64,
    /// Bytes, `0` when the treatment doesn't measure progress.
    total: u64,
    /// Filled in by the ticker once the file is slow.
    path: Option<String>,
    /// Logged once it has been on for [`STUCK_LOG_AFTER_S`].
    logged: bool,
}

impl Progress<'_> {
    fn show_file(&self, file: &FileForTreatment, total: u64) {
        let path = if file.path.is_empty() {
            file.name.clone()
        } else {
            file.path.clone()
        };
        self.current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                file.id,
                (
                    path,
                    0,
                    total,
                    std::time::Instant::now(),
                    items_counter().unwrap_or_default(),
                    phase_cell().unwrap_or_default(),
                ),
            );
    }

    fn file_progress(&self, file_id: i64, done: u64) {
        if let Some(entry) = self
            .current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&file_id)
        {
            entry.1 = done;
        }
    }

    /// Worker `w` starts file `index` (weight `weight`).
    fn begin(&self, w: usize, index: usize, id: i64, weight: u64) {
        if let Some(slot) = self.slots.get(w) {
            let items = Arc::new(AtomicU64::new(0));
            set_items_counter(Some(items.clone()));
            let phase = PhaseCell::default();
            PHASE.with(|c| *c.borrow_mut() = Some(phase.clone()));
            *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(Active {
                items,
                phase,
                index,
                id,
                started: std::time::Instant::now(),
                done: 0,
                // A weight of 1 is "one file", not one byte.
                total: if weight > 1 { weight } else { 0 },
                path: None,
                logged: false,
            });
        }
    }

    fn slot_progress(&self, w: usize, done: u64) {
        if let Some(slot) = self.slots.get(w) {
            if let Some(a) = slot.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                a.done = done;
            }
        }
    }

    fn end(&self, w: usize) {
        set_items_counter(None);
        PHASE.with(|c| *c.borrow_mut() = None);
        if let Some(slot) = self.slots.get(w) {
            *slot.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
    }

    /// Gives the slow files a path (read from `files`, the only place
    /// that has it -- fast files never pay for the copy).
    fn name_slow(&self, files: &[FileForTreatment]) {
        for slot in &self.slots {
            let mut slot = slot.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(a) = slot.as_mut() {
                if !a.logged && a.started.elapsed().as_secs() >= STUCK_LOG_AFTER_S {
                    a.logged = true;
                    if let Some(f) = files.get(a.index) {
                        tracing::warn!(
                            file = %if f.path.is_empty() { &f.name } else { &f.path },
                            address = %f.address,
                            size = f.size,
                            elapsed_s = a.started.elapsed().as_secs(),
                            "treatment: a file has been in progress for a long time"
                        );
                    }
                }
                if a.path.is_none() && a.started.elapsed().as_millis() as u64 >= SLOW_AFTER_MS {
                    a.path = files.get(a.index).map(|f| {
                        if f.path.is_empty() {
                            f.name.clone()
                        } else {
                            f.path.clone()
                        }
                    });
                }
            }
        }
    }

    fn hide_file(&self, file_id: i64) {
        self.current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&file_id);
    }

    /// Bytes of a file still being processed.
    fn add_bytes(&self, n: u64) {
        self.bytes_done.fetch_add(n, Ordering::Relaxed);
        self.maybe_emit();
    }

    /// A file done: counts it, plus whatever of its weight wasn't already
    /// reported through [`Self::add_bytes`] while it ran.
    fn add(&self, weight: u64, already: u64) {
        self.files_done.fetch_add(1, Ordering::Relaxed);
        self.bytes_done
            .fetch_add(weight.saturating_sub(already), Ordering::Relaxed);
        self.maybe_emit();
    }

    fn maybe_emit(&self) {
        let now_ms = self.started.elapsed().as_millis() as u64;
        let last = self.last_ms.load(Ordering::Relaxed);
        // Only the worker that wins the exchange emits.
        if now_ms >= last + PROGRESS_INTERVAL_MS
            && self
                .last_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.emit();
        }
    }

    /// Runs `work`, what a run does once its files are read, the window
    /// refreshed meanwhile with what it says it is on ([`say_phase`]): a line
    /// of its own, with no path.
    fn after_files<R>(&self, work: impl FnOnce() -> R) -> R {
        /// No file's id.
        const LINE: i64 = -1;
        let phase = PhaseCell::default();
        PHASE.with(|c| *c.borrow_mut() = Some(phase.clone()));
        let current = || self.current.lock().unwrap_or_else(|p| p.into_inner());
        let now = std::time::Instant::now();
        current().insert(LINE, (String::new(), 0, 0, now, Arc::default(), phase));
        let stop = std::sync::atomic::AtomicBool::new(false);
        let out = std::thread::scope(|scope| {
            let _stop_ticker = StopOnDrop(&stop);
            scope.spawn(|| {
                let mut waited = 0;
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    waited += 25;
                    if waited >= TICK_MS {
                        waited = 0;
                        self.emit();
                    }
                }
            });
            work()
        });
        current().remove(&LINE);
        PHASE.with(|c| *c.borrow_mut() = None);
        out
    }

    fn emit(&self) {
        let _ = self.app.emit(
            "treatment://progress",
            TreatmentProgressPayload {
                job_id: self.job_id,
                files_done: self.files_done.load(Ordering::Relaxed),
                files_total: self.files_total,
                bytes_done: self.bytes_done.load(Ordering::Relaxed),
                bytes_total: self.bytes_total,
                source_index: self.source_index.load(Ordering::Relaxed) as u32,
                source_count: self.source_count,
                hits: (self.hits)(),
                current: {
                    let mut current: Vec<CurrentFilePayload> = Vec::new();
                    let mut seen: Vec<i64> = Vec::new();
                    for (id, (path, done, total, started, items, phase)) in self
                        .current
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .iter()
                    {
                        seen.push(*id);
                        current.push(CurrentFilePayload {
                            path: path.clone(),
                            done: *done,
                            total: *total,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            items: items.load(Ordering::Relaxed),
                            ..CurrentFilePayload::with_phase(phase)
                        });
                    }
                    // Files that have run long without being big.
                    for slot in &self.slots {
                        let slot = slot.lock().unwrap_or_else(|p| p.into_inner());
                        if let Some(a) = slot.as_ref() {
                            if let (Some(path), false) = (&a.path, seen.contains(&a.id)) {
                                current.push(CurrentFilePayload {
                                    path: path.clone(),
                                    done: a.done,
                                    total: a.total,
                                    elapsed_ms: a.started.elapsed().as_millis() as u64,
                                    items: a.items.load(Ordering::Relaxed),
                                    ..CurrentFilePayload::with_phase(&a.phase)
                                });
                            }
                        }
                    }
                    current.sort_by_key(|f| std::cmp::Reverse((f.total, f.elapsed_ms)));
                    current
                },
            },
        );
    }
}

/// Archive formats whose entries can only be decoded in order (a solid RAR
/// or 7z block, a CAB folder, anything inside a compressed stream -- a
/// `.tar.gz`'s members): reading their files in order costs one decoding
/// pass (`archive::sequential`, `StreamSource`), in any other order up to
/// one pass per file.
const SEQUENTIAL_PREFIXES: &[&str] = &[
    "rar", "7z", "cab", "gz", "bz2", "xz", "lzma", "lz", "zst", "lz4", "Z", "pbzx",
];

/// Reorders `files` for the workers and cuts them into work units: the
/// files of one sequentially-decoded archive form a single unit, in the
/// archive's own order, handled by one worker; every other file is a unit
/// of its own (parallel, as before). **Everything nested below the
/// outermost such archive belongs to its unit** -- a `.tar.gz` inside a
/// CAB is read through the CAB's own decoder, and giving its members to
/// another worker made the two fight over that decoder (each one's read
/// sent the other's back to the start of the CAB, again and again).
fn work_units(files: &mut [FileForTreatment]) -> Vec<std::ops::Range<usize>> {
    fn prefix(segment: &str) -> &str {
        segment.split(':').next().unwrap_or("")
    }
    // The container of the outermost sequential segment, if any.
    let group = |address: &str| -> Option<String> {
        let segments: Vec<&str> = address.split('!').collect();
        let first = segments
            .iter()
            .position(|s| SEQUENTIAL_PREFIXES.contains(&prefix(s)))?;
        Some(segments[..first].join("!"))
    };
    // An item's place in its archive, level by level (`rar:12` -> 12,
    // `cab:5!gz:0!tar:7` -> 5, 0, 7): a file sorts right before what it holds.
    let place = |address: &str| -> Vec<u64> {
        let segments: Vec<&str> = address.split('!').collect();
        let first = segments
            .iter()
            .position(|s| SEQUENTIAL_PREFIXES.contains(&prefix(s)))
            .unwrap_or(segments.len());
        segments[first..]
            .iter()
            .map(|s| {
                s.rsplit(':')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0)
            })
            .collect()
    };
    // Stable: files outside such archives keep their order, first.
    files.sort_by_cached_key(|f| {
        let g = group(&f.address);
        let i = if g.is_some() {
            place(&f.address)
        } else {
            Vec::new()
        };
        (g, i)
    });
    let mut units = Vec::new();
    let mut start = 0;
    while start < files.len() {
        let g = group(&files[start].address);
        let mut end = start + 1;
        if g.is_some() {
            while end < files.len() && group(&files[end].address) == g {
                end += 1;
            }
        }
        units.push(start..end);
        start = end;
    }
    units
}

/// Whatever ends a scope -- its normal end, or a panic (a `store`) unwinding
/// through it -- stops its ticker: the scope waits for its threads, and a
/// ticker left running would hold the run (and the case) forever.
struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Saves a long run as it goes (when the case saves by itself): the case's one
/// transaction held its whole length kept every page it wrote in the WAL --
/// 40 GB in a 72-hour indexing, every read slower as it grew.
struct Saver {
    last: std::time::Instant,
    /// What the WAL still held after the last save (someone was reading the
    /// case): only what is written past it calls for another one.
    wal_kept: u64,
    /// Whether it has saved yet.
    saved: bool,
}

impl Default for Saver {
    fn default() -> Self {
        Saver {
            last: std::time::Instant::now(),
            wal_kept: 0,
            saved: false,
        }
    }
}

impl Saver {
    /// Called between two writes.
    fn if_due(&mut self, app: &AppHandle, state: &AppState, name: &str) {
        let wal = || state.with_case(|c| c.wal_bytes()).unwrap_or(0);
        if self.last.elapsed() < SAVE_EVERY && wal() < self.wal_kept + SAVE_AT_WAL_BYTES {
            return;
        }
        crate::commands::case_commands::autosave(app, state, &format!("{name} (en cours)"));
        self.last = std::time::Instant::now();
        self.wal_kept = wal();
        self.saved = true;
    }
}

/// One source: its worker pool and writer. Returns how many files were
/// processed.
fn run_one<T: Treatment>(
    state: &AppState,
    plan: Planned,
    treatment: &T,
    threads: u32,
    cancel: &CancellationToken,
    progress: &Progress<'_>,
) -> OneRun {
    let Planned {
        source_id,
        row_id,
        skipped,
        mut files,
        fs,
    } = plan;
    // Rows added are those numbered past the last one before the run.
    let last_row = treatment
        .adds_rows()
        .then(|| state.with_case(|case| file_refs::last_row_id(case.connection())))
        .and_then(Result::ok)
        .and_then(Result::ok);
    let units = work_units(&mut files);
    let started = std::time::Instant::now();
    let available = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    // `0` (unset/default) means "use every core"; the setting only ever
    // narrows it, never exceeds the machine -- nor what this volume can use
    // concurrently (NTFS: 4, `FileSystem::preferred_read_concurrency`).
    let workers = if threads == 0 {
        available
    } else {
        (threads as usize).min(available)
    }
    .min(fs.preferred_read_concurrency())
    .max(1);
    let total = files.len() as u64;
    crate::journal::treatment_started(state, treatment.name(), row_id, total, workers);

    let next = AtomicU64::new(0);
    let processed = AtomicU64::new(0);
    // Bounded: workers wait for the writer rather than piling results (an
    // archive's whole tree each) up in memory.
    // `true`: a file's last result (a part isn't counted in the summary).
    let (tx, rx) = std::sync::mpsc::sync_channel::<(i64, T::Out, bool)>(WRITE_CHUNK);
    let mut summary: BTreeMap<String, u64> = BTreeMap::new();

    let stop = std::sync::atomic::AtomicBool::new(false);
    // The files read in part only: how many, and the first with what was left out of them.
    let incomplete = std::sync::Mutex::new((0u64, Vec::<(String, Vec<String>)>::new()));
    // The first write that failed: the run stops there, and says so.
    let failed = std::sync::atomic::AtomicBool::new(false);
    let mut store_error: Option<String> = None;
    let mut saver = Saver::default();
    std::thread::scope(|scope| {
        let _stop_ticker = StopOnDrop(&stop);
        // The ticker: names the slow files and refreshes the window while
        // workers sit in a long call.
        scope.spawn(|| {
            let mut waited = 0;
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(25));
                waited += 25;
                if waited >= TICK_MS {
                    waited = 0;
                    progress.name_slow(&files);
                    progress.emit();
                }
            }
        });
        for w in 0..workers {
            let tx = tx.clone();
            let (files, units, fs, next, processed, failed, incomplete) =
                (&files, &units, &fs, &next, &processed, &failed, &incomplete);
            let worker = std::thread::Builder::new()
                .stack_size(treatment.stack_size())
                .spawn_scoped(scope, move || {
                    let mut buf = vec![0u8; treatment.buffer_len()];
                    'units: loop {
                        let u = next.fetch_add(1, Ordering::Relaxed) as usize;
                        let Some(unit) = units.get(u) else { break };
                        for i in unit.clone() {
                            let f = &files[i];
                            if cancel.is_cancelled() || failed.load(Ordering::Relaxed) {
                                break 'units;
                            }
                            let weight = treatment.weight(f);
                            progress.begin(w, i, f.id, weight);
                            let shown = weight >= SHOWN_FILE_WEIGHT;
                            if shown {
                                progress.show_file(f, weight);
                            }
                            let mut reported = 0u64;
                            // One file's panic (a parser meeting bytes it did not
                            // expect) is that file's failure, not the run's: the
                            // scope would otherwise re-raise it and end the
                            // whole treatment ("a scoped thread panicked").
                            let (out, left_out) = forensics_core::job::noting_left_out(|| {
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    forensics_core::job::with_cancel(cancel, || {
                                        treatment.process_parts(
                                            fs.as_ref(),
                                            f,
                                            &mut buf,
                                            cancel,
                                            &mut |n| {
                                                // Never more than the file's own weight (its
                                                // listed size can be stale, e.g. NTFS $FILE_NAME).
                                                let n = n.min(weight.saturating_sub(reported));
                                                reported += n;
                                                if shown {
                                                    progress.file_progress(f.id, reported);
                                                }
                                                progress.slot_progress(w, reported);
                                                progress.add_bytes(n);
                                            },
                                            &mut |part| {
                                                let _ = tx.send((f.id, part, false));
                                            },
                                        )
                                    })
                                }))
                            });
                            progress.end(w);
                            if shown {
                                progress.hide_file(f.id);
                            }
                            // A file cut short by cancellation isn't a result.
                            if cancel.is_cancelled() {
                                break 'units;
                            }
                            processed.fetch_add(1, Ordering::Relaxed);
                            progress.add(weight, reported);
                            if !left_out.is_empty() {
                                tracing::warn!(
                                    treatment = treatment.name(),
                                    path = f.path,
                                    "file read in part: {}",
                                    left_out.join(" ; ")
                                );
                                let mut said = incomplete
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                said.0 += 1;
                                if said.1.len() < INCOMPLETE_LISTED {
                                    said.1.push((f.path.clone(), left_out));
                                }
                            }
                            let Ok(out) = out else {
                                // The panic itself is in the journal (`crash`).
                                log::error!(
                                    "{}: {} panicked, no result stored for it",
                                    treatment.name(),
                                    f.path
                                );
                                continue;
                            };
                            if tx.send((f.id, out, true)).is_err() {
                                break 'units;
                            }
                        }
                    }
                });
            if let Err(e) = worker {
                log::warn!("{}: worker thread not started: {e}", treatment.name());
            }
        }
        drop(tx);

        // Writer stays on this (the spawning) thread, batching into
        // WRITE_CHUNK-sized case transactions -- see the module doc.
        let mut batch: Vec<(i64, T::Out)> = Vec::with_capacity(WRITE_CHUNK);
        let mut flush = |batch: &mut Vec<(i64, T::Out)>| {
            if !batch.is_empty() && store_error.is_none() {
                if let Err(e) = write_batch(state, treatment, batch) {
                    tracing::error!(treatment = treatment.name(), "results not written: {e}");
                    store_error = Some(format!("résultats non enregistrés dans le cas : {e}"));
                    failed.store(true, Ordering::Relaxed);
                } else {
                    saver.if_due(progress.app, state, treatment.name());
                }
            }
            batch.clear();
        };
        let mut rows = 0usize;
        // Files some parts of which came, but not yet their last.
        let mut open_files: std::collections::HashSet<i64> = Default::default();
        for (file_id, out, last) in rx {
            if last {
                *summary.entry(treatment.tally(&out)).or_default() += 1;
                open_files.remove(&file_id);
            } else {
                open_files.insert(file_id);
            }
            rows += treatment.rows(&out);
            batch.push((file_id, out));
            if batch.len() >= WRITE_CHUNK || rows >= WRITE_ROWS {
                flush(&mut batch);
                rows = 0;
            }
        }
        flush(&mut batch);
        if !open_files.is_empty() {
            let undone = state.with_case_retrying(|case| {
                open_files
                    .iter()
                    .try_for_each(|&id| treatment.incomplete(case, id))
            });
            if let Err(e) = undone {
                tracing::error!(
                    treatment = treatment.name(),
                    "partial results not removed: {e}"
                );
                store_error.get_or_insert(format!("résultats partiels non retirés du cas : {e}"));
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    if store_error.is_none() && !cancel.is_cancelled() {
        let rows = progress.after_files(|| {
            treatment.case_rows(state, row_id, cancel, &mut || {
                saver.if_due(progress.app, state, treatment.name())
            })
        });
        if let Err(e) = rows {
            tracing::error!(treatment = treatment.name(), "case rows failed: {e}");
            store_error = Some(format!("lecture des données du cas en échec : {e}"));
        }
    }
    // A run its writes cut short is not complete: `finished` closes what
    // it must, as after a cancellation, and records nothing as done.
    let stopped;
    let finish_cancel = if store_error.is_some() {
        stopped = CancellationToken::new();
        stopped.cancel();
        &stopped
    } else {
        cancel
    };
    // What `finished` writes (an index of artefacts, a search's results) is
    // part of the run: an error there is the run's, never a "done".
    if let Err(e) = progress.after_files(|| treatment.finished(state, row_id, finish_cancel)) {
        tracing::error!(treatment = treatment.name(), "finishing failed: {e}");
        store_error.get_or_insert(format!("fin du traitement en échec : {e}"));
    }

    let done = processed.load(Ordering::Relaxed);
    let (incomplete, incomplete_files) = incomplete
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let added = last_row.and_then(|last| {
        state
            .with_case(|case| file_refs::rows_added_since(case.connection(), row_id, last))
            .ok()
            .and_then(Result::ok)
    });
    crate::journal::treatment_finished(
        state,
        treatment.name(),
        Some(row_id),
        cancel.is_cancelled(),
        store_error.as_deref(),
        started.elapsed().as_millis(),
        serde_json::json!({
            "files": total,
            "processed": done,
            "skipped_by_size": skipped,
            "added": added,
            "incomplete": incomplete,
            "incomplete_files": incomplete_files
                .iter()
                .map(|(path, left_out)| serde_json::json!({ "path": path, "left_out": left_out }))
                .collect::<Vec<_>>(),
            "summary": summary,
            "details": treatment.details(),
            "runtime_source_id": source_id,
        }),
    );
    OneRun {
        processed: done,
        added,
        incomplete,
        error: store_error,
    }
}

/// Writes one batch of results: all of them or none (a savepoint -- the
/// case's session is one transaction, so a failure halfway would otherwise
/// leave half the batch written). Its error ends the run instead of passing
/// for a success (audit 2026-10-30, A02).
///
/// Only taking the case's write lock is retried (a busy file, a stale
/// snapshot: `with_case_retrying`), before any `store` ran: a `store` changes
/// its treatment's memory too (ids it cached, files it cleared), which a
/// rollback doesn't undo -- run again, it would build on what the case no
/// longer has. Once the lock is held, nothing else can make a write busy.
fn write_batch<T: Treatment>(
    state: &AppState,
    treatment: &T,
    batch: &[(i64, T::Out)],
) -> Result<(), ForensicsError> {
    state.let_others_pass();
    state.with_case_retrying(|case| {
        let conn = case.connection();
        conn.execute_batch("SAVEPOINT treatment_batch")?;
        let rollback = || {
            let _ = conn.execute_batch("ROLLBACK TO treatment_batch; RELEASE treatment_batch");
        };
        // A write that changes nothing: the lock, or a retryable error.
        if let Err(e) = conn.execute("UPDATE case_info SET id = id WHERE id = 1", []) {
            rollback();
            return Err(e.into());
        }
        if let Err(e) = batch
            .iter()
            .try_for_each(|(file_id, out)| treatment.store(case, *file_id, out))
        {
            rollback();
            // Never retried (see above), even if it looks like a lock.
            return Err(CaseError::Io(std::io::Error::other(e.to_string())));
        }
        conn.execute_batch("RELEASE treatment_batch")?;
        Ok(())
    })
}

/// What one source's run did.
struct OneRun {
    processed: u64,
    added: Option<u64>,
    incomplete: u64,
    /// Its results could not all be written.
    error: Option<String>,
}

#[cfg(test)]
mod tests;
