//! "Bases de hashs" (Outils menu): the application's hash databases, in the
//! folder set in Réglages -- not a case's data, so nothing here touches the
//! open case or its journal. Storage and CSV logic live in
//! `forensics_core::hashdb`; this only adapts it. Everything but the import
//! (a background job) is quick enough to answer directly -- off the shared
//! command pool all the same (`spawn_blocking`): an export streams a whole
//! base to disk.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;

use forensics_core::hashdb::{self, Category, HashDb, HashDbInfo, ImportPlan, ImportReport};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::events::{HashDbImportDonePayload, ProgressPayload};
use crate::state::{AppState, JobId};

/// What a base is busy with: refused for deletion, editing, an import or
/// a comparison meanwhile (one of them at a time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Busy {
    Importing,
    Comparing,
    /// An entry added, the base renamed or deleted: held for the whole change.
    Editing,
}

/// Bases in use. ponytail: one process-wide map, this app is the only writer.
static BUSY: Mutex<Option<std::collections::HashMap<String, Busy>>> = Mutex::new(None);

fn busy(id: &str) -> Option<Busy> {
    BUSY.lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .and_then(|m| m.get(id).copied())
}

/// Marks `ids` busy with `what` for as long as the guard lives -- or, when
/// one already is, says which.
pub(crate) fn mark_busy(ids: &[String], what: Busy) -> Result<BusyGuard, String> {
    let mut map = BUSY.lock().unwrap_or_else(|p| p.into_inner());
    let map = map.get_or_insert_with(Default::default);
    if let Some((id, b)) = ids.iter().find_map(|id| map.get(id).map(|b| (id, *b))) {
        return Err(busy_message(id, b));
    }
    for id in ids {
        map.insert(id.clone(), what);
    }
    Ok(BusyGuard(ids.to_vec()))
}

fn busy_message(id: &str, b: Busy) -> String {
    match b {
        Busy::Importing => format!("un import est en cours dans la base {id}"),
        Busy::Comparing => format!("une comparaison de hash utilise la base {id}"),
        Busy::Editing => format!("la base {id} est en cours de modification"),
    }
}

/// Frees its bases when dropped (a job's end, however it ends).
pub(crate) struct BusyGuard(Vec<String>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        if let Some(map) = BUSY.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
            for id in &self.0 {
                map.remove(id);
            }
        }
    }
}

/// The folder of the hash databases: the one set in Réglages, else
/// `<app data>/hash-databases`.
pub(crate) fn folder(app: &AppHandle) -> Result<PathBuf, String> {
    let settings = crate::commands::settings_commands::get_settings(app.clone())?;
    match settings
        .hash_databases_folder
        .filter(|f| !f.trim().is_empty())
    {
        Some(f) => Ok(PathBuf::from(f)),
        None => Ok(app
            .path()
            .app_data_dir()
            .map_err(|e| e.to_string())?
            .join("hash-databases")),
    }
}

fn category(s: &str) -> Result<Category, String> {
    Category::parse(s).ok_or_else(|| format!("catégorie inconnue : {s}"))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashDbDto {
    pub id: String,
    pub name: String,
    /// `notable` / `irrelevant` / `uncategorized`.
    pub category: String,
    pub algorithms: Vec<String>,
    pub counts: Vec<u64>,
    pub entries: u64,
    pub created_on: String,
    pub modified_on: String,
    /// An import is running into it.
    pub importing: bool,
    /// A hash comparison is using it.
    pub comparing: bool,
    /// Its entries are perceptual hashes (compared by distance).
    pub perceptual: bool,
}

impl From<HashDbInfo> for HashDbDto {
    fn from(i: HashDbInfo) -> Self {
        let b = busy(&i.id);
        let perceptual = i.algorithms.iter().any(|a| hashdb::is_perceptual(a));
        Self {
            id: i.id,
            name: i.name,
            category: i.category.as_str().to_string(),
            algorithms: i.algorithms,
            counts: i.counts,
            entries: i.entries,
            created_on: i.created_on,
            modified_on: i.modified_on,
            importing: b == Some(Busy::Importing),
            comparing: b == Some(Busy::Comparing),
            perceptual,
        }
    }
}

/// A base of the first (SQLite) format being converted, or waiting to be.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversionDto {
    pub name: String,
    /// Entries converted so far (0 while waiting).
    pub done: u64,
    pub total: u64,
    /// `hashdb://conversion` only: this base's conversion ended.
    pub finished: bool,
    /// Why it failed, when it did.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashDbListDto {
    pub folder: String,
    pub bases: Vec<HashDbDto>,
    /// First-format bases still to convert (the one in progress first).
    pub conversions: Vec<ConversionDto>,
}

/// The base being converted: name, entries done, entries in all.
type Converting = Option<(String, u64, u64)>;

/// The background conversion of first-format bases: whether it runs, and
/// the one it's on.
static CONVERTER: Mutex<(bool, Converting)> = Mutex::new((false, None));

/// Starts converting `dir`'s first-format bases in the background unless
/// that's already running: one at a time (an NSRL-sized one takes minutes,
/// never while the list waits), `hashdb://conversion` reporting progress and
/// each end.
fn ensure_conversion(app: &AppHandle, dir: &std::path::Path) {
    {
        let mut c = CONVERTER.lock().unwrap_or_else(|p| p.into_inner());
        if c.0 {
            return;
        }
        c.0 = true;
    }
    let (app, dir) = (app.clone(), dir.to_path_buf());
    std::thread::spawn(move || {
        // Pending bases that failed: not retried in this run.
        let mut failed = HashSet::new();
        loop {
            let next = hashdb::legacy::pending(&dir)
                .into_iter()
                .find(|p| !failed.contains(&p.path));
            let Some(base) = next else { break };
            let mut last = std::time::Instant::now();
            let name = base.name.clone();
            let result = hashdb::legacy::convert(&dir, &base, &mut |done, total| {
                CONVERTER.lock().unwrap_or_else(|p| p.into_inner()).1 =
                    Some((name.clone(), done, total));
                if last.elapsed().as_millis() >= 300 {
                    last = std::time::Instant::now();
                    let _ = app.emit(
                        "hashdb://conversion",
                        ConversionDto {
                            name: name.clone(),
                            done,
                            total,
                            finished: false,
                            error: None,
                        },
                    );
                }
            });
            if result.is_err() {
                failed.insert(base.path.clone());
            }
            let _ = app.emit(
                "hashdb://conversion",
                ConversionDto {
                    name: base.name,
                    done: base.entries,
                    total: base.entries,
                    finished: true,
                    error: result.err().map(|e| e.to_string()),
                },
            );
        }
        *CONVERTER.lock().unwrap_or_else(|p| p.into_inner()) = (false, None);
    });
}

/// Runs `f` off the shared command pool.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn list_hash_databases(app: AppHandle) -> Result<HashDbListDto, String> {
    let dir = folder(&app)?;
    let app_for_conversion = app.clone();
    blocking(move || {
        let bases = hashdb::list(&dir).map_err(|e| e.to_string())?;
        let pending = hashdb::legacy::pending(&dir);
        if !pending.is_empty() {
            ensure_conversion(&app_for_conversion, &dir);
        }
        let current = CONVERTER
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .1
            .clone();
        let mut conversions: Vec<ConversionDto> = pending
            .into_iter()
            .map(|p| {
                let (done, total) = match &current {
                    Some((name, done, total)) if *name == p.name => (*done, *total),
                    _ => (0, p.entries),
                };
                ConversionDto {
                    name: p.name,
                    done,
                    total,
                    finished: false,
                    error: None,
                }
            })
            .collect();
        conversions.sort_by_key(|c| std::cmp::Reverse(c.done));
        Ok(HashDbListDto {
            folder: dir.to_string_lossy().into_owned(),
            bases: bases.into_iter().map(Into::into).collect(),
            conversions,
        })
    })
    .await
}

#[tauri::command]
pub async fn create_hash_database(
    app: AppHandle,
    name: String,
    algorithms: Vec<String>,
    category: String,
) -> Result<HashDbDto, String> {
    let dir = folder(&app)?;
    let category = self::category(&category)?;
    blocking(move || {
        hashdb::create(&dir, &name, &algorithms, category)
            .map(Into::into)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn update_hash_database(
    app: AppHandle,
    id: String,
    name: String,
    category: String,
) -> Result<HashDbDto, String> {
    let dir = folder(&app)?;
    let category = self::category(&category)?;
    blocking(move || {
        // Held until the change is written: no import starts meanwhile.
        let _busy = mark_busy(std::slice::from_ref(&id), Busy::Editing)?;
        let mut db = HashDb::open(&dir, &id).map_err(|e| e.to_string())?;
        db.update(&name, category).map_err(|e| e.to_string())?;
        Ok(db.info.into())
    })
    .await
}

#[tauri::command]
pub async fn delete_hash_databases(app: AppHandle, ids: Vec<String>) -> Result<(), String> {
    let dir = folder(&app)?;
    blocking(move || {
        let _busy = mark_busy(&ids, Busy::Editing)?;
        for id in &ids {
            hashdb::delete(&dir, id).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
    .await
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvColumnDto {
    pub index: usize,
    pub header: Option<String>,
    pub samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvAnalysisDto {
    pub delimiter: String,
    pub has_header: bool,
    pub columns: Vec<CsvColumnDto>,
    /// Per algorithm of the base: the column guessed, if any.
    pub mapping: Vec<Option<usize>>,
}

/// What `path` holds, for the user to check the columns before importing.
#[tauri::command]
pub async fn analyze_hash_csv(
    app: AppHandle,
    id: String,
    path: String,
) -> Result<CsvAnalysisDto, String> {
    let dir = folder(&app)?;
    blocking(move || {
        let db = HashDb::open(&dir, &id).map_err(|e| e.to_string())?;
        let a = hashdb::analyze_csv(&PathBuf::from(&path), &db.info.algorithms)
            .map_err(|e| e.to_string())?;
        Ok(CsvAnalysisDto {
            delimiter: a.delimiter.to_string(),
            has_header: a.has_header,
            columns: a
                .columns
                .into_iter()
                .map(|c| CsvColumnDto {
                    index: c.index,
                    header: c.header,
                    samples: c.samples,
                })
                .collect(),
            mapping: a.mapping,
        })
    })
    .await
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPlanDto {
    pub delimiter: String,
    pub has_header: bool,
    pub columns: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReportDto {
    pub lines: u64,
    pub imported: u64,
    pub duplicates: u64,
    pub rejected: u64,
    pub cancelled: bool,
}

impl From<ImportReport> for ImportReportDto {
    fn from(r: ImportReport) -> Self {
        Self {
            lines: r.lines,
            imported: r.imported,
            duplicates: r.duplicates,
            rejected: r.rejected,
            cancelled: r.cancelled,
        }
    }
}

/// Imports `path` into base `id` as `plan` says, in the background:
/// `hashdb://progress` (bytes read / file size), then `hashdb://done` with
/// the report. Cancelled through `cancel_job`; what was imported stays.
#[tauri::command]
pub fn start_hash_import(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    path: String,
    plan: ImportPlanDto,
) -> Result<JobId, String> {
    let dir = folder(&app)?;
    let mut chars = plan.delimiter.chars();
    let delimiter = match (chars.next(), chars.next()) {
        (Some(c), None) => c,
        _ => return Err("séparateur invalide".to_string()),
    };
    let guard = mark_busy(std::slice::from_ref(&id), Busy::Importing)?;
    let owned_state = (*state).clone();
    let (job_id, cancel) = owned_state.start_caseless_job();
    std::thread::spawn(move || {
        let progress_app = app.clone();
        let mut last = std::time::Instant::now();
        let result = HashDb::open(&dir, &id).and_then(|mut db| {
            db.import_csv(
                &PathBuf::from(&path),
                &ImportPlan {
                    delimiter,
                    has_header: plan.has_header,
                    columns: plan.columns,
                },
                &cancel,
                &mut |done, total| {
                    if last.elapsed().as_millis() >= 200 || done == total {
                        last = std::time::Instant::now();
                        let _ = progress_app.emit(
                            "hashdb://progress",
                            ProgressPayload {
                                job_id,
                                done,
                                total,
                            },
                        );
                    }
                },
            )
        });
        drop(guard);
        owned_state.finish_job(job_id);
        let (report, error) = match result {
            Ok(r) => (Some(r.into()), None),
            Err(e) => (None, Some(e.to_string())),
        };
        let _ = app.emit(
            "hashdb://done",
            HashDbImportDonePayload {
                job_id,
                report,
                error,
            },
        );
    });
    Ok(job_id)
}

/// Adds one entry by hand; `true` when new, `false` when already there.
#[tauri::command]
pub async fn add_hash_entry(
    app: AppHandle,
    id: String,
    values: Vec<String>,
) -> Result<bool, String> {
    let dir = folder(&app)?;
    blocking(move || {
        let _busy = mark_busy(std::slice::from_ref(&id), Busy::Editing)?;
        let mut db = HashDb::open(&dir, &id).map_err(|e| e.to_string())?;
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        db.add(&values)
            .map(|a| a == hashdb::Added::New)
            .map_err(|e| e.to_string())
    })
    .await
}

/// What "Ajouter les hashs à une base de hashs" did.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddFileHashesDto {
    /// Files the selection stands for (a folder: every file below it).
    pub files: u64,
    /// Of those, files without a digest of every algorithm of the base
    /// ("Calcul des hashs des fichiers" not run on them with it).
    pub without_digest: u64,
    pub added: u64,
    /// Already in the base (or the same digests on several files).
    pub duplicates: u64,
    /// A perceptual base only: pictures left out for a quality under
    /// [`ENTRY_MIN_QUALITY`] (a flat picture is near everything flat).
    pub low_quality: u64,
}

/// The lowest PDQ quality of a picture added to a perceptual base: Meta's own
/// cut-off for a hash worth matching on.
const ENTRY_MIN_QUALITY: u8 = 50;

/// Adds the digests of the files selected in the browser (`addresses` of
/// the volume open as `source_id`; a folder stands for every file below it)
/// to the base `base_id` -- the digests the case already has, of each of
/// the base's algorithms; a file missing one is left out and counted.
#[tauri::command]
pub async fn add_file_hashes_to_base(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: crate::state::SourceId,
    addresses: Vec<String>,
    base_id: String,
) -> Result<AddFileHashesDto, String> {
    let dir = folder(&app)?;
    let state = (*state).clone();
    blocking(move || {
        let _busy = mark_busy(std::slice::from_ref(&base_id), Busy::Importing)?;
        let mut db = HashDb::open(&dir, &base_id).map_err(|e| e.to_string())?;
        let row_id = state
            .get_source_case_row_id(source_id)
            .map_err(|e| e.to_string())?;
        let algorithms = db.info.algorithms.clone();
        let perceptual = db.perceptual().map(|a| a.name().to_string());
        let found = || {
            use forensics_core::case::{file_refs, hash_matches, parts, perceptual as stored};
            let case = &state.in_parts();
            let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
            let files = file_refs::selection_files(case, row_id, &addresses)?;
            if let Some(algorithm) = &perceptual {
                // The picture's hash as it is, one entry per picture.
                let (hashes, low) =
                    stored::entries_for_base(case, &files, algorithm, ENTRY_MIN_QUALITY)?;
                let without = stored::without_hash(case, &files, algorithm)?;
                let rows = hashes.into_iter().map(|h| vec![h]).collect();
                return Ok((files.len() as u64, rows, without, low));
            }
            let mut rows = Vec::new();
            parts::each(case, &files, |conn, &file| {
                let digests = hash_matches::digests_of(conn, file, &algorithms)?;
                let row: Option<Vec<String>> =
                    algorithms.iter().map(|a| digests.get(a).cloned()).collect();
                rows.extend(row);
                Ok(())
            })?;
            let without = files.len() as u64 - rows.len() as u64;
            Ok::<_, forensics_core::case::CaseError>((files.len() as u64, rows, without, 0))
        };
        let (files, rows, without, low_quality) = found().map_err(|e| e.to_string())?;
        let report = db.add_entries(&rows).map_err(|e| e.to_string())?;
        Ok(AddFileHashesDto {
            files,
            without_digest: without,
            added: report.added,
            duplicates: report.duplicates,
            low_quality,
        })
    })
    .await
}

/// Exports each base of `ids` to its own CSV in `target` (named after the
/// base, never over an existing file). Returns the files written.
#[tauri::command]
pub async fn export_hash_databases(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    target: String,
) -> Result<Vec<String>, String> {
    let dir = folder(&app)?;
    let state = (*state).clone();
    blocking(move || {
        let target = PathBuf::from(target);
        crate::commands::refuse_evidence_folder(&state, &target)?;
        let mut written = Vec::new();
        for id in &ids {
            let db = HashDb::open(&dir, id).map_err(|e| e.to_string())?;
            let out = hashdb::export_path(&target, &db.info.name);
            db.export_csv(&out).map_err(|e| e.to_string())?;
            written.push(out.to_string_lossy().into_owned());
        }
        Ok(written)
    })
    .await
}
