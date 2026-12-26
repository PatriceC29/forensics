//! "Récupérer des fichiers (carving)…": the files found in the raw bytes of a
//! volume (`forensics_core::carving`) are kept in the case (`case::carving`),
//! and the volume then mounts as a `[carving]` filesystem (`mount_volume`) that
//! the inventory, the browser and the treatments read like any other. Done on
//! any volume, whatever its own filesystem is -- readable, damaged, unknown: its
//! `[carving]` folder is shown beside its own tree (`ContainerFs`), or alone when
//! that tree cannot be read.

use std::time::{Duration, Instant};

use forensics_core::carving::{self, Options, Progress};
use forensics_core::case::carving as case_carving;
use forensics_core::filesystem::carved::CarvedFile;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::state::{AppState, JobId, SourceId};

/// Progress events at most this often.
const PROGRESS_EVERY: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CarvingProgress {
    job_id: JobId,
    /// `searching` the headers, then `validating` the candidates.
    phase: &'static str,
    done: u64,
    total: u64,
    found: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CarvingDone {
    job_id: JobId,
    source_id: SourceId,
    files: u64,
    unreadable: u64,
    /// The scan stopped at its cap of files.
    truncated: bool,
    cancelled: bool,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CarvingType {
    kind: &'static str,
    label: &'static str,
    extensions: &'static str,
    /// The file browser's category (`fileTypeCategory.<slug>`).
    category: &'static str,
}

/// The types of file the carving can look for, with their categories.
#[tauri::command]
pub fn list_carving_types() -> Vec<CarvingType> {
    carving::types()
        .into_iter()
        .map(|t| CarvingType {
            kind: t.kind,
            label: t.label,
            extensions: t.extensions,
            category: t.category,
        })
        .collect()
}

/// Starts the carving of the volume `source_id` and returns its job id at once;
/// `carving://progress`, then `carving://done`. `types` are the kinds
/// looked for (`None`: all); the result replaces the volume's previous one.
#[tauri::command]
pub fn start_carving(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    types: Option<Vec<String>>,
) -> Result<JobId, String> {
    let row_id = state
        .get_source_case_row_id(source_id)
        .map_err(|e| e.to_string())?;
    if row_id <= 0 {
        return Err("la source n'est pas dans le cas".into());
    }
    if state.inventory_running(row_id) {
        return Err("inventaire en cours sur cette source : attendez sa fin".into());
    }
    let source = state.volume_source(source_id).map_err(|e| e.to_string())?;
    let owned = (*state).clone();
    let (job_id, cancel) = owned.start_job();
    std::thread::spawn(move || {
        let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
        let options = Options {
            threads,
            types,
            ..Options::default()
        };
        let mut last = Instant::now() - PROGRESS_EVERY;
        let last = std::sync::Mutex::new(&mut last);
        let emit = |p: Progress| {
            let (phase, done, total, found) = match p {
                Progress::Searching { done, total } => ("searching", done, total, 0),
                Progress::Validating { done, total, found } => ("validating", done, total, found),
            };
            let mut at = last.lock().unwrap_or_else(|e| e.into_inner());
            if at.elapsed() >= PROGRESS_EVERY || done == total {
                **at = Instant::now();
                let _ = app.emit(
                    "carving://progress",
                    CarvingProgress {
                        job_id,
                        phase,
                        done,
                        total,
                        found,
                    },
                );
            }
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            carving::scan(source.as_ref(), 0..source.len(), &options, &cancel, &emit)
        }))
        .unwrap_or_else(|_| {
            Err(forensics_core::error::ForensicsError::FileSystem(
                "récupération interrompue : une structure du disque est illisible".into(),
            ))
        });
        let mut done = CarvingDone {
            job_id,
            source_id,
            files: 0,
            unreadable: 0,
            truncated: false,
            cancelled: cancel.is_cancelled(),
            error: None,
        };
        match result {
            Ok(report) => {
                let files: Vec<CarvedFile> = report.items.iter().map(CarvedFile::from).collect();
                match owned.with_case_retrying(|c| {
                    case_carving::replace(
                        c.connection(),
                        row_id,
                        &files,
                        report.unreadable,
                        report.truncated,
                    )
                }) {
                    Ok(()) => {
                        done.files = files.len() as u64;
                        done.unreadable = report.unreadable;
                        done.truncated = report.truncated;
                        // The volume mounts as what was found, from its next use.
                        owned.clear_unreachable_cache(source_id);
                        crate::journal::carving_performed(
                            &owned,
                            row_id,
                            files.len(),
                            report.unreadable,
                            report.truncated,
                        );
                    }
                    Err(e) => done.error = Some(e.to_string()),
                }
            }
            Err(forensics_core::error::ForensicsError::Cancelled) => done.cancelled = true,
            Err(e) => done.error = Some(e.to_string()),
        }
        owned.finish_job(job_id);
        let _ = app.emit("carving://done", done);
    });
    Ok(job_id)
}
