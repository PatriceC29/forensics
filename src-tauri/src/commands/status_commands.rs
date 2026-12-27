//! What the window's status bar shows: the memory the application uses, what
//! the case holds, and whether the content index is up to date.

use forensics_core::case::{file_refs, fulltext, sources};
use serde::Serialize;
use tauri::State;

use crate::state::AppState;

/// Memory the application's process holds in RAM, in bytes (`None`: the
/// system doesn't say). Cheap enough to be asked every few seconds.
#[tauri::command]
pub fn get_memory_usage() -> Option<u64> {
    resident_bytes()
}

#[cfg(target_os = "macos")]
fn resident_bytes() -> Option<u64> {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `info` is a `proc_taskinfo` of `size` bytes, which the call fills.
    let got = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    (got == size).then_some(info.pti_resident_size)
}

#[cfg(target_os = "linux")]
fn resident_bytes() -> Option<u64> {
    // `/proc/self/statm`: size and resident set, in pages.
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: `sysconf` only reads a system constant.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(page).ok().map(|p| pages * p)
}

#[cfg(windows)]
fn resident_bytes() -> Option<u64> {
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: the pseudo-handle of this process, and a counters struct whose
    // `cb` says its size.
    unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) }
        .ok()
        .map(|()| counters.WorkingSetSize as u64)
}

/// A source the index lacks something of, and what.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaleDto {
    /// The source's row in the case.
    pub source_id: i64,
    pub source: String,
    /// `file`, `mail`, `artifact`.
    pub kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseStatusDto {
    /// Top-level sources (images, disks, folders) and the bytes they hold.
    pub sources: i64,
    pub evidence_bytes: u64,
    /// Files in the sources' tables.
    pub files: i64,
    /// The case's own file (with its journal of uncommitted writes).
    pub case_bytes: u64,
    /// Documents in the content index.
    pub documents: u64,
    /// Empty: the index is up to date.
    pub stale: Vec<StaleDto>,
}

/// The case's figures; `None` with no case open.
///
/// The case is held only for what is cheap (the sources, the file sizes).
/// The tables are counted through a connection of their own
/// (`case::committed_figures`) when that reads the same: nothing unsaved --
/// a case just opened, where a cold count took 90 s on a slow disk with every
/// command waiting -- or a job running, whose figures are a glimpse anyway
/// (they follow its saves). Otherwise the case's own connection counts.
#[tauri::command(async)]
pub fn get_case_status(state: State<'_, AppState>) -> Result<Option<CaseStatusDto>, String> {
    case_status(&state)
}

fn case_status(state: &AppState) -> Result<Option<CaseStatusDto>, String> {
    enum Next {
        Done(CaseStatusDto),
        Count {
            path: std::path::PathBuf,
            changes: Option<u64>,
            base: CaseStatusDto,
        },
    }
    let next = state.with_case(|case| -> Result<Next, forensics_core::case::CaseError> {
        let conn = case.connection();
        let path = case.path();
        let size = |p: &std::path::Path| std::fs::metadata(p).map_or(0, |m| m.len());
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        // The content index's words, beside it (one folder, flat).
        let words: u64 = std::fs::read_dir(fulltext::words::folder_of(path))
            .map(|d| {
                d.flatten()
                    .filter_map(|e| e.metadata().ok())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0);
        let case_bytes = size(path) + size(std::path::Path::new(&wal)) + words;
        // Unchanged since the last reading (no write): the same figures,
        // without reading the tables again.
        let changes = conn.total_changes();
        if let Some(cached) = state.case_status(changes) {
            return Ok(Next::Done(CaseStatusDto {
                case_bytes,
                ..cached
            }));
        }
        let (sources, evidence_bytes) = sources::evidence_totals(conn)?;
        let base = CaseStatusDto {
            sources,
            evidence_bytes,
            files: 0,
            case_bytes,
            documents: 0,
            stale: Vec::new(),
        };
        let saved = !case.has_unsaved_changes();
        if saved || state.case_job_running() {
            return Ok(Next::Count {
                path: path.to_path_buf(),
                // What a job has yet to save is not counted: to read again once it is over.
                changes: saved.then_some(changes),
                base,
            });
        }
        let counts = fulltext::counts(conn, None)?;
        let status = CaseStatusDto {
            files: file_refs::count_files(conn)?,
            documents: counts.files + counts.mail + counts.artifacts + counts.messengers,
            stale: stale_dtos(fulltext::stale(conn)?),
            ..base
        };
        state.set_case_status(Some(changes), status.clone());
        Ok(Next::Done(status))
    });
    let next = match next {
        Ok(next) => next.map_err(|e| e.to_string())?,
        // No case open: nothing to report.
        Err(_) => return Ok(None),
    };
    match next {
        Next::Done(status) => Ok(Some(status)),
        Next::Count {
            path,
            changes,
            base,
        } => {
            let figures =
                forensics_core::case::committed_figures(&path).map_err(|e| e.to_string())?;
            let status = CaseStatusDto {
                files: figures.files,
                documents: figures.documents,
                stale: stale_dtos(figures.stale),
                ..base
            };
            state.set_case_status(changes, status.clone());
            Ok(Some(status))
        }
    }
}

fn stale_dtos(stale: Vec<fulltext::Stale>) -> Vec<StaleDto> {
    stale
        .into_iter()
        .map(|s| StaleDto {
            source_id: s.source_id,
            source: s.name,
            kinds: s.kinds.iter().map(|k| k.as_str().to_string()).collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use forensics_core::case::{hosts, Case};

    use super::*;

    /// Read while a treatment saves its last results, they are those of the save before:
    /// they stayed in the bar until something else was written.
    #[test]
    fn figures_read_under_a_job_are_read_again_once_it_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new();
        let case = Case::create(dir.path(), "BAR", &std::collections::BTreeMap::new(), None);
        state.replace_current_case(case.unwrap());
        let files = || case_status(&state).unwrap().unwrap().files;

        let (job, _) = state.start_job();
        state
            .with_case(|case| {
                let conn = case.connection();
                let source = sources::NewSource {
                    host_id: hosts::create_host(conn, "PC").unwrap(),
                    display_name: "disk.dd",
                    backend_kind: "raw_image",
                    ..Default::default()
                };
                let source = sources::add_source(conn, &source).unwrap();
                let file = file_refs::NewFile {
                    address: "t:a".into(),
                    name: "a".into(),
                    path: "/a".into(),
                    ..Default::default()
                };
                file_refs::upsert_files(conn, source, None, &[file]).unwrap();
            })
            .unwrap();
        assert_eq!(files(), 0, "not saved yet");
        state.save_case().unwrap().unwrap();
        state.finish_job(job);
        assert_eq!(files(), 1);
    }
}
