use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    pub timestamp: String,
    pub level: String,
    pub event: String,
    pub details: String,
}

#[derive(Deserialize)]
struct RawLine {
    timestamp: String,
    level: String,
    fields: serde_json::Map<String, serde_json::Value>,
}

fn format_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Rolling-daily files are named `forensics.log.<date>` (see
/// `forensics_core::log::init_file_logging`) — filtered by prefix so an
/// unrelated file dropped in the same directory (e.g. `tauri_plugin_log`'s
/// own debug-only log) is never picked up. Sorted lexically, which sorts
/// chronologically too since the date suffix is ISO 8601.
fn journal_files(log_dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(log_dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("forensics.log."))
        })
        .collect();
    files.sort();
    files
}

/// Converts a case-scoped journal row (`Case::journal_entries`) into the
/// same DTO shape as the file-based path below, so `JournalModal.tsx`
/// doesn't need to know which source it came from. `fields` is a JSON
/// object string (`case::journal::record`'s `fields_json`) -- reuses
/// `format_value` for the exact same "key=value, ..." rendering the
/// file-based path already produces from its own JSON fields.
fn case_row_to_entry(row: forensics_core::case::journal::JournalRow) -> JournalEntry {
    let details = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&row.fields)
        .map(|fields| {
            fields
                .iter()
                .map(|(k, v)| format!("{k}={}", format_value(v)))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    JournalEntry {
        timestamp: row.logged_on,
        level: row.level,
        event: row.event,
        details,
    }
}

/// A case's own journal (§21) once one is open, otherwise every
/// rolling-daily journal file (spec §20) -- entries newest first either
/// way, for the "Consulter le journal" view.
#[tauri::command(async)]
pub fn read_journal(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<JournalEntry>, String> {
    if let Ok(rows) = state.with_case(|case| case.journal_entries()) {
        let rows = rows.map_err(|e| e.to_string())?;
        return Ok(rows.into_iter().map(case_row_to_entry).collect());
    }

    let log_dir = app.path().app_log_dir().map_err(|e| e.to_string())?;
    let mut entries = Vec::new();

    for path in journal_files(&log_dir) {
        let contents = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        for line in contents.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(mut raw) = serde_json::from_str::<RawLine>(line) else {
                continue;
            };
            let event = raw
                .fields
                .remove("event")
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "?".to_string());
            let details = raw
                .fields
                .iter()
                .map(|(k, v)| format!("{k}={}", format_value(v)))
                .collect::<Vec<_>>()
                .join(", ");
            entries.push(JournalEntry {
                timestamp: raw.timestamp,
                level: raw.level,
                event,
                details,
            });
        }
    }

    entries.reverse();
    Ok(entries)
}
