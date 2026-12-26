//! "Exporter la liste…" of the file browser and of the artefact tables: the interface
//! formats the list (TSV, HTML or XML, with the columns and the notation the examiner
//! chose) and sends it **a chunk at a time** -- an event log has millions of rows --
//! into a file that is new, never over one (`forensics_core::export::list`).
//! `begin` creates the file, `append` writes a chunk, `finish` closes it; the
//! interface that fails or is interrupted calls `finish` too (what was written stays,
//! incomplete, and the window says so).

use std::path::PathBuf;

use forensics_core::export::list::create_list_file;
use tauri::State;

use crate::state::AppState;

/// Creates file `index` of a list of `parts` files beside `dest` (named as
/// `create_list_file` says); returns its handle and its path.
#[tauri::command(async)]
pub fn begin_export_list(
    state: State<'_, AppState>,
    dest: String,
    index: u32,
    parts: u32,
) -> Result<(u64, String), String> {
    let dest = PathBuf::from(dest);
    if let Some(dir) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        crate::commands::refuse_evidence_folder(&state, dir)?;
    }
    let (path, file) = create_list_file(&dest, index, parts).map_err(|e| e.to_string())?;
    let shown = path.to_string_lossy().into_owned();
    // Openable from the moment it exists, even if the list is cut short.
    state.remember_exported_lists(std::slice::from_ref(&path));
    Ok((state.begin_export_file(path, file), shown))
}

#[tauri::command(async)]
pub fn append_export_list(state: State<'_, AppState>, id: u64, text: String) -> Result<(), String> {
    state.append_export_file(id, &text)
}

/// Closes the file; `rows` and `format` only go to the journal.
#[tauri::command(async)]
pub fn finish_export_list(
    state: State<'_, AppState>,
    id: u64,
    rows: usize,
    format: String,
) -> Result<String, String> {
    let (path, flushed) = state.end_export_file(id).ok_or("no such list file")?;
    let shown = path.to_string_lossy().into_owned();
    // Only what reached the disk is journaled as exported.
    flushed.map_err(|e| e.to_string())?;
    crate::journal::list_exported(&state, rows, &format, std::slice::from_ref(&shown));
    Ok(shown)
}

/// Opens a list this session exported (or its folder) with the system's own program
/// for it -- the spreadsheet, the browser, the file manager. Nothing else: a path the
/// application did not write is refused, so the interface can't have any file launched.
#[tauri::command(async)]
pub fn open_exported_list(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let path = PathBuf::from(path);
    if !state.is_exported_list(&path) {
        return Err("this is not a list exported in this session".to_string());
    }
    // An absolute path (what the save dialog gave) never reads as an option; the path
    // is one argument, never parsed by a shell. No `--`: `xdg-open` refuses it.
    if !path.is_absolute() {
        return Err("not an absolute path".to_string());
    }
    #[cfg(target_os = "macos")]
    let mut opener = std::process::Command::new("open");
    #[cfg(target_os = "windows")]
    let mut opener = std::process::Command::new("explorer.exe");
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut opener = std::process::Command::new("xdg-open");
    opener
        .arg(&path)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// "Copier" of the export window: the list's text in the system clipboard, with the
/// rendered table (`html`) beside it for an HTML export -- written natively, since the
/// web view's own clipboard refused or dropped the HTML.
///
/// **Written on the main thread** (AppKit's): from another one the first write of a
/// process took tens of seconds in a test, during which the clipboard kept what it held
/// (the previous copy came out when pasting). How long it took goes to the log.
#[tauri::command(async)]
pub fn copy_list_to_clipboard(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    text: String,
    html: Option<String>,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let rich = html.is_some();
    let (done, wait) = std::sync::mpsc::channel();
    let owned = (*state).clone();
    app.run_on_main_thread(move || {
        let _ = done.send(owned.write_clipboard(&text, html.as_deref()));
    })
    .map_err(|e| e.to_string())?;
    let result = wait
        .recv_timeout(std::time::Duration::from_secs(20))
        .map_err(|_| "the clipboard did not answer".to_string())
        .and_then(|r| r);
    tracing::info!(
        target: "clipboard",
        rich,
        ms = started.elapsed().as_millis() as u64,
        error = result.as_ref().err().map(String::as_str).unwrap_or(""),
        "list copied"
    );
    result
}
