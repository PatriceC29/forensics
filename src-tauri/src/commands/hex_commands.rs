use tauri::State;

use crate::state::{AppState, SourceId};

/// Server-side clamp so a malformed or malicious frontend request can't
/// force an oversized read; the UI only ever needs a small viewport window.
const MAX_WINDOW_BYTES: u32 = 1024 * 1024;

/// Reads `[offset, offset+length)` from the source -- from its decrypted view
/// with `decrypted` (a wholly encrypted BitLocker image or disk: a raw
/// search's hit found there). Runs on a blocking
/// thread — `DataSource::read_at` is a blocking syscall and this command is
/// called frequently while the hex viewer scrolls, so it must never stall
/// the async runtime's worker pool.
#[tauri::command]
pub async fn read_window(
    state: State<'_, AppState>,
    source_id: SourceId,
    offset: u64,
    length: u32,
    decrypted: Option<bool>,
) -> Result<Vec<u8>, String> {
    let length = length.min(MAX_WINDOW_BYTES);
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = if decrypted == Some(true) {
            owned_state.volume_source(source_id)
        } else {
            owned_state.get_source(source_id)
        }
        .map_err(|e| e.to_string())?;
        source
            .read_range(offset..offset.saturating_add(length as u64))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
