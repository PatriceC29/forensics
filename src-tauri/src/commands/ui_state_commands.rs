//! Left-panel navigation restored on the next case reopen (see
//! `forensics_core::case::ui_state`'s own doc comment for why this is a
//! separate table from `case_field`). Same shape as `tag_commands.rs`:
//! reads via `with_case`, writes via `with_case_retrying`. The frontend
//! owns the value's shape as an opaque JSON string -- these two commands
//! never look inside it.

use forensics_core::case::ui_state;
use tauri::State;

use crate::state::AppState;

#[tauri::command(async)]
pub fn get_sources_tree_state(state: State<'_, AppState>) -> Result<Option<String>, String> {
    state
        .with_case(|case| ui_state::get_sources_tree_state(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_sources_tree_state(state: State<'_, AppState>, value: String) -> Result<(), String> {
    state
        .with_case_retrying(|case| ui_state::set_sources_tree_state(case.connection(), &value))
        .map_err(|e| e.to_string())
}
