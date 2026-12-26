use forensics_core::case::hosts;
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostDto {
    pub id: i64,
    pub name: String,
}

impl From<hosts::HostRow> for HostDto {
    fn from(h: hosts::HostRow) -> Self {
        Self {
            id: h.id,
            name: h.name,
        }
    }
}

/// What the host picker sends over IPC (`ui/src/components/layout/
/// HostPicker.tsx`, a later step) — either an existing host's id, or a
/// name for a new one. Shared by `source_commands.rs::open_file` and
/// `case_commands.rs::record_device_subtree`, the two places a source
/// gets added and a host needs resolving.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum HostChoiceDto {
    // `rename_all` on the enum only camelCases the tag ("existing"/"new"),
    // not a struct variant's own fields -- needs its own rename too, or
    // this field silently expects snake_case `host_id` from the JS side.
    Existing {
        #[serde(rename = "hostId")]
        host_id: i64,
    },
    New {
        name: String,
    },
}

impl HostChoiceDto {
    pub fn as_host_choice(&self) -> hosts::HostChoice<'_> {
        match self {
            HostChoiceDto::Existing { host_id } => hosts::HostChoice::Existing(*host_id),
            HostChoiceDto::New { name } => hosts::HostChoice::New(name),
        }
    }
}

/// Every non-deleted host in the case (§6.4), for the host picker shown
/// when adding a source.
#[tauri::command(async)]
pub fn list_hosts(state: State<'_, AppState>) -> Result<Vec<HostDto>, String> {
    state
        .with_case(|case| hosts::list_hosts(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(HostDto::from).collect())
}

/// Merges `from_id` into `into_id` — every source on `from_id` moves to
/// `into_id`, then `from_id` is soft-deleted. See `hosts::merge_hosts`'s
/// doc comment for why this is safe to run as two plain writes rather than
/// its own transaction.
#[tauri::command]
pub fn merge_hosts(state: State<'_, AppState>, into_id: i64, from_id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|case| hosts::merge_hosts(case.connection(), into_id, from_id))
        .map_err(|e| e.to_string())?;
    if into_id != from_id {
        crate::journal::hosts_merged(&state, from_id, into_id);
    }
    Ok(())
}

/// Renames `host_id` (§6.4 — an auto-generated or user-typed name isn't
/// final). See `hosts::rename_host`'s doc comment.
#[tauri::command]
pub fn rename_host(state: State<'_, AppState>, host_id: i64, name: String) -> Result<(), String> {
    let previous = state
        .with_case(|case| hosts::list_hosts(case.connection()))
        .ok()
        .and_then(Result::ok)
        .and_then(|all| all.into_iter().find(|h| h.id == host_id).map(|h| h.name));
    state
        .with_case_retrying(|case| hosts::rename_host(case.connection(), host_id, &name))
        .map_err(|e| e.to_string())?;
    crate::journal::host_renamed(&state, host_id, previous.as_deref(), &name);
    Ok(())
}

/// Deletes `host_id` and every source attached to it (soft deletion, see
/// `hosts::delete_host`). The frontend confirms first, naming the sources
/// that go with it, and closes whatever of them is open.
#[tauri::command]
pub fn delete_host(state: State<'_, AppState>, host_id: i64) -> Result<(), String> {
    let sources_deleted = state
        .with_case_retrying(|case| hosts::delete_host(case.connection(), host_id))
        .map_err(|e| e.to_string())?;
    crate::journal::host_deleted(&state, host_id, sources_deleted);
    Ok(())
}

/// Creates an empty host (§6.4) ahead of adding any source to it — until
/// now `hosts::create_host` only ever ran as a side effect of resolving a
/// source's host (`record_source_in_case`, `add_folder`,
/// `record_device_subtree`), with no way to create one on its own from
/// `ManageHostsModal`.
#[tauri::command]
pub fn create_host(state: State<'_, AppState>, name: String) -> Result<HostDto, String> {
    let id = state
        .with_case_retrying(|case| hosts::create_host(case.connection(), &name))
        .map_err(|e| e.to_string())?;
    crate::journal::host_created(&state, id, &name);
    Ok(HostDto { id, name })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_the_exact_camel_case_shape_the_frontend_sends() {
        let existing: HostChoiceDto =
            serde_json::from_str(r#"{"kind":"existing","hostId":7}"#).unwrap();
        assert!(matches!(existing, HostChoiceDto::Existing { host_id: 7 }));

        let new: HostChoiceDto = serde_json::from_str(r#"{"kind":"new","name":"disk0"}"#).unwrap();
        assert!(matches!(new, HostChoiceDto::New { name } if name == "disk0"));
    }
}
