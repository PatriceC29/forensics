//! Tags and notes on individual files/directories inside a mounted volume
//! (§6.1/§6.5 extended to §9's file level — see `forensics_core::case::file_refs`
//! doc comment). Same shape as `tag_commands.rs`: camelCase DTOs, reads via
//! the double-`map_err` `with_case`, writes via `with_case_retrying`. Reuses
//! `tag_commands`'s own `TagDto`/`NoteDto` — a tag or a note looks the same
//! whether it hangs off a source or a file.

use std::collections::BTreeMap;

use forensics_core::case::file_refs;
use serde::{Deserialize, Serialize};
use tauri::State;

use super::tag_commands::{NoteDto, TagDto};
use crate::state::AppState;

/// The entry being tagged/noted from the `FilesystemBrowser` -- its listed
/// attributes, with `path`/`name` already those of the file it designates
/// (a `.` row names the directory itself).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntryArg {
    pub address: String,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub deleted: bool,
    pub virtual_file: bool,
    pub node_id: i64,
    pub logical_size: i64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
}

/// Resolves (creating on first use) the file-table row for `entry` within
/// `source_row_id` -- by its entry address, so the very row the volume's
/// inventory writes (or already wrote) for it.
#[tauri::command]
pub fn resolve_file_ref(
    state: State<'_, AppState>,
    source_row_id: i64,
    entry: FileEntryArg,
) -> Result<i64, String> {
    let file = file_refs::NewFile {
        address: entry.address,
        name: entry.name,
        path: entry.path,
        is_dir: entry.is_dir,
        is_deleted: entry.deleted,
        is_virtual: entry.virtual_file,
        fs_node_id: Some(entry.node_id),
        size_bytes: Some(entry.logical_size),
        created: entry.created,
        modified: entry.modified,
        accessed: entry.accessed,
        // Unknown here: the inventory's own value stays.
        attributes: None,
        time_basis: None,
    };
    state
        .with_case_retrying(|case| {
            file_refs::resolve_file_ref(case.connection(), source_row_id, &file)
        })
        .map_err(|e| e.to_string())
}

/// Applies `tag_id` to every file of `ids`: one write and one line of the
/// journal, however many there are.
#[tauri::command(async)]
pub fn tag_files(state: State<'_, AppState>, ids: Vec<i64>, tag_id: i64) -> Result<(), String> {
    super::item_tag_commands::few_enough(ids.len())?;
    state
        .with_case_retrying(|case| file_refs::tag_files(case.connection(), &ids, tag_id))
        .map_err(|e| e.to_string())?;
    match ids[..] {
        [id] => crate::journal::file_tagged(&state, id, tag_id),
        _ => crate::journal::items_tagged(&state, "file", ids.len(), tag_id),
    }
    Ok(())
}

#[tauri::command(async)]
pub fn untag_files(state: State<'_, AppState>, ids: Vec<i64>, tag_id: i64) -> Result<(), String> {
    super::item_tag_commands::few_enough(ids.len())?;
    state
        .with_case_retrying(|case| file_refs::untag_files(case.connection(), &ids, tag_id))
        .map_err(|e| e.to_string())?;
    match ids[..] {
        [id] => crate::journal::file_untagged(&state, id, tag_id),
        _ => crate::journal::items_untagged(&state, "file", ids.len(), tag_id),
    }
    Ok(())
}

/// The tags on each file of `ids`.
#[tauri::command(async)]
pub fn list_file_tags(
    state: State<'_, AppState>,
    ids: Vec<i64>,
) -> Result<BTreeMap<i64, Vec<TagDto>>, String> {
    state
        .with_case(|case| {
            ids.iter()
                .map(|id| {
                    let tags = file_refs::list_file_tags(case.connection(), *id)?;
                    Ok((*id, tags.into_iter().map(TagDto::from).collect()))
                })
                .collect::<Result<_, forensics_core::case::CaseError>>()
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
pub fn list_file_notes(state: State<'_, AppState>, file_id: i64) -> Result<Vec<NoteDto>, String> {
    state
        .with_case(|case| file_refs::list_file_notes(case.connection(), file_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(NoteDto::from).collect())
}

#[tauri::command]
pub fn add_file_note(
    state: State<'_, AppState>,
    file_id: i64,
    body: String,
) -> Result<NoteDto, String> {
    let note = state
        .with_case_retrying(|case| file_refs::add_file_note(case.connection(), file_id, &body))
        .map_err(|e| e.to_string())?;
    crate::journal::file_note_added(&state, file_id, note.id);
    Ok(note.into())
}

#[tauri::command]
pub fn delete_file_note(state: State<'_, AppState>, note_id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|case| file_refs::soft_delete_file_note(case.connection(), note_id))
        .map_err(|e| e.to_string())?;
    crate::journal::file_note_removed(&state, note_id);
    Ok(())
}

/// One file tagged with a given tag, wherever it lives in the case — the
/// Artefacts "Tags" view isn't scoped to whatever volume happens to be
/// open right now. Carries its full tag list and note count (not just the
/// one tag filtered on) so its table can show "Tags"/"Notes" columns
/// exactly like `FilesystemBrowser`'s own.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaggedFileDto {
    pub file_id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub path: String,
    pub address: Option<String>,
    pub size_bytes: Option<i64>,
    pub tags: Vec<TagDto>,
    pub note_count: i64,
}

impl From<file_refs::TaggedFileRow> for TaggedFileDto {
    fn from(f: file_refs::TaggedFileRow) -> Self {
        Self {
            file_id: f.file_id,
            source_id: f.source_id,
            source_display_name: f.source_display_name,
            path: f.path,
            address: f.address,
            size_bytes: f.size_bytes,
            tags: f.tags.into_iter().map(TagDto::from).collect(),
            note_count: f.note_count,
        }
    }
}

#[tauri::command(async)]
pub fn list_files_by_tag(
    state: State<'_, AppState>,
    tag_id: i64,
) -> Result<Vec<TaggedFileDto>, String> {
    state
        .with_case(|case| file_refs::list_files_by_tag(case.connection(), tag_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(TaggedFileDto::from).collect())
}

/// One file with at least one note, plus how many it has and its full tag
/// list -- same reasoning as `TaggedFileDto`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotedFileDto {
    pub file_id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub path: String,
    pub address: Option<String>,
    pub size_bytes: Option<i64>,
    pub tags: Vec<TagDto>,
    pub note_count: i64,
}

impl From<file_refs::NotedFileRow> for NotedFileDto {
    fn from(f: file_refs::NotedFileRow) -> Self {
        Self {
            file_id: f.file_id,
            source_id: f.source_id,
            source_display_name: f.source_display_name,
            path: f.path,
            address: f.address,
            size_bytes: f.size_bytes,
            tags: f.tags.into_iter().map(TagDto::from).collect(),
            note_count: f.note_count,
        }
    }
}

#[tauri::command(async)]
pub fn list_noted_files(state: State<'_, AppState>) -> Result<Vec<NotedFileDto>, String> {
    state
        .with_case(|case| file_refs::list_noted_files(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(NotedFileDto::from).collect())
}

/// A file/directory's own marks (tags + note count), keyed by path within
/// one source — `FilesystemBrowser`'s "Tags"/note-presence columns fetch
/// this once per directory listing shown rather than once per row.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMarkDto {
    pub address: Option<String>,
    pub path: Option<String>,
    pub tags: Vec<TagDto>,
    pub note_count: i64,
}

impl From<file_refs::FileMarkRow> for FileMarkDto {
    fn from(f: file_refs::FileMarkRow) -> Self {
        Self {
            address: f.address,
            path: f.path,
            tags: f.tags.into_iter().map(TagDto::from).collect(),
            note_count: f.note_count,
        }
    }
}

#[tauri::command(async)]
pub fn list_file_marks(
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<Vec<FileMarkDto>, String> {
    state
        .with_case(|case| file_refs::list_file_marks(case.connection(), source_row_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(FileMarkDto::from).collect())
}
