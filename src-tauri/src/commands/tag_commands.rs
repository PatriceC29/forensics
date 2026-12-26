//! Tags and notes on case sources (§6.1, §6.5). Same shape as
//! `host_commands.rs`: camelCase DTOs with `From<core-row>` impls, reads
//! via the double-`map_err` `with_case`, writes via `with_case_retrying`.
//! Every command takes `source_row_id: i64` (a case-DB row id) directly,
//! like `delete_source` — the tree can tag a source that isn't open.

use forensics_core::case::tags;
use serde::Serialize;
use tauri::State;

use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagDto {
    pub id: i64,
    pub name: String,
    pub color: Option<String>,
}

impl From<tags::TagRow> for TagDto {
    fn from(t: tags::TagRow) -> Self {
        Self {
            id: t.id,
            name: t.name,
            color: t.color,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteDto {
    pub id: i64,
    pub body: String,
    pub created_on: String,
}

impl From<tags::NoteRow> for NoteDto {
    fn from(n: tags::NoteRow) -> Self {
        Self {
            id: n.id,
            body: n.body,
            created_on: n.created_on,
        }
    }
}

/// Every tag currently on one source, for the tree's per-row chips — sent
/// as a flat list so the frontend can build its own `sourceId -> tags` map
/// in one pass.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceTagsDto {
    pub source_id: i64,
    pub tags: Vec<TagDto>,
}

#[tauri::command(async)]
pub fn list_tags(state: State<'_, AppState>) -> Result<Vec<TagDto>, String> {
    state
        .with_case(|case| tags::list_tags(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(TagDto::from).collect())
}

/// Every `(source, tags)` pairing in effect, grouped — one round trip that
/// feeds the whole tree's chips.
#[tauri::command(async)]
pub fn list_all_source_tags(state: State<'_, AppState>) -> Result<Vec<SourceTagsDto>, String> {
    let pairs = state
        .with_case(|case| tags::all_source_tags(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

    // `all_source_tags` is ordered by `source_id`, so a running group is enough.
    let mut grouped: Vec<SourceTagsDto> = Vec::new();
    for (source_id, tag) in pairs {
        match grouped.last_mut() {
            Some(last) if last.source_id == source_id => last.tags.push(tag.into()),
            _ => grouped.push(SourceTagsDto {
                source_id,
                tags: vec![tag.into()],
            }),
        }
    }
    Ok(grouped)
}

#[tauri::command]
pub fn create_tag(
    state: State<'_, AppState>,
    name: String,
    color: Option<String>,
) -> Result<TagDto, String> {
    let id = state
        .with_case_retrying(|case| tags::resolve_tag(case.connection(), &name, color.as_deref()))
        .map_err(|e| e.to_string())?;
    crate::journal::tag_created(&state, &name);
    Ok(TagDto { id, name, color })
}

#[tauri::command]
pub fn rename_tag(state: State<'_, AppState>, tag_id: i64, name: String) -> Result<(), String> {
    state
        .with_case_retrying(|case| tags::rename_tag(case.connection(), tag_id, &name))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_tag_color(
    state: State<'_, AppState>,
    tag_id: i64,
    color: Option<String>,
) -> Result<(), String> {
    state
        .with_case_retrying(|case| tags::set_tag_color(case.connection(), tag_id, color.as_deref()))
        .map_err(|e| e.to_string())
}

/// With every mark of it: more than a trivial write.
#[tauri::command(async)]
pub fn delete_tag(state: State<'_, AppState>, tag_id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|case| tags::soft_delete_tag(case.connection(), tag_id))
        .map_err(|e| e.to_string())?;
    crate::journal::tag_deleted(&state, tag_id);
    Ok(())
}

#[tauri::command]
pub fn tag_source(
    state: State<'_, AppState>,
    source_row_id: i64,
    tag_id: i64,
) -> Result<(), String> {
    state
        .with_case_retrying(|case| tags::tag_source(case.connection(), source_row_id, tag_id))
        .map_err(|e| e.to_string())?;
    crate::journal::source_tagged(&state, source_row_id, tag_id);
    Ok(())
}

#[tauri::command]
pub fn untag_source(
    state: State<'_, AppState>,
    source_row_id: i64,
    tag_id: i64,
) -> Result<(), String> {
    state
        .with_case_retrying(|case| tags::untag_source(case.connection(), source_row_id, tag_id))
        .map_err(|e| e.to_string())?;
    crate::journal::source_untagged(&state, source_row_id, tag_id);
    Ok(())
}

#[tauri::command(async)]
pub fn list_source_notes(
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<Vec<NoteDto>, String> {
    state
        .with_case(|case| tags::list_source_notes(case.connection(), source_row_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(NoteDto::from).collect())
}

#[tauri::command]
pub fn add_source_note(
    state: State<'_, AppState>,
    source_row_id: i64,
    body: String,
) -> Result<NoteDto, String> {
    let note = state
        .with_case_retrying(|case| tags::add_note(case.connection(), source_row_id, &body))
        .map_err(|e| e.to_string())?;
    crate::journal::source_note_added(&state, source_row_id, note.id);
    Ok(note.into())
}

#[tauri::command]
pub fn delete_source_note(state: State<'_, AppState>, note_id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|case| tags::soft_delete_note(case.connection(), note_id))
        .map_err(|e| e.to_string())?;
    crate::journal::source_note_removed(&state, note_id);
    Ok(())
}
