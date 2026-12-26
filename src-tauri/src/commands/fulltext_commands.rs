//! The case's full-text index (9.3): what "Indexer le contenu" wrote
//! (`forensics_core::case::fulltext`) -- how much, and its documents as rows
//! of the lists (the advanced search's items).

use forensics_core::case::fulltext::{self, Kind};
use serde::Serialize;
use tauri::State;

use crate::commands::item_tag_commands::{excerpt, TaggedItemDto};
use crate::state::AppState;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexCountsDto {
    pub files: u64,
    pub mail: u64,
    pub artifacts: u64,
    pub messengers: u64,
    /// Rows of the file systems' journals in the case
    /// (`artifacts::JOURNAL_KINDS`), and whether they are among `artifacts`.
    pub journal_rows: u64,
    pub journals: bool,
}

/// A document of the index (or an advanced search's item) as a row of the
/// lists that show tagged items.
pub(crate) fn found_item(f: fulltext::Found) -> TaggedItemDto {
    TaggedItemDto {
        origin: match f.hit.kind {
            Kind::File => "file",
            Kind::Mail => "mail",
            Kind::Artifact => "artifact",
            Kind::Messenger => "messenger",
        },
        id: f.id,
        source_id: f.hit.source_id,
        source_display_name: f.source_display_name,
        name: match f.hit.kind {
            Kind::Messenger => excerpt(&f.name),
            _ => f.name,
        },
        detail: f.detail,
        size_bytes: f.size_bytes,
        when: f.when,
        address: f.address,
        artifact_kind: f.artifact_kind,
        folder_id: f.folder_id,
        tags: Vec::new(),
        note_count: 0,
        search_id: None,
        term_id: None,
    }
}

/// What the index holds, by kind.
#[tauri::command(async)]
pub fn get_content_index_counts(state: State<'_, AppState>) -> Result<IndexCountsDto, String> {
    state
        .with_case(|case| {
            let conn = case.connection();
            let c = fulltext::counts(conn, None)?;
            let (journal_rows, journals) = fulltext::journals(conn)?;
            Ok::<_, forensics_core::case::CaseError>(IndexCountsDto {
                files: c.files,
                mail: c.mail,
                artifacts: c.artifacts,
                messengers: c.messengers,
                journal_rows,
                journals,
            })
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}
