//! Tags on the rows a treatment derives -- a Windows artefact, a mail
//! message -- and the one list of everything a tag marks, wherever it comes
//! from (`forensics_core::case::item_tags`). Same shape as
//! `file_tag_commands.rs`.

use std::collections::BTreeMap;

use forensics_core::case::artifact_query;
use forensics_core::case::file_refs;
use forensics_core::case::item_tags::{self, SearchHitKind};
use forensics_core::case::mail_query;
use forensics_core::case::{raw_search, text_search};
use serde::Serialize;
use tauri::State;

use super::fulltext_commands::found_item;
use super::mail_commands::{MailRowDto, ScopeDto};
use super::search_commands::RawHitDto;
use super::tag_commands::TagDto;
use super::windows_artifact_commands::ArtifactRowDto;
use crate::state::AppState;

fn dtos(tags: Vec<forensics_core::case::tags::TagRow>) -> Vec<TagDto> {
    tags.into_iter().map(TagDto::from).collect()
}

/// The tags on each artefact row of `ids` (a row with none is absent).
#[tauri::command(async)]
pub fn list_artifact_tags(
    state: State<'_, AppState>,
    ids: Vec<i64>,
) -> Result<BTreeMap<i64, Vec<TagDto>>, String> {
    state
        .with_case(|case| item_tags::artifact_tags_of(case.connection(), &ids))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|m| m.into_iter().map(|(k, v)| (k, dtos(v))).collect())
}

#[tauri::command(async)]
pub fn list_mail_message_tags(
    state: State<'_, AppState>,
    ids: Vec<i64>,
) -> Result<BTreeMap<i64, Vec<TagDto>>, String> {
    state
        .with_case(|case| item_tags::message_tags_of(case.connection(), &ids))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|m| m.into_iter().map(|(k, v)| (k, dtos(v))).collect())
}

/// The tags on each messenger message of `ids` (one with none is absent).
#[tauri::command(async)]
pub fn list_messenger_message_tags(
    state: State<'_, AppState>,
    ids: Vec<i64>,
) -> Result<BTreeMap<i64, Vec<TagDto>>, String> {
    state
        .with_case(|case| item_tags::messenger_tags_of(case.connection(), &ids))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|m| m.into_iter().map(|(k, v)| (k, dtos(v))).collect())
}

/// One thing a tag marks, whatever it is: a file of a volume, a Windows
/// artefact row, a mail message, a search result. `origin` says which (the
/// "Origine" column); the other fields are the ones that kind has.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaggedItemDto {
    /// `file`, `artifact`, `mail`, `messenger` (an instant message), `rawHit`
    /// (a raw search's hit) or `textHit` (an advanced search's item).
    pub origin: &'static str,
    /// The file's `file_ref` id, the artefact row's id, the message's id, the
    /// search result's id.
    pub id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    /// What the row is called: the file's path (its last part is shown), the
    /// artefact's title, the message's subject.
    pub name: String,
    /// Where it is: the file's path, the artefact's origin file, the
    /// message's account and folder.
    pub detail: String,
    pub size_bytes: Option<i64>,
    /// The artefact's or the message's own date.
    pub when: Option<String>,
    /// A file's entry address.
    pub address: Option<String>,
    /// An artefact's catalogue id (`prefetch`...).
    pub artifact_kind: Option<String>,
    /// A mail message's folder, a messenger message's conversation.
    pub folder_id: Option<i64>,
    pub tags: Vec<TagDto>,
    pub note_count: i64,
    /// A search result's search, and an advanced search's term.
    pub search_id: Option<i64>,
    pub term_id: Option<i64>,
}

/// Everything marked `tag_id`, across the case: files first, then Windows
/// artefacts, then mail messages.
#[tauri::command(async)]
pub fn list_tagged_items(
    state: State<'_, AppState>,
    tag_id: i64,
) -> Result<Vec<TaggedItemDto>, String> {
    state
        .with_case(
            |case| -> Result<Vec<TaggedItemDto>, forensics_core::case::CaseError> {
                let conn = case.connection();
                let mut out = Vec::new();
                for f in file_refs::list_files_by_tag(conn, tag_id)? {
                    out.push(TaggedItemDto {
                        origin: "file",
                        id: f.file_id,
                        source_id: f.source_id,
                        source_display_name: f.source_display_name,
                        name: f.path.clone(),
                        detail: f.path,
                        size_bytes: f.size_bytes,
                        when: None,
                        address: f.address,
                        artifact_kind: None,
                        folder_id: None,
                        tags: dtos(f.tags),
                        note_count: f.note_count,
                        search_id: None,
                        term_id: None,
                    });
                }
                for a in item_tags::list_artifacts_by_tag(conn, tag_id)? {
                    out.push(TaggedItemDto {
                        origin: "artifact",
                        id: a.id,
                        source_id: a.source_id,
                        source_display_name: a.source_display_name,
                        name: a.title.unwrap_or_else(|| a.kind.clone()),
                        detail: a.origin_path.unwrap_or_default(),
                        size_bytes: None,
                        when: a.occurred,
                        address: None,
                        artifact_kind: Some(a.kind),
                        folder_id: None,
                        tags: dtos(a.tags),
                        note_count: 0,
                        search_id: None,
                        term_id: None,
                    });
                }
                for m in item_tags::list_messages_by_tag(conn, tag_id)? {
                    out.push(TaggedItemDto {
                        origin: "mail",
                        id: m.id,
                        source_id: m.source_id,
                        source_display_name: m.source_display_name,
                        name: m.subject,
                        detail: format!("{} › {}", m.account, m.folder_path),
                        size_bytes: None,
                        when: m.date,
                        address: None,
                        artifact_kind: None,
                        folder_id: Some(m.folder_id),
                        tags: dtos(m.tags),
                        note_count: 0,
                        search_id: None,
                        term_id: None,
                    });
                }
                for m in item_tags::list_messenger_messages_by_tag(conn, tag_id)? {
                    let words = m.text.as_deref().map(excerpt).unwrap_or_default();
                    out.push(TaggedItemDto {
                        origin: "messenger",
                        id: m.id,
                        source_id: m.source_id,
                        source_display_name: m.source_display_name,
                        // Its words, else what it is (`image`...).
                        name: if words.is_empty() { m.kind } else { words },
                        detail: match m.sender {
                            Some(sender) => format!("{} › {} — {sender}", m.app, m.chat_name),
                            None => format!("{} › {}", m.app, m.chat_name),
                        },
                        size_bytes: None,
                        when: m.sent,
                        address: None,
                        artifact_kind: None,
                        folder_id: Some(m.chat_id),
                        tags: dtos(m.tags),
                        note_count: 0,
                        search_id: None,
                        term_id: None,
                    });
                }
                let (raw, text) = item_tags::search_hits_by_tag(conn, tag_id)?;
                let queries: BTreeMap<i64, String> = raw_search::list(conn)?
                    .into_iter()
                    .map(|s| (s.id, s.query))
                    .collect();
                let mut raw_tags = item_tags::search_hit_tags_of(conn, SearchHitKind::Raw, &raw)?;
                for h in raw_search::hits_by_ids(conn, &raw)? {
                    let tags = raw_tags.remove(&h.id).unwrap_or_default();
                    let query = queries.get(&h.search_id).cloned().unwrap_or_default();
                    let hit = RawHitDto::from(h);
                    out.push(TaggedItemDto {
                        origin: "rawHit",
                        id: hit.id,
                        source_id: hit.source_row_id,
                        source_display_name: hit.source_name,
                        name: format!("{}{}{}", hit.before, hit.matched, hit.after),
                        detail: match hit.file_path {
                            Some(path) => format!("« {query} » — {path}"),
                            None => format!("« {query} »"),
                        },
                        size_bytes: None,
                        when: None,
                        address: None,
                        artifact_kind: None,
                        folder_id: None,
                        tags: dtos(tags),
                        note_count: 0,
                        search_id: Some(hit.search_id),
                        term_id: None,
                    });
                }
                let mut text_tags =
                    item_tags::search_hit_tags_of(conn, SearchHitKind::Text, &text)?;
                for h in text_search::hits_by_ids(conn, &text)? {
                    let tags = text_tags.remove(&h.found.hit.doc_id).unwrap_or_default();
                    let id = h.found.hit.doc_id;
                    let item = found_item(h.found);
                    out.push(TaggedItemDto {
                        origin: "textHit",
                        id,
                        detail: format!("« {} » — {}", h.term, item.detail),
                        tags: dtos(tags),
                        search_id: Some(h.search_id),
                        term_id: Some(h.term_id),
                        ..item
                    });
                }
                Ok(out)
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// A message's words on one line, cut at 160 characters.
pub(crate) fn excerpt(text: &str) -> String {
    let one: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match one.char_indices().nth(160) {
        Some((cut, _)) => format!("{}…", &one[..cut]),
        None => one,
    }
}

/// Where messenger message `id` sits: its conversation and how many messages
/// of it come before it (the order the conversation lists them in), what the
/// conversation opens on it by.
#[tauri::command(async)]
pub fn find_messenger_message_position(
    state: State<'_, AppState>,
    id: i64,
) -> Result<Option<(i64, i64)>, String> {
    state
        .with_case(|case| forensics_core::case::messenger::message_position(case.connection(), id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Where artefact row `id` sits in its table as first shown (no filter, no
/// search, no sort): what the Artefacts tab opens the right page by.
#[tauri::command(async)]
pub fn find_windows_artifact_position(
    state: State<'_, AppState>,
    kind: String,
    id: i64,
) -> Result<Option<u64>, String> {
    state
        .with_case(|case| artifact_query::plain_position(case.connection(), &kind, id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Where message `id` sits in the list of `scope` as first shown (a plain
/// list: no discussions, no filter, no sort) -- counted in the case, the list
/// itself never built.
#[tauri::command(async)]
pub fn find_mail_message_position(
    state: State<'_, AppState>,
    scope: ScopeDto,
    id: i64,
) -> Result<Option<u64>, String> {
    let scope = scope.scope();
    state
        .with_case(|case| mail_query::position(case.connection(), scope, id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Artefact row `id` as the Windows table shows it (with its tags), for the
/// bottom of the tags view when a Windows artefact is picked there.
#[tauri::command(async)]
pub fn get_windows_artifact_row(
    state: State<'_, AppState>,
    id: i64,
) -> Result<Option<ArtifactRowDto>, String> {
    state
        .with_case(
            |case| -> Result<Option<ArtifactRowDto>, forensics_core::case::CaseError> {
                let conn = case.connection();
                let Some(row) = artifact_query::rows_by_ids(conn, &[id])?.into_iter().next() else {
                    return Ok(None);
                };
                let mut dto = ArtifactRowDto::from(row);
                dto.tags = dtos(
                    item_tags::artifact_tags_of(conn, &[id])?
                        .remove(&id)
                        .unwrap_or_default(),
                );
                Ok(Some(dto))
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Mail message `id` as the message list shows it (with its tags), for the
/// bottom of the tags view when a message is picked there.
#[tauri::command(async)]
pub fn get_mail_message_row(
    state: State<'_, AppState>,
    id: i64,
) -> Result<Option<MailRowDto>, String> {
    state
        .with_case(
            |case| -> Result<Option<MailRowDto>, forensics_core::case::CaseError> {
                let conn = case.connection();
                let Some(row) = mail_query::row(conn, id)? else {
                    return Ok(None);
                };
                let mut dto = MailRowDto::from(row);
                dto.tags = dtos(
                    item_tags::message_tags_of(conn, &[id])?
                        .remove(&id)
                        .unwrap_or_default(),
                );
                Ok(Some(dto))
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Rows a bulk tagging takes at most (a filter that keeps more is narrowed
/// first: one mark per row is written, in one transaction).
const BULK_MAX: usize = 100_000;

macro_rules! bulk_command {
    ($name:ident, $core:path, $item:literal, $journal:ident) => {
        #[tauri::command(async)]
        pub fn $name(state: State<'_, AppState>, ids: Vec<i64>, tag_id: i64) -> Result<(), String> {
            few_enough(ids.len())?;
            state
                .with_case_retrying(|case| $core(case.connection(), &ids, tag_id))
                .map_err(|e| e.to_string())?;
            crate::journal::$journal(&state, $item, ids.len(), tag_id);
            Ok(())
        }
    };
}

pub(super) fn few_enough(n: usize) -> Result<(), String> {
    if n > BULK_MAX {
        return Err(format!(
            "{n} lignes : plus de {BULK_MAX}, affinez le filtre"
        ));
    }
    Ok(())
}

bulk_command!(
    tag_artifacts,
    item_tags::tag_artifacts,
    "artifact",
    items_tagged
);
bulk_command!(
    untag_artifacts,
    item_tags::untag_artifacts,
    "artifact",
    items_untagged
);
bulk_command!(
    tag_mail_messages,
    item_tags::tag_messages,
    "mail",
    items_tagged
);
bulk_command!(
    untag_mail_messages,
    item_tags::untag_messages,
    "mail",
    items_untagged
);
bulk_command!(
    tag_messenger_messages,
    item_tags::tag_messenger_messages,
    "messenger",
    items_tagged
);
bulk_command!(
    untag_messenger_messages,
    item_tags::untag_messenger_messages,
    "messenger",
    items_untagged
);

/// The ids of every row of artefact `kind` that `query` keeps (its tag filter,
/// column filters, search): what "tag all of them" works on.
#[tauri::command(async)]
pub fn list_matching_artifact_ids(
    state: State<'_, AppState>,
    kind: String,
    query: serde_json::Value,
) -> Result<Vec<i64>, String> {
    let all = |_: &_, ids: &[i64]| Ok(ids.to_vec());
    let ids = super::windows_artifact_commands::with_matching_ids(&state, &kind, &query, all)?;
    few_enough(ids.len())?;
    Ok(ids)
}

/// The ids of every message of `scope` that `query` keeps -- discussions
/// unfolded: all the messages that match, not only the first of each.
#[tauri::command(async)]
pub fn list_matching_mail_ids(
    state: State<'_, AppState>,
    scope: ScopeDto,
    query: serde_json::Value,
) -> Result<Vec<i64>, String> {
    let mut query = query;
    if let Some(o) = query.as_object_mut() {
        o.insert("threaded".into(), false.into());
    }
    let parsed: mail_query::MailQuery =
        serde_json::from_value(query.clone()).map_err(|e| e.to_string())?;
    let all = |_: &_, list: &mail_query::Listing, _| Ok(list.ids.clone());
    let ids = super::mail_commands::with_listing(&state, scope.scope(), &parsed, &query, all)?;
    few_enough(ids.len())?;
    Ok(ids)
}

fn search_kind(kind: &str) -> Result<SearchHitKind, String> {
    SearchHitKind::parse(kind).ok_or_else(|| format!("sorte de résultat inconnue : {kind}"))
}

/// Applies `tag_id` to search results `ids` (`kind`: `raw` or `text`).
#[tauri::command(async)]
pub fn tag_search_hits(
    state: State<'_, AppState>,
    kind: String,
    ids: Vec<i64>,
    tag_id: i64,
) -> Result<(), String> {
    let k = search_kind(&kind)?;
    few_enough(ids.len())?;
    state
        .with_case_retrying(|case| item_tags::tag_search_hits(case.connection(), k, &ids, tag_id))
        .map_err(|e| e.to_string())?;
    crate::journal::items_tagged(&state, &format!("{kind}_search_hit"), ids.len(), tag_id);
    Ok(())
}

#[tauri::command(async)]
pub fn untag_search_hits(
    state: State<'_, AppState>,
    kind: String,
    ids: Vec<i64>,
    tag_id: i64,
) -> Result<(), String> {
    let k = search_kind(&kind)?;
    few_enough(ids.len())?;
    state
        .with_case_retrying(|case| item_tags::untag_search_hits(case.connection(), k, &ids, tag_id))
        .map_err(|e| e.to_string())?;
    crate::journal::items_untagged(&state, &format!("{kind}_search_hit"), ids.len(), tag_id);
    Ok(())
}

/// The tags on each search result of `ids` (one with none is absent).
#[tauri::command(async)]
pub fn list_search_hit_tags(
    state: State<'_, AppState>,
    kind: String,
    ids: Vec<i64>,
) -> Result<BTreeMap<i64, Vec<TagDto>>, String> {
    let k = search_kind(&kind)?;
    state
        .with_case(|case| item_tags::search_hit_tags_of(case.connection(), k, &ids))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|m| m.into_iter().map(|(k, v)| (k, dtos(v))).collect())
}

/// Where search result `hit_id` sits in its list (a raw search's hits,
/// `parent_id` the search; an advanced search's term's items, `parent_id` the
/// term): what the Recherche tab opens the right page by.
#[tauri::command(async)]
pub fn find_search_hit_position(
    state: State<'_, AppState>,
    kind: String,
    parent_id: i64,
    hit_id: i64,
) -> Result<Option<u64>, String> {
    let k = search_kind(&kind)?;
    state
        .with_case(|case| match k {
            SearchHitKind::Raw => raw_search::position_of(case.connection(), parent_id, hit_id),
            SearchHitKind::Text => text_search::position_of(case.connection(), parent_id, hit_id),
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}
