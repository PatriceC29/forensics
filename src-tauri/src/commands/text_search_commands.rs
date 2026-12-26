//! What advanced searches ("Recherche avancée") found, read from the case
//! (`case::text_search`): the searches and their terms, a term's items a
//! page at a time -- shaped like tagged items, so opening one lands on its
//! row as from the tag view --, an item's matches.

use std::cell::Cell;

use forensics_core::case::item_tags::{self, SearchHitKind};
use forensics_core::case::parts::{Connection, Parts};
use forensics_core::case::{artifact_query, fulltext, text_search, CaseError};
use serde::Serialize;
use tauri::State;

use crate::commands::fulltext_commands::found_item;
use crate::commands::item_tag_commands::TaggedItemDto;
use crate::commands::search_commands::{in_order, page_of, search_key};
use crate::commands::tag_commands::TagDto;
use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchTermDto {
    pub id: i64,
    pub term: String,
    pub items: i64,
    pub matches: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchDto {
    pub id: i64,
    pub terms: Vec<TextSearchTermDto>,
    pub kinds: Vec<String>,
    pub sources: String,
    pub used_index: bool,
    pub state: String,
    pub note: Option<String>,
    pub created_on: String,
}

impl From<text_search::TextSearchRow> for TextSearchDto {
    fn from(r: text_search::TextSearchRow) -> Self {
        Self {
            id: r.id,
            terms: r
                .terms
                .into_iter()
                .map(|t| TextSearchTermDto {
                    id: t.id,
                    term: t.term,
                    items: t.items,
                    matches: t.matches,
                })
                .collect(),
            kinds: r
                .kinds
                .split(',')
                .filter(|k| !k.is_empty())
                .map(str::to_string)
                .collect(),
            sources: r.sources,
            used_index: r.used_index,
            state: r.state,
            note: r.note,
            created_on: r.created_on,
        }
    }
}

/// An item a term was found in: the row it stands for, its stored id (for
/// its matches) and how many times.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchHitDto {
    #[serde(flatten)]
    pub item: TaggedItemDto,
    pub hit_id: i64,
    pub matches: u64,
    /// The result's own tags (`item.tags` are none: the item's are in its
    /// own view).
    pub hit_tags: Vec<TagDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchHitPageDto {
    pub items: Vec<TextSearchHitDto>,
    /// The items the query keeps, of `total`.
    pub matched: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextMatchDto {
    pub position: u64,
    pub before: String,
    pub matched: String,
    pub after: String,
}

#[tauri::command(async)]
pub fn list_text_searches(state: State<'_, AppState>) -> Result<Vec<TextSearchDto>, String> {
    state
        .with_case(|c| text_search::list(c.connection()))
        .map_err(|e| e.to_string())?
        .map(|rows| rows.into_iter().map(TextSearchDto::from).collect())
        .map_err(|e| e.to_string())
}

/// One page of term `term_id`'s items under `query` (the table's column
/// filters, search box, sort, tag), as `get_raw_search_hits`.
#[tauri::command(async)]
pub fn get_text_search_hits(
    state: State<'_, AppState>,
    term_id: i64,
    query: serde_json::Value,
    offset: u64,
    limit: u64,
) -> Result<TextSearchHitPageDto, String> {
    let parsed: artifact_query::Query =
        serde_json::from_value(query.clone()).map_err(|e| e.to_string())?;
    let limit = limit.min(1_000);
    if artifact_query::is_plain(&parsed) {
        return state
            .with_case(|c| -> Result<TextSearchHitPageDto, CaseError> {
                let conn = c.connection();
                let (rows, total) = text_search::hits(conn, term_id, offset, limit)?;
                Ok(TextSearchHitPageDto {
                    items: with_tags(conn, rows)?,
                    matched: total,
                    total,
                })
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string());
    }
    let total = Cell::new(0);
    let key = |conn: &Connection| {
        total.set(text_search::hit_count(conn, term_id)?);
        search_key(conn, "text", term_id, total.get(), &parsed, &query)
    };
    let look = |case: Parts| text_search::matching_ids(case, term_id, &parsed);
    state.answered(state.search_ids(), key, look, |conn, ids| {
        let page = page_of(ids, offset, limit);
        let rows = in_order(page, text_search::hits_by_ids(conn, page)?, |h| {
            h.found.hit.doc_id
        });
        let rows = rows.into_iter().map(|h| (h.found, h.matches)).collect();
        Ok(TextSearchHitPageDto {
            items: with_tags(conn, rows)?,
            matched: ids.len() as u64,
            total: total.get(),
        })
    })
}

/// Item `hit_id` as its term's table shows it, for the bottom of the tag
/// view.
#[tauri::command(async)]
pub fn get_text_search_hit(
    state: State<'_, AppState>,
    hit_id: i64,
) -> Result<Option<TextSearchHitDto>, String> {
    state
        .with_case(|c| -> Result<Option<TextSearchHitDto>, CaseError> {
            let rows = text_search::hits_by_ids(c.connection(), &[hit_id])?
                .into_iter()
                .map(|h| (h.found, h.matches))
                .collect();
            Ok(with_tags(c.connection(), rows)?.pop())
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn with_tags(
    conn: &Connection,
    rows: Vec<(fulltext::Found, u64)>,
) -> Result<Vec<TextSearchHitDto>, CaseError> {
    let ids: Vec<i64> = rows.iter().map(|(f, _)| f.hit.doc_id).collect();
    let mut tags = item_tags::search_hit_tags_of(conn, SearchHitKind::Text, &ids)?;
    Ok(rows
        .into_iter()
        .map(|(found, matches)| TextSearchHitDto {
            hit_id: found.hit.doc_id,
            hit_tags: tags
                .remove(&found.hit.doc_id)
                .unwrap_or_default()
                .into_iter()
                .map(TagDto::from)
                .collect(),
            item: found_item(found),
            matches,
        })
        .collect())
}

#[tauri::command(async)]
pub fn get_text_search_matches(
    state: State<'_, AppState>,
    hit_id: i64,
) -> Result<Vec<TextMatchDto>, String> {
    state
        .with_case(|c| text_search::matches(c.connection(), hit_id))
        .map_err(|e| e.to_string())?
        .map(|rows| {
            rows.into_iter()
                .map(|m| TextMatchDto {
                    position: m.position,
                    before: m.before,
                    matched: m.matched,
                    after: m.after,
                })
                .collect()
        })
        .map_err(|e| e.to_string())
}

/// Matches of item `hit_id` past those kept with the search: `limit` of
/// them from the `offset`-th, found in its text read again
/// (`treatment_commands::item_matches` -- a file's or message's volume must
/// be open; a long file's every piece is read).
#[tauri::command(async)]
pub fn get_text_search_more_matches(
    state: State<'_, AppState>,
    hit_id: i64,
    offset: usize,
    limit: usize,
) -> Result<Vec<TextMatchDto>, String> {
    let (item, term) = state
        .with_case(|c| text_search::hit(c.connection(), hit_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "cet élément n'existe plus".to_string())?;
    let term = forensics_core::search::text::parse_terms(&term)?
        .into_iter()
        .next()
        .ok_or_else(|| "terme vide".to_string())?;
    let found = crate::commands::treatment_commands::item_matches(
        &state,
        &item,
        &term,
        offset + limit.min(1_000),
    )?;
    Ok(found
        .into_iter()
        .skip(offset)
        .map(|m| TextMatchDto {
            position: m.position,
            before: m.before,
            matched: m.matched,
            after: m.after,
        })
        .collect())
}

#[tauri::command]
pub fn delete_text_search(state: State<'_, AppState>, search_id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|c| text_search::delete(c.connection(), search_id))
        .map_err(|e| e.to_string())?;
    crate::journal::text_search_deleted(&state, search_id);
    Ok(())
}
