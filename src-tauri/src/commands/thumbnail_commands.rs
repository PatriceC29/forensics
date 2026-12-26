//! The browser's thumbnail view: the miniatures of the entries in sight.
//!
//! Those the "Générer les miniatures" treatment already made come from the
//! case; the others are made on the spot (the same code, `forensics_core::
//! thumbnail`) and kept, so a folder never opened by the treatment still
//! fills -- slowly the first time, at once after.

use forensics_core::case::file_refs::{self, NewFile};
use forensics_core::case::file_thumbnails::{self, ThumbState};
use forensics_core::datasource::DataSource;
use forensics_core::thumbnail::{self, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tauri::State;

use super::filesystem_commands::mount_volume;
use crate::state::AppState;
use forensics_core::datasource::SourceId;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbnailRequest {
    pub address: String,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbnailDto {
    pub address: String,
    /// `ok` (a miniature), `none` (nothing to draw: the standard icon) or
    /// `failed` (damaged: the standard icon too).
    pub state: &'static str,
    pub width: u32,
    pub height: u32,
    pub data_url: Option<String>,
}

impl ThumbnailDto {
    fn new(address: String, state: ThumbState, width: u32, height: u32, jpeg: &[u8]) -> Self {
        ThumbnailDto {
            address,
            state: match state {
                ThumbState::Ok => "ok",
                ThumbState::None => "none",
                ThumbState::Failed => "failed",
            },
            width,
            height,
            data_url: (state == ThumbState::Ok).then(|| thumbnail::data_url(jpeg)),
        }
    }
}

/// The miniatures of `items` (files of the volume open as `source_id`,
/// `source_row_id` its row in the case, or -1 for a volume outside it --
/// then nothing is kept).
#[tauri::command]
pub async fn get_thumbnails(
    state: State<'_, AppState>,
    source_id: SourceId,
    source_row_id: i64,
    items: Vec<ThumbnailRequest>,
) -> Result<Vec<ThumbnailDto>, String> {
    let state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        make_thumbnails(&state, source_id, source_row_id, items)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// [`get_thumbnails`]' work: what the case holds is given back, the rest
/// made (and kept).
pub(crate) fn make_thumbnails(
    state: &AppState,
    source_id: SourceId,
    source_row_id: i64,
    items: Vec<ThumbnailRequest>,
) -> Result<Vec<ThumbnailDto>, String> {
    let in_case = source_row_id > 0;
    // The case asked about: a picture made while another case was opened is
    // never written into that one (its row numbers are not these).
    let case_path = state.with_case(|c| c.path().to_path_buf()).ok();
    let addresses: Vec<String> = items.iter().map(|i| i.address.clone()).collect();
    let mut known: HashMap<String, ThumbnailDto> = if in_case {
        state
            .with_case(|c| {
                file_thumbnails::get_by_addresses(c.connection(), source_row_id, &addresses)
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| {
                (
                    r.address.clone(),
                    ThumbnailDto::new(r.address, r.state, r.width, r.height, &r.data),
                )
            })
            .collect()
    } else {
        HashMap::new()
    };
    let missing: Vec<&ThumbnailRequest> = items
        .iter()
        .filter(|i| !known.contains_key(&i.address))
        .collect();
    if !missing.is_empty() {
        let fs = mount_volume(state, source_id)?;
        for item in missing {
            let outcome = match fs.open_entry(&item.path, Some(&item.address)) {
                Ok(src) => {
                    let src: Arc<dyn DataSource> = src.into();
                    thumbnail::make(&src, &item.name, thumbnail::SIDE)
                }
                Err(e) => Outcome::Failed(e.to_string()),
            };
            let (st, w, h, jpeg) = match outcome {
                Outcome::Made(t) => (ThumbState::Ok, t.width, t.height, t.jpeg),
                Outcome::Unsupported => (ThumbState::None, 0, 0, Vec::new()),
                Outcome::Failed(_) => (ThumbState::Failed, 0, 0, Vec::new()),
            };
            if in_case {
                // Kept, so the view (and the next one) never makes it twice.
                let _ = state.with_case_retrying(|c| {
                    if case_path.as_deref() != Some(c.path()) {
                        return Ok(());
                    }
                    let conn = c.connection();
                    let id = match file_thumbnails::file_id(conn, source_row_id, &item.address)? {
                        Some(id) => id,
                        None => file_refs::resolve_file_ref(
                            conn,
                            source_row_id,
                            &NewFile {
                                address: item.address.clone(),
                                name: item.name.clone(),
                                path: item.path.clone(),
                                ..Default::default()
                            },
                        )?,
                    };
                    file_thumbnails::store(conn, id, st, w, h, &jpeg)
                });
            }
            known.insert(
                item.address.clone(),
                ThumbnailDto::new(item.address.clone(), st, w, h, &jpeg),
            );
        }
    }
    Ok(addresses
        .into_iter()
        .filter_map(|a| known.remove(&a))
        .collect())
}
