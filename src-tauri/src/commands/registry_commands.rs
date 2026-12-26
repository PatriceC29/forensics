//! The registry viewer's commands (`forensics_core::viewer::registry`): the
//! keys and values of a hive open as a source, fetched as the reader opens
//! them. The parsed hive is kept (a SOFTWARE hive is tens of megabytes and
//! hundreds of thousands of keys): the last few, by source.

use std::sync::{Arc, Mutex, PoisonError};

use forensics_core::registry::Hive;
use forensics_core::viewer::registry::{self, FindResult, FindWhat, KeyListing, ValueDetail};
use tauri::State;

use crate::state::{AppState, SourceId};

/// Hives kept parsed.
const KEPT: usize = 3;

/// The parsed hives, the most recently used last.
type Kept = Vec<(SourceId, Arc<Hive>)>;

fn cache() -> &'static Mutex<Kept> {
    static CACHE: std::sync::OnceLock<Mutex<Kept>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

/// Where a hive is, when it is one of a volume: its transaction logs are then
/// applied (the viewer is given the file alone otherwise).
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiveOrigin {
    pub name: Option<String>,
    pub volume_source_id: Option<SourceId>,
    pub volume_path: Option<String>,
}

/// The hive open as `source_id`, parsed once.
fn hive_of(
    state: &AppState,
    source_id: SourceId,
    origin: &HiveOrigin,
) -> Result<Arc<Hive>, String> {
    {
        let mut kept = cache().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = kept.iter().position(|(id, _)| *id == source_id) {
            // Most recently used last.
            let entry = kept.remove(i);
            let hive = entry.1.clone();
            kept.push(entry);
            return Ok(hive);
        }
    }
    let source = state.get_source(source_id).map_err(|e| e.to_string())?;
    let siblings = crate::commands::viewer_commands::siblings_of(
        state,
        origin.volume_source_id,
        origin.volume_path.as_deref(),
    );
    let name = origin.name.clone().unwrap_or_default();
    let hive = Arc::new(
        registry::open_with_siblings(source.as_ref(), &name, &siblings)
            .map_err(|e| e.to_string())?,
    );
    let mut kept = cache().lock().unwrap_or_else(PoisonError::into_inner);
    kept.retain(|(id, _)| *id != source_id);
    kept.push((source_id, hive.clone()));
    if kept.len() > KEPT {
        kept.remove(0);
    }
    Ok(hive)
}

/// The key at `path` (`""`: the root): itself, its subkeys and its values.
#[tauri::command(async)]
pub fn registry_list(
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    origin: Option<HiveOrigin>,
) -> Result<Option<KeyListing>, String> {
    let hive = hive_of(&state, source_id, &origin.unwrap_or_default())?;
    Ok(registry::list_key(&hive, &path))
}

/// One value of a key (`name` `""`: the default value), whole.
#[tauri::command(async)]
pub fn registry_value(
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    name: String,
    origin: Option<HiveOrigin>,
) -> Result<Option<ValueDetail>, String> {
    let hive = hive_of(&state, source_id, &origin.unwrap_or_default())?;
    Ok(registry::value_detail(&hive, &path, &name))
}

/// A search below the key `from` (`""`: everywhere): key names, value names
/// and/or data containing `query`.
#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
pub fn registry_find(
    state: State<'_, AppState>,
    source_id: SourceId,
    from: String,
    query: String,
    keys: bool,
    values: bool,
    data: bool,
    origin: Option<HiveOrigin>,
) -> Result<FindResult, String> {
    let hive = hive_of(&state, source_id, &origin.unwrap_or_default())?;
    Ok(registry::find(
        &hive,
        &from,
        &query,
        FindWhat { keys, values, data },
    ))
}
