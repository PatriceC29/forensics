//! Windows Search (`Windows.edb`, or `Windows.db` from Windows 11 22H2): one
//! row per item the indexer visited -- path, type, size, dates, owner -- kept
//! after the file is gone. The index itself is read by
//! [`crate::windows_search`]; formats in `docs/artefacts-windows.md`.

use serde_json::Value as Json;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::windows_search::{self, IndexedItem};

/// Rows handed on at a time: an index holds hundreds of thousands.
const BATCH: usize = 5_000;

fn row(item: IndexedItem) -> NewArtifact {
    let mut row = NewArtifact {
        kind: "windows_search".into(),
        occurred: item.modified.clone().or_else(|| item.gathered.clone()),
        origin_locator: item.work_id.map(|w| format!("WorkId {w}")),
        ..Default::default()
    };
    let d = &mut row.data;
    let mut text = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            d.insert(k.into(), Json::from(v));
        }
    };
    text("name", item.name.clone());
    text("path", item.path.clone());
    text("display_path", item.display_path);
    text("item_type", item.item_type);
    text("kind", item.kind);
    text("mime_type", item.mime_type);
    text("modified", item.modified);
    text("created", item.created);
    text("accessed", item.accessed);
    text("gathered", item.gathered);
    text("date_taken", item.date_taken);
    text("owner", item.owner);
    text("computer", item.computer);
    text("cache_id", Some(item.cache_id));
    text("summary", item.summary);
    if let Some(n) = item.size {
        d.insert("size".into(), n.into());
    }
    if let Some(a) = item.attributes {
        d.insert("attributes".into(), a.into());
    }
    row.title = item.name.or(item.path);
    row
}

pub fn read(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let mut rows = Vec::new();
    // The ESE index says whether its logs were replayed (`db_state`).
    let mut state = None;
    let mut each = |item: IndexedItem, state: &Option<String>| {
        let mut r = row(item);
        if let Some(s) = state {
            r.data.insert("db_state".into(), s.clone().into());
        }
        rows.push(r);
        if rows.len() >= BATCH {
            part(std::mem::take(&mut rows));
        }
    };
    if input.path.to_lowercase().ends_with(".edb") {
        let db = crate::ese::Database::open_with_logs(input.source.clone(), input.sibling)
            .map_err(|e| e.to_string())?;
        if !windows_search::is_ese_index(&db) {
            return Ok(Vec::new());
        }
        state = super::ese_state(&db);
        windows_search::items_ese(&db, &mut |item| each(item, &state))
            .map_err(|e| e.to_string())?;
    } else {
        let db = super::open_sqlite(input)?;
        if !windows_search::is_index(&db) {
            return Ok(Vec::new());
        }
        windows_search::items(&db, &mut |item| each(item, &state)).map_err(|e| e.to_string())?;
    }
    Ok(rows)
}
