//! The "Windows" node of the Artefacts tab: the catalogue (what exists and
//! its columns), how many rows each artefact has in the case, and the rows
//! of one artefact, a page at a time. Reading only -- the rows are written
//! by the "Artefacts Windows" treatment (`treatment_commands/`).

use std::collections::BTreeMap;

use forensics_core::artifacts::{self, ColKind};
use forensics_core::case::parts::{Connection, Parts};
use forensics_core::case::{artifact_query, battery, item_tags, windows_artifacts, CaseError};
use serde::Serialize;
use tauri::State;

use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactColumnDto {
    pub id: &'static str,
    /// `text`, `date`, `number` or `list`.
    pub kind: &'static str,
    /// A date in the machine's local time, not UTC.
    pub local: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactDefDto {
    pub id: &'static str,
    pub parent: Option<&'static str>,
    pub implemented: bool,
    /// A file system's own journal (`artifacts::JOURNAL_KINDS`): ticked on its own only.
    pub journal: bool,
    pub columns: Vec<ArtifactColumnDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRowDto {
    pub id: i64,
    /// The case's `source.id`.
    pub source_id: i64,
    pub kind: String,
    pub user: Option<String>,
    pub occurred: Option<String>,
    pub title: Option<String>,
    /// Column id -> value.
    pub data: BTreeMap<String, serde_json::Value>,
    /// Where it came from: the file's `file_ref` row, its path, and a
    /// locator inside it (registry key, offset, record).
    pub origin_file_id: Option<i64>,
    pub origin_path: Option<String>,
    pub origin_locator: Option<String>,
    /// The origin file's entry address, to reopen it in the file browser.
    pub origin_address: Option<String>,
    /// The tags on the row.
    pub tags: Vec<super::tag_commands::TagDto>,
}

/// The catalogue, in tree order.
#[tauri::command]
pub fn get_windows_artifact_catalog() -> Vec<ArtifactDefDto> {
    artifacts::CATALOG
        .iter()
        .map(|d| ArtifactDefDto {
            id: d.id,
            parent: d.parent,
            implemented: d.implemented,
            journal: forensics_core::artifacts::JOURNAL_KINDS.contains(&d.id),
            columns: d
                .columns
                .iter()
                .map(|c| ArtifactColumnDto {
                    id: c.id,
                    kind: match c.kind {
                        ColKind::Text => "text",
                        ColKind::Date => "date",
                        ColKind::Number => "number",
                        ColKind::List => "list",
                    },
                    local: c.local,
                })
                .collect(),
        })
        .collect()
}

/// Rows per artefact over the case: the tree shows the ones that have any.
#[tauri::command(async)]
pub fn get_windows_artifact_counts(
    state: State<'_, AppState>,
) -> Result<BTreeMap<String, u64>, String> {
    state
        .with_case(|case| windows_artifacts::kind_counts(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// When a device's clock was wrong (`windows_artifacts::ClockDoubt`): the dates
/// written then are shown as doubtful wherever they are.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClockDoubtDto {
    pub source_id: i64,
    pub start: i64,
    pub end: i64,
    pub correction: Option<i64>,
    pub twice: Option<i64>,
}

#[tauri::command(async)]
pub fn get_clock_doubts(state: State<'_, AppState>) -> Result<Vec<ClockDoubtDto>, String> {
    let doubts = state
        .with_case(|case| windows_artifacts::clock_doubts(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(doubts
        .into_iter()
        .map(|d| ClockDoubtDto {
            source_id: d.source_id,
            start: d.start,
            end: d.end,
            correction: d.correction,
            twice: d.twice,
        })
        .collect())
}

/// What a phone's battery chart shows (`case::battery`): seconds since 1970, each series in order.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryChartDto {
    /// When, and the percentage.
    pub levels: Vec<(i64, i64)>,
    pub restarts: Vec<i64>,
    pub charges: Vec<ChargePeriodDto>,
    /// Unlocked, locked, or not known.
    pub locks: Vec<(i64, Option<bool>)>,
    /// `start`, `stop` or `either`.
    pub power: Vec<(i64, &'static str)>,
    pub loose: Vec<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChargePeriodDto {
    pub start: i64,
    pub begun: bool,
    pub end: Option<i64>,
    pub seen: Option<i64>,
    pub supply: String,
}

impl From<battery::BatteryChart> for BatteryChartDto {
    fn from(c: battery::BatteryChart) -> Self {
        BatteryChartDto {
            levels: c.levels,
            restarts: c.restarts,
            charges: c
                .charges
                .into_iter()
                .map(|c| ChargePeriodDto {
                    start: c.start,
                    begun: c.begun,
                    end: c.end,
                    seen: c.seen,
                    supply: c.supply,
                })
                .collect(),
            locks: c.locks,
            loose: c.loose,
            power: c
                .power
                .into_iter()
                .map(|(at, what)| {
                    let what = match what {
                        battery::Power::Start => "start",
                        battery::Power::Stop => "stop",
                        battery::Power::Either => "either",
                    };
                    (at, what)
                })
                .collect(),
        }
    }
}

#[tauri::command(async)]
pub fn get_battery_chart(
    state: State<'_, AppState>,
    source_id: i64,
    folder: String,
) -> Result<BatteryChartDto, String> {
    state
        .with_case(|case| battery::chart(case.connection(), source_id, &folder))
        .map_err(|e| e.to_string())?
        .map(Into::into)
        .map_err(|e| e.to_string())
}

/// Rows of one artefact for one source (a phone backup's node of the tree).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceCountDto {
    pub source_id: i64,
    pub kind: String,
    pub count: u64,
}

/// The rows of the artefacts whose id starts with `prefix` (`ios.`), per source.
#[tauri::command(async)]
pub fn get_source_artifact_counts(
    state: State<'_, AppState>,
    prefix: String,
) -> Result<Vec<SourceCountDto>, String> {
    state
        .with_case(|case| windows_artifacts::source_kind_counts(case.connection(), &prefix))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|(source_id, kind, count)| SourceCountDto {
                    source_id,
                    kind,
                    count,
                })
                .collect()
        })
}

/// Rows of one browser artefact for one browser (`web_browser`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCountDto {
    pub source_id: i64,
    pub browser: String,
    pub kind: String,
    pub count: u64,
}

/// The browsers' rows per browser and artefact: the tree's browser sub-nodes.
#[tauri::command(async)]
pub fn get_browser_artifact_counts(
    state: State<'_, AppState>,
) -> Result<Vec<BrowserCountDto>, String> {
    state
        .with_case(|case| windows_artifacts::browser_counts(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|(source_id, browser, kind, count)| BrowserCountDto {
                    source_id,
                    browser,
                    kind,
                    count,
                })
                .collect()
        })
}

/// A page of an artefact's rows, filtered, searched and sorted by the case
/// (`case::artifact_query`), with how many rows the query keeps and how
/// many the artefact has.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactPageDto {
    pub rows: Vec<ArtifactRowDto>,
    pub matched: u64,
    pub total: u64,
    /// What the artefact's rows were when the page was read: under another one, the
    /// same place of the list may hold another row.
    pub state: String,
}

/// `then`, given the ids of the rows of `kind` that `query` keeps, in its order
/// (`AppState::answered`), with the case in hand: they are of the rows as they are
/// then.
pub(super) fn with_matching_ids<T>(
    state: &AppState,
    kind: &str,
    query: &serde_json::Value,
    then: impl Fn(&Connection, &[i64]) -> Result<T, CaseError>,
) -> Result<T, String> {
    let parsed: artifact_query::Query =
        serde_json::from_value(query.clone()).map_err(|e| e.to_string())?;
    let key = |conn: &Connection| {
        let (total, changes) = artifact_query::kind_state(conn, kind)?;
        let marks = marks_state(conn, &parsed)?;
        Ok(format!(
            "{kind}\u{1}{total}\u{1}{changes}\u{1}{marks}\u{1}{query}"
        ))
    };
    let look = |case: Parts| artifact_query::matching_ids(case, kind, &parsed);
    state.answered(state.artifact_ids(), key, look, |conn, ids| then(conn, ids))
}

/// A tag filter's result changes with the marks, not with the rows: what they are.
pub(super) fn marks_state(
    conn: &Connection,
    query: &artifact_query::Query,
) -> Result<String, CaseError> {
    match query.tags.is_empty() {
        true => Ok(String::new()),
        false => item_tags::marks_state(conn),
    }
}

/// One page (`offset`, `limit`) of artefact `kind` under `query` (the
/// table's column filters, search box and sort).
#[tauri::command(async)]
pub fn query_windows_artifacts(
    state: State<'_, AppState>,
    kind: String,
    query: serde_json::Value,
    offset: u64,
    limit: u64,
) -> Result<ArtifactPageDto, String> {
    let parsed: artifact_query::Query =
        serde_json::from_value(query.clone()).map_err(|e| e.to_string())?;
    let limit = limit.min(5_000);
    let page = |conn: &Connection, ids: &[i64], matched: u64| -> Result<_, CaseError> {
        let (total, changes) = artifact_query::kind_state(conn, &kind)?;
        let rows = artifact_query::rows_by_ids(conn, ids)?;
        let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
        let mut tags = item_tags::artifact_tags_of(conn, &ids)?;
        let rows = rows.into_iter().map(|r| {
            let tags = tags.remove(&r.id).unwrap_or_default();
            ArtifactRowDto {
                tags: tags.into_iter().map(Into::into).collect(),
                ..r.into()
            }
        });
        Ok(ArtifactPageDto {
            rows: rows.collect(),
            matched,
            total,
            state: format!("{total} {changes}"),
        })
    };
    // A table as first shown is read from the index at the page: the order of all
    // its rows is built only for a filter, a search, a sort or a tag (138 million
    // FSEvents: minutes).
    if artifact_query::is_plain(&parsed)
        && parsed.source.is_none()
        && parsed.exclude_sources.is_empty()
    {
        return state
            .with_case(|case| {
                let conn = case.connection();
                let (total, _) = artifact_query::kind_state(conn, &kind)?;
                let ids = artifact_query::plain_page_ids(conn, &kind, offset, limit)?;
                page(conn, &ids, total)
            })
            .map_err(|e| e.to_string())?
            .map_err(|e: CaseError| e.to_string());
    }
    with_matching_ids(&state, &kind, &query, |conn, ids| {
        let start = (offset as usize).min(ids.len());
        let end = start.saturating_add(limit as usize).min(ids.len());
        page(conn, &ids[start..end], ids.len() as u64)
    })
}

/// The values of artefact `kind`'s text columns with at most `max` distinct
/// values, and how many rows have each: the value-list filters.
#[tauri::command(async)]
pub fn get_windows_artifact_values(
    state: State<'_, AppState>,
    kind: String,
    max: usize,
) -> Result<BTreeMap<String, Vec<(String, u64)>>, String> {
    artifact_query::column_values(&state.in_parts(), &kind, max).map_err(|e| e.to_string())
}

impl From<windows_artifacts::StoredArtifact> for ArtifactRowDto {
    fn from(r: windows_artifacts::StoredArtifact) -> Self {
        ArtifactRowDto {
            id: r.id,
            source_id: r.source_id,
            kind: r.kind,
            user: r.user,
            occurred: r.occurred,
            title: r.title,
            data: r.data,
            origin_file_id: r.origin_file_id,
            origin_path: r.origin_path,
            origin_locator: r.origin_locator,
            origin_address: r.origin_address,
            tags: Vec::new(),
        }
    }
}

/// The recording of a voicemail row, as a file of its volume.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingDto {
    pub file_id: i64,
    pub source_id: i64,
    pub path: String,
    pub address: Option<String>,
    pub size_bytes: Option<i64>,
}

/// The recording a row names (a voicemail's `<ROWID>.amr`), when the volume's
/// file table has it: the file the interface then shows (and plays).
#[tauri::command(async)]
pub fn find_artifact_recording(
    state: State<'_, AppState>,
    artifact_id: i64,
) -> Result<Option<RecordingDto>, String> {
    state
        .with_case(|case| windows_artifacts::recording_of(case.connection(), artifact_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|r| {
            r.map(|r| RecordingDto {
                file_id: r.file_id,
                source_id: r.source_id,
                path: r.path,
                address: r.address,
                size_bytes: r.size,
            })
        })
}

/// An item of a row's "Aperçu" tab (`windows_artifacts::previews_of`): a
/// value worth reading whole, or a file the values hold.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactPreviewDto {
    pub index: usize,
    /// A name for it: the row's title (a key...) or the column, its extension.
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// `JSON`, `XML`, `text`, `data: URI` or `base64`.
    pub form: String,
    /// The column it comes from.
    pub column: String,
    /// A file of the volume (an element of the row's file, a file a column
    /// names): opened by the interface through its volume, not by
    /// `open_artifact_preview`.
    pub volume_file: Option<VolumeFileDto>,
}

/// Where a file of the volume is: the volume's row in the case, its path and address.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeFileDto {
    pub source_row_id: i64,
    pub path: String,
    pub address: Option<String>,
    /// Only these bytes of the file (a body inside a block file of a cache).
    pub start: Option<u64>,
    pub len: Option<u64>,
    /// A `Content-Encoding` to undo (gzip, deflate) when it is shown.
    pub encoding: Option<String>,
}

/// A name usable for a file: the column for a value, the row's title (or the
/// column) for a file it holds, and its extension.
fn preview_name(title: Option<&str>, p: &windows_artifacts::Preview, index: usize) -> String {
    let is_value = matches!(p.form.as_str(), "JSON" | "XML" | "text");
    let stem: String = if is_value {
        None
    } else {
        title.filter(|t| !t.trim().is_empty())
    }
    .unwrap_or(&p.column)
    .chars()
    .map(|c| {
        if matches!(c, '/' | '\\' | ':' | '\0') || c.is_control() {
            '_'
        } else {
            c
        }
    })
    .take(80)
    .collect();
    format!("{} ({}).{}", stem.trim(), index + 1, p.ext)
}

type Previews = (
    Option<String>,
    Vec<windows_artifacts::Preview>,
    Vec<windows_artifacts::VolumeFile>,
);

fn previews(state: &AppState, artifact_id: i64) -> Result<Previews, String> {
    state
        .with_case(|case| -> Result<_, forensics_core::case::CaseError> {
            let conn = case.connection();
            let title = artifact_query::rows_by_ids(conn, &[artifact_id])?
                .into_iter()
                .next()
                .and_then(|r| r.title);
            Ok((
                title,
                windows_artifacts::previews_of(conn, artifact_id)?,
                windows_artifacts::volume_previews_of(conn, artifact_id)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// What the "Aperçu" tab of artefact row `artifact_id` lists, from the case's
/// copy of the row (nothing read from the evidence again).
#[tauri::command(async)]
pub fn list_artifact_previews(
    state: State<'_, AppState>,
    artifact_id: i64,
) -> Result<Vec<ArtifactPreviewDto>, String> {
    let (title, found, files) = previews(&state, artifact_id)?;
    let values = found
        .iter()
        .enumerate()
        .map(|(index, p)| ArtifactPreviewDto {
            index,
            name: preview_name(title.as_deref(), p, index),
            mime: p.mime.clone(),
            size: p.bytes.len() as u64,
            form: p.form.clone(),
            column: p.column.clone(),
            volume_file: None,
        });
    let first = found.len();
    let volume = files
        .into_iter()
        .enumerate()
        .map(|(i, f)| ArtifactPreviewDto {
            index: first + i,
            mime: String::new(),
            size: f.size,
            form: if f.embedded { "embedded" } else { "file" }.into(),
            column: String::new(),
            name: f.name,
            volume_file: Some(VolumeFileDto {
                source_row_id: f.source_id,
                path: f.path,
                address: f.address,
                start: f.range.map(|(s, _)| s),
                len: f.range.map(|(_, l)| l),
                encoding: f.encoding,
            }),
        });
    Ok(values.chain(volume).collect())
}

/// An item of the "Aperçu" tab opened for the viewer.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactPreviewOpened {
    pub source: crate::commands::source_commands::SourceInfo,
    pub name: String,
}

/// Item `index` of the "Aperçu" tab of artefact row `artifact_id`, opened as
/// a transient source the file viewer and the hex viewer read (closed by the
/// interface once no longer shown), as a mail attachment is.
#[tauri::command(async)]
pub fn open_artifact_preview(
    state: State<'_, AppState>,
    artifact_id: i64,
    index: usize,
) -> Result<ArtifactPreviewOpened, String> {
    let (title, found, _) = previews(&state, artifact_id)?;
    // A file of the volume is opened through its volume by the interface.
    let p = found
        .into_iter()
        .nth(index)
        .ok_or_else(|| "preview not found".to_string())?;
    let name = preview_name(title.as_deref(), &p, index);
    let id = state.insert_source(Box::new(
        forensics_core::datasource::memory::BytesSource::new(p.bytes),
    ));
    let src = state.get_source(id).map_err(|e| e.to_string())?;
    Ok(ArtifactPreviewOpened {
        source: crate::commands::source_commands::to_source_info(id, src.as_ref(), -1, -1, None),
        name,
    })
}

#[cfg(test)]
mod tests {
    /// `FORENSICS_CATALOG_OUT=<file>`: the catalogue as the interface receives it (the
    /// manual's captures answer `get_windows_artifact_catalog` with it).
    #[test]
    #[ignore]
    fn dump_the_catalogue() {
        let Ok(out) = std::env::var("FORENSICS_CATALOG_OUT") else {
            return;
        };
        let json = serde_json::to_string(&super::get_windows_artifact_catalog()).unwrap();
        std::fs::write(out, json).unwrap();
    }
}
