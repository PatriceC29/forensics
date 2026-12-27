use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use forensics_core::case::{compact, hosts, sources, Case};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use super::host_commands::HostChoiceDto;
use super::settings_commands::{get_settings, push_recent_case};
use super::treatment_commands::{purge, Purge};
use crate::state::{AppState, SourceId};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseSummary {
    pub reference: String,
    pub path: String,
    pub display_timezone: Option<String>,
}

impl From<&Case> for CaseSummary {
    fn from(case: &Case) -> Self {
        Self {
            reference: case.reference().to_string(),
            path: case.path().to_string_lossy().into_owned(),
            display_timezone: case.display_timezone().map(String::from),
        }
    }
}

/// Creates a new case in the "dossier des cas" configured in Réglages
/// (§6.3), then makes it the app's current case — the gate every
/// subsequent "add a source" command checks (§6.4). `timezone` (§6.6) is
/// pre-filled client-side from `AppSettings.default_timezone` but still
/// editable at creation -- fixed for the case's lifetime after that, no
/// "edit case settings" surface yet.
#[tauri::command]
pub async fn create_case(
    app: AppHandle,
    state: State<'_, AppState>,
    reference: String,
    fields: BTreeMap<String, String>,
    timezone: Option<String>,
) -> Result<CaseSummary, String> {
    let cases_folder = get_settings(app.clone())?
        .cases_folder
        .ok_or_else(|| "Aucun dossier de cas n'est configuré dans les réglages.".to_string())?;
    super::timeline_commands::stop(&state);
    if state.case_in_use() {
        return Err(CASE_BUSY.to_string());
    }
    let owned_state = (*state).clone();

    let summary = tauri::async_runtime::spawn_blocking(move || {
        let case = Case::create(
            Path::new(&cases_folder),
            &reference,
            &fields,
            timezone.as_deref(),
        )
        .map_err(|e| e.to_string())?;
        let summary = CaseSummary::from(&case);
        close_replaced_case(replace_if_idle(&owned_state, case)?);
        Ok::<_, String>(summary)
    })
    .await
    .map_err(|e| e.to_string())??;

    push_recent_case(&app, &summary.path)?;
    crate::menu::set_case_menu_enabled(&app, true);
    Ok(summary)
}

/// The refusal while a job uses the open case: its results would go into
/// the other one.
const CASE_BUSY: &str =
    "Un traitement ou une tâche en cours utilise le cas ouvert : annulez-le ou attendez sa fin.";

/// Makes `case` current unless a job still uses the open one -- then `case`
/// is closed again, untouched.
fn replace_if_idle(state: &AppState, case: Case) -> Result<Option<Case>, String> {
    state.replace_current_case_if_idle(case).map_err(|case| {
        let _ = case.close(false);
        CASE_BUSY.to_string()
    })
}

/// Saves and closes the case a new/opened one just replaced (§6.3's
/// "enregistrement automatique à la fermeture") -- the same outcome as
/// "Fermer le cas" followed by the new action, which is what the user
/// would otherwise have had to do by hand. Best effort, like the save on
/// app exit (`lib.rs`): the new case is already current by now, so a
/// failure here is logged rather than turned into an error for an action
/// that did succeed.
fn close_replaced_case(previous: Option<Case>) {
    if let Some(previous) = previous {
        if let Err(e) = previous.close(true) {
            forensics_core::log::journal::error("save_on_case_switch", &e.to_string());
        }
    }
}

/// Marker prefix on the error string when `Case::open` still failed with
/// the file busy/locked after its own retries — lets the frontend offer
/// "Réessayer"/"Forcer le déverrouillage" specifically for this class of
/// failure instead of pattern-matching SQLite's own English error text.
pub const CASE_LOCKED_PREFIX: &str = "CASE_LOCKED: ";

/// The schema version of a case file and the one this build writes: when the
/// first is lower the file is updated as it opens (and no older build reads
/// it afterwards), which the window announces first.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseVersionsDto {
    pub found: i64,
    pub current: i64,
}

#[tauri::command(async)]
pub fn get_case_versions(path: String) -> Result<CaseVersionsDto, String> {
    forensics_core::case::schema_versions(Path::new(&path))
        .map(|(found, current)| CaseVersionsDto { found, current })
        .map_err(|e| e.to_string())
}

/// What compacting a case would give back (`case::compact::Room`), read
/// without opening it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseRoomDto {
    pub file_bytes: u64,
    pub free_bytes: u64,
    pub needed_bytes: u64,
    pub disk_free_bytes: Option<u64>,
    /// Artefacts, files and indexed texts that removed sources left, erased first.
    pub removed_rows: u64,
    /// Worth proposing when the case opens.
    pub proposed: bool,
}

#[tauri::command(async)]
pub fn get_case_room(path: String) -> Result<CaseRoomDto, String> {
    let room = compact::room(Path::new(&path)).map_err(|e| e.to_string())?;
    Ok(CaseRoomDto {
        proposed: room.proposed(),
        file_bytes: room.file_bytes,
        free_bytes: room.free_bytes,
        needed_bytes: room.needed_bytes,
        disk_free_bytes: room.disk_free_bytes,
        removed_rows: room.removed_rows,
    })
}

/// `compact_case`'s progress, as `case-compaction-progress` events.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactionProgressDto {
    stage: &'static str,
    done: u64,
    total: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactedDto {
    pub before_bytes: u64,
    pub after_bytes: u64,
}

/// The case being compacted -- one at a time -- and what stops it.
static COMPACTING: Mutex<Option<PathBuf>> = Mutex::new(None);
static CANCEL_COMPACTION: AtomicBool = AtomicBool::new(false);

const CASE_COMPACTING: &str = "Un compactage de cas est en cours : attendez sa fin ou arrêtez-le.";

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Refused at once, rather than after every retry of `Case::open` on a file the
/// compaction keeps locked.
fn refuse_if_compacting(path: &Path) -> Result<(), String> {
    let compacting = COMPACTING.lock().unwrap_or_else(PoisonError::into_inner);
    match &*compacting {
        Some(case) if *case == canonical(path) => Err(CASE_COMPACTING.to_string()),
        _ => Ok(()),
    }
}

/// Marks a case as being compacted until dropped (a panic included).
struct Compacting;

impl Compacting {
    fn start(path: &Path) -> Result<Self, String> {
        let mut compacting = COMPACTING.lock().unwrap_or_else(PoisonError::into_inner);
        if compacting.is_some() {
            return Err(CASE_COMPACTING.to_string());
        }
        *compacting = Some(canonical(path));
        Ok(Compacting)
    }
}

impl Drop for Compacting {
    fn drop(&mut self) {
        *COMPACTING.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// "Compacter le cas" (`case::compact`), on a case that is not open: the
/// window closes it first, and opens it again afterwards.
#[tauri::command(async)]
pub fn compact_case(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<CompactedDto, String> {
    let path = Path::new(&path);
    let _compacting = Compacting::start(path)?;
    if state.is_current_case(path) {
        return Err("the case is open: close it before compacting it".into());
    }
    CANCEL_COMPACTION.store(false, Ordering::SeqCst);
    let result = compact::compact(path, &CANCEL_COMPACTION, &|stage, done, total| {
        let stage = match stage {
            compact::Stage::Erase => "erase",
            compact::Stage::Checkpoint => "checkpoint",
            compact::Stage::Indexes => "indexes",
            compact::Stage::Copy => "copy",
            compact::Stage::Check => "check",
        };
        let _ = app.emit(
            "case-compaction-progress",
            CompactionProgressDto { stage, done, total },
        );
    });
    let done = result.map_err(|e| e.to_string())?;
    Ok(CompactedDto {
        before_bytes: done.before_bytes,
        after_bytes: done.after_bytes,
    })
}

#[tauri::command]
pub fn cancel_case_compaction() {
    CANCEL_COMPACTION.store(true, Ordering::SeqCst);
}

/// Opens an existing case file and makes it the app's current case.
#[tauri::command]
pub async fn open_case(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<CaseSummary, String> {
    let owned_state = (*state).clone();

    let summary = tauri::async_runtime::spawn_blocking(move || {
        // Re-opening the case that's already open: nothing to open, and a
        // second connection to the same file would contend with the first
        // one's own session-long transaction.
        if owned_state.is_current_case(Path::new(&path)) {
            return owned_state
                .with_case(|case| CaseSummary::from(case))
                .map_err(|e| e.to_string());
        }
        // Before opening: an older case would be migrated for nothing.
        super::timeline_commands::stop(&owned_state);
        if owned_state.case_in_use() {
            return Err(CASE_BUSY.to_string());
        }
        refuse_if_compacting(Path::new(&path))?;
        let case = Case::open(Path::new(&path)).map_err(|e| {
            if forensics_core::case::is_locked(&e) {
                format!("{CASE_LOCKED_PREFIX}{e}")
            } else {
                e.to_string()
            }
        })?;
        let summary = CaseSummary::from(&case);
        close_replaced_case(replace_if_idle(&owned_state, case)?);
        Ok::<_, String>(summary)
    })
    .await
    .map_err(|e| e.to_string())??;

    push_recent_case(&app, &summary.path)?;
    crate::menu::set_case_menu_enabled(&app, true);
    Ok(summary)
}

/// Last-resort manual recovery when a case still won't open after
/// `Case::open`'s own retries (see `CASE_LOCKED_PREFIX`): has SQLite apply
/// the case's WAL; a damaged one is removed after the case's files are
/// copied aside (`Case::force_unlock`). Returns the folder of that copy, if
/// one was made. A deliberate, explicit user action, never automatic.
#[tauri::command(async)]
pub fn force_unlock_case(path: String) -> Result<Option<String>, String> {
    refuse_if_compacting(Path::new(&path))?;
    Case::force_unlock(Path::new(&path))
        .map(|backup| backup.map(|b| b.to_string_lossy().into_owned()))
        .map_err(|e| e.to_string())
}

/// Commits everything since the last save and keeps the case open (§6.3 —
/// saving mid-session doesn't end it).
#[tauri::command(async)]
pub fn save_case(state: State<'_, AppState>) -> Result<(), String> {
    state
        .save_case()
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Saves the case after a treatment or an inventory that ended normally, when
/// Réglages asks for it (the default). A cancelled or failed run is left
/// unsaved: the examiner may be cancelling to throw its results away. Any
/// failure is only logged -- the results stay in the open case.
pub(crate) fn autosave(app: &AppHandle, state: &AppState, reason: &str) {
    let on =
        crate::commands::settings_commands::get_settings(app.clone()).map_or(true, |s| s.auto_save);
    if !on {
        return;
    }
    match state.save_case() {
        Ok(Ok(())) => crate::journal::case_autosaved(state, reason),
        Ok(Err(e)) => tracing::warn!("autosave after {reason} failed: {e}"),
        // No case open any more.
        Err(_) => {}
    }
}

/// Ends the case session: commits (`save = true`) or discards everything
/// since the last save (`save = false` — §6.3's "fermer sans enregistrer").
#[tauri::command(async)]
pub fn close_case(app: AppHandle, state: State<'_, AppState>, save: bool) -> Result<(), String> {
    super::timeline_commands::stop(&state);
    if save {
        // Committed while the case is still the open one: a failure (a full
        // disk) leaves it open with its session, never thrown away.
        state
            .save_case()
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    }
    let case = state
        .take_current_case_if_idle()
        .map_err(|()| CASE_BUSY.to_string())?
        .ok_or_else(|| "no case is open".to_string())?;
    case.close(save).map_err(|e| e.to_string())?;
    crate::menu::set_case_menu_enabled(&app, false);
    Ok(())
}

/// `None` when no case is open.
#[tauri::command(async)]
pub fn get_current_case(state: State<'_, AppState>) -> Result<Option<CaseSummary>, String> {
    Ok(state.with_case(|case| CaseSummary::from(case)).ok())
}

/// Most-recently-opened case paths (§6.5's "Cas récents"), newest first.
#[tauri::command]
pub fn list_recent_cases(app: AppHandle) -> Result<Vec<String>, String> {
    Ok(get_settings(app)?.recent_cases)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseSourceDto {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub host_id: i64,
    pub display_name: String,
    pub backend_kind: String,
    pub origin_path: Option<String>,
    pub device_id: Option<String>,
    pub volume_uuid: Option<String>,
    pub device_kind: Option<String>,
    pub is_snapshot: bool,
    pub size_bytes: Option<u64>,
    pub display_timezone: Option<String>,
    pub partition_offset: Option<u64>,
    pub created_on: Option<i64>,
    pub modified_on: Option<i64>,
    pub accessed_on: Option<i64>,
}

impl From<sources::PersistedSource> for CaseSourceDto {
    fn from(s: sources::PersistedSource) -> Self {
        Self {
            id: s.id,
            parent_id: s.parent_id,
            host_id: s.host_id,
            display_name: s.display_name,
            backend_kind: s.backend_kind,
            origin_path: s.origin_path,
            device_id: s.device_id,
            volume_uuid: s.volume_uuid,
            device_kind: s.device_kind,
            is_snapshot: s.is_snapshot,
            size_bytes: s.size_bytes,
            display_timezone: s.display_timezone,
            partition_offset: s.partition_offset,
            created_on: s.created_on,
            modified_on: s.modified_on,
            accessed_on: s.accessed_on,
        }
    }
}

/// Sources already recorded in the current case (§6.4) — read once right
/// after a case is opened so the UI can show them as "not open" nodes,
/// reopened lazily on click rather than all at once (spec decision).
#[tauri::command(async)]
pub fn list_case_sources(state: State<'_, AppState>) -> Result<Vec<CaseSourceDto>, String> {
    state
        .with_case(|case| sources::list_sources(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(CaseSourceDto::from).collect())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubtreeEntryDto {
    pub device_id: String,
    pub parent_device_id: Option<String>,
    pub volume_uuid: Option<String>,
    pub display_name: String,
    pub device_kind: Option<String>,
    pub is_snapshot: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordSubtreeResultDto {
    pub host_id: i64,
    /// Every entry's own case row id, keyed by its `deviceId` — lets the
    /// frontend address (and later delete via `delete_source`) a device
    /// node it never had to open first to learn the row id of.
    pub row_ids: std::collections::HashMap<String, i64>,
}

/// Records a whole device subtree as it's pinned into the tree ("Ajouter
/// un disque" already knows the full disk/volume/snapshot shape from the
/// unprivileged device list) so a case reopen can rebuild the same
/// arborescence instead of only whatever leaf got individually opened
/// (§6.4, X-Ways-style). `host` only applies when no entry in this subtree
/// is already recorded under an existing host — a re-add of an
/// already-pinned disk (e.g. after reopening a case, where the picker can
/// no longer grey it out) reuses that host instead of resolving another.
#[tauri::command]
pub fn record_device_subtree(
    state: State<'_, AppState>,
    host: HostChoiceDto,
    entries: Vec<SubtreeEntryDto>,
) -> Result<RecordSubtreeResultDto, String> {
    state
        .with_case_retrying(|case| {
            let conn = case.connection();
            let root = entries.iter().find(|e| e.parent_device_id.is_none());
            let host_id = match root {
                Some(r) => {
                    match sources::find_host_id(conn, &r.device_id, r.volume_uuid.as_deref())? {
                        Some(id) => id,
                        None => hosts::resolve_host(conn, host.as_host_choice())?,
                    }
                }
                None => hosts::resolve_host(conn, host.as_host_choice())?,
            };
            let owned: Vec<sources::SubtreeEntry> = entries
                .iter()
                .map(|e| sources::SubtreeEntry {
                    device_id: &e.device_id,
                    parent_device_id: e.parent_device_id.as_deref(),
                    volume_uuid: e.volume_uuid.as_deref(),
                    display_name: &e.display_name,
                    device_kind: e.device_kind.as_deref(),
                    is_snapshot: e.is_snapshot,
                    size_bytes: Some(e.size_bytes),
                })
                .collect();
            let row_ids = sources::record_subtree(conn, host_id, &owned)?;
            Ok(RecordSubtreeResultDto { host_id, row_ids })
        })
        .map_err(|e| e.to_string())
}

/// Removes a source and its whole descendant subtree from the case (§6.4) with
/// everything that came from them (`treatment_commands::purge`) — the
/// persistence counterpart of the tree's own recursive removal
/// (`AddedSourcesTree`'s "✕"). `source_row_id` is the case row id (not a
/// runtime `SourceId`, which only exists for a currently-open source and
/// is reassigned every reopen) — every tree node can resolve one: a
/// `'persisted'` node's own `source.id`, a `'file'`/opened-`'device'`
/// node's `SourceInfo.sourceRowId`, or an unopened `'device'` node's
/// `rowId` from `record_device_subtree`'s response.
#[tauri::command]
pub async fn delete_source(
    app: AppHandle,
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<(), String> {
    purge(app, &state, Purge::Source(source_row_id)).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionChildDto {
    pub display_name: String,
    pub offset: u64,
    pub size: u64,
    /// APFS volumes enumerated inside this partition (empty for anything
    /// but an APFS container). Recorded one level deeper as informational
    /// `apfs_volume` rows.
    #[serde(default)]
    pub apfs_volumes: Vec<ApfsVolumeChildDto>,
    /// VSS shadow copies found on this partition (empty for anything but
    /// an NTFS partition that actually has some). Recorded one level
    /// deeper as `vss_snapshot` rows -- unlike an APFS volume, these are
    /// real, openable `DataSource`s (`vss::VssSnapshotSource`).
    #[serde(default)]
    pub vss_snapshots: Vec<VssSnapshotChildDto>,
    /// LVM logical volumes found on this partition when it's typed `Linux
    /// LVM` (empty otherwise). Recorded one level deeper as `lv` rows --
    /// real, openable `DataSource`s (`lvm::LvSource`), same as a VSS
    /// snapshot.
    #[serde(default)]
    pub lv_children: Vec<LvChildDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LvChildDto {
    pub display_name: String,
    pub lv_uuid: String,
    pub size_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmSnapshotChildDto {
    pub display_name: String,
    pub key: String,
    pub size_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApfsVolumeChildDto {
    pub display_name: String,
    pub uuid: String,
    pub used_bytes: u64,
    /// This volume's own local snapshots (empty for anything but a sealed
    /// Big Sur+ system volume, the common real-world case). Recorded one
    /// level deeper still as `apfs_snapshot` rows.
    #[serde(default)]
    pub snapshots: Vec<ApfsSnapshotChildDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApfsSnapshotChildDto {
    pub display_name: String,
    /// The snapshot's own transaction id, as text over the wire (matches
    /// `ApfsSnapshotDto::xid` from `list_apfs_snapshots`) -- parsed back to
    /// `u64` here.
    pub xid: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VssSnapshotChildDto {
    pub display_name: String,
    pub store_guid: String,
    pub size_bytes: u64,
}

/// Records a disk image's partitions as children of its own case row, right
/// after "Ajouter une image disque…" succeeds and `get_partition_table`
/// found some (§5.3, "traiter les images de disques comme les disques
/// physiques") — the image counterpart of `record_device_subtree`, but a
/// single flat level (see `sources::record_partition_children`'s doc
/// comment) resolved from the already-open parent's own case metadata
/// rather than an explicit host choice, since a partition always belongs to
/// its image's own host. Returns the newly-recorded (or already-known, on a
/// re-add) children as full DTOs so the frontend can build tree nodes
/// without a second `list_case_sources` round trip.
#[tauri::command]
pub fn record_partition_children(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    children: Vec<PartitionChildDto>,
) -> Result<Vec<CaseSourceDto>, String> {
    let parent_row_id = state
        .get_source_case_row_id(parent_source_id)
        .map_err(|e| e.to_string())?;
    let host_id = state
        .get_source_host(parent_source_id)
        .map_err(|e| e.to_string())?;

    // Built outside the closure so the borrows (`&str`, `&[ApfsVolumeChild]`)
    // outlive every retry `with_case_retrying` may run.
    // Built outside the closure too, and first: `apfs_by_partition` below
    // borrows from it, so it has to outlive that borrow (and, like every
    // other `_by_partition` vec here, the retry loop).
    let snapshots_by_partition_by_volume: Vec<Vec<Vec<sources::ApfsSnapshotChild>>> = children
        .iter()
        .map(|c| {
            c.apfs_volumes
                .iter()
                .map(|v| {
                    v.snapshots
                        .iter()
                        .filter_map(|s| {
                            Some(sources::ApfsSnapshotChild {
                                display_name: &s.display_name,
                                xid: s.xid.parse().ok()?,
                            })
                        })
                        .collect()
                })
                .collect()
        })
        .collect();
    let apfs_by_partition: Vec<Vec<sources::ApfsVolumeChild>> = children
        .iter()
        .zip(&snapshots_by_partition_by_volume)
        .map(|(c, snaps_by_volume)| {
            c.apfs_volumes
                .iter()
                .zip(snaps_by_volume)
                .map(|(v, snaps)| sources::ApfsVolumeChild {
                    display_name: &v.display_name,
                    uuid: &v.uuid,
                    used_bytes: v.used_bytes,
                    snapshots: snaps,
                })
                .collect()
        })
        .collect();
    let vss_by_partition: Vec<Vec<sources::VssSnapshotChild>> = children
        .iter()
        .map(|c| {
            c.vss_snapshots
                .iter()
                .map(|v| sources::VssSnapshotChild {
                    display_name: &v.display_name,
                    store_guid: &v.store_guid,
                    size_bytes: v.size_bytes,
                })
                .collect()
        })
        .collect();
    let lvm_by_partition: Vec<Vec<sources::LvChild>> = children
        .iter()
        .map(|c| {
            c.lv_children
                .iter()
                .map(|v| sources::LvChild {
                    display_name: &v.display_name,
                    lv_uuid: &v.lv_uuid,
                    size_bytes: v.size_bytes,
                })
                .collect()
        })
        .collect();
    let entries: Vec<sources::PartitionChildEntry> = children
        .iter()
        .zip(&apfs_by_partition)
        .zip(&vss_by_partition)
        .zip(&lvm_by_partition)
        .map(|(((c, vols), snaps), lvs)| sources::PartitionChildEntry {
            display_name: &c.display_name,
            offset: c.offset,
            size: c.size,
            apfs_volumes: vols,
            vss_snapshots: snaps,
            lvm_volumes: lvs,
        })
        .collect();

    state
        .with_case_retrying(|case| {
            let conn = case.connection();
            let partition_ids =
                sources::record_partition_children(conn, host_id, parent_row_id, &entries)?;
            let all = sources::list_sources(conn)?;
            // The partitions, their volumes... and one level deeper still: an
            // APFS volume's own snapshots hang from the volume's row, not the
            // partition's (without them a snapshot showed in the tree only
            // once the case was reopened).
            let in_partition = |s: &sources::PersistedSource| {
                s.parent_id == Some(parent_row_id)
                    || s.parent_id.is_some_and(|p| partition_ids.contains(&p))
            };
            let volume_ids: std::collections::HashSet<i64> = all
                .iter()
                .filter(|s| in_partition(s))
                .map(|s| s.id)
                .collect();
            Ok(all
                .into_iter()
                .filter(|s| in_partition(s) || s.parent_id.is_some_and(|p| volume_ids.contains(&p)))
                .map(CaseSourceDto::from)
                .collect::<Vec<_>>())
        })
        .map_err(|e| e.to_string())
}

/// Records LVM logical volumes directly under an image/device's own case
/// row — the physical-volume-with-no-partition-table case, where there's no
/// partition row for `record_partition_children` to nest them under (a
/// physical volume typed `Linux LVM` inside a real partition instead goes
/// through `record_partition_children`'s own `lv_children`, right alongside
/// its APFS/VSS handling). `parent_source_id` is the image's own runtime id,
/// resolved to its case row the same way `record_partition_children` does.
#[tauri::command]
pub fn record_lvm_children(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    lvs: Vec<LvChildDto>,
) -> Result<Vec<CaseSourceDto>, String> {
    let parent_row_id = state
        .get_source_case_row_id(parent_source_id)
        .map_err(|e| e.to_string())?;
    let host_id = state
        .get_source_host(parent_source_id)
        .map_err(|e| e.to_string())?;

    let entries: Vec<sources::LvChild> = lvs
        .iter()
        .map(|v| sources::LvChild {
            display_name: &v.display_name,
            lv_uuid: &v.lv_uuid,
            size_bytes: v.size_bytes,
        })
        .collect();

    state
        .with_case_retrying(|case| {
            let conn = case.connection();
            sources::record_lvm_children(conn, host_id, parent_row_id, &entries)?;
            let all = sources::list_sources(conn)?;
            Ok(all
                .into_iter()
                .filter(|s| s.parent_id == Some(parent_row_id))
                .map(CaseSourceDto::from)
                .collect::<Vec<_>>())
        })
        .map_err(|e| e.to_string())
}

/// Records a virtual machine disk's snapshots (`list_vm_snapshots`)
/// directly under the image's own case row, like `record_lvm_children`.
#[tauri::command]
pub fn record_vm_snapshot_children(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    snapshots: Vec<VmSnapshotChildDto>,
) -> Result<Vec<CaseSourceDto>, String> {
    let parent_row_id = state
        .get_source_case_row_id(parent_source_id)
        .map_err(|e| e.to_string())?;
    let host_id = state
        .get_source_host(parent_source_id)
        .map_err(|e| e.to_string())?;
    let entries: Vec<sources::VmSnapshotChild> = snapshots
        .iter()
        .map(|s| sources::VmSnapshotChild {
            display_name: &s.display_name,
            key: &s.key,
            size_bytes: s.size_bytes,
        })
        .collect();
    state
        .with_case_retrying(|case| {
            let conn = case.connection();
            sources::record_vm_snapshot_children(conn, host_id, parent_row_id, &entries)?;
            let all = sources::list_sources(conn)?;
            Ok(all
                .into_iter()
                .filter(|s| s.parent_id == Some(parent_row_id) && s.backend_kind == "vm_snapshot")
                .map(CaseSourceDto::from)
                .collect::<Vec<_>>())
        })
        .map_err(|e| e.to_string())
}

/// `root_row_id` and every descendant recorded under it (§5.1) — read once
/// the background folder walk (`add_folder`) reports `folder://done`, so the
/// frontend can build the whole new tree in one round trip via the same
/// `buildPersistedTree` a case reopen already uses for every source at once.
#[tauri::command(async)]
pub fn fetch_folder_subtree(
    state: State<'_, AppState>,
    root_row_id: i64,
) -> Result<Vec<CaseSourceDto>, String> {
    state
        .with_case(|case| sources::list_subtree(case.connection(), root_row_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(CaseSourceDto::from).collect())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn switching_cases_saves_the_previous_one_instead_of_rolling_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new();
        let case_a = Case::create(dir.path(), "CASE-A", &BTreeMap::new(), None).unwrap();
        let path_a = case_a.path().to_path_buf();
        state.replace_current_case(case_a);
        // An edit inside case A's session-long transaction, never saved.
        state
            .with_case(|case| hosts::create_host(case.connection(), "PC-A").unwrap())
            .unwrap();

        let case_b = Case::create(dir.path(), "CASE-B", &BTreeMap::new(), None).unwrap();
        close_replaced_case(state.replace_current_case(case_b));

        let reopened = Case::open(&path_a).unwrap();
        let host_count: i64 = reopened
            .connection()
            .query_row("SELECT count(*) FROM host", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            host_count, 1,
            "case A's unsaved edit must survive the switch"
        );
    }

    /// A job of case A still running: B is not made current (A's results
    /// would be written into it, audit 2026-10-30 A01), nor A closed; a job
    /// that doesn't use the case blocks nothing.
    #[test]
    fn the_case_is_not_replaced_or_closed_under_a_running_job() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new();
        let case_a = Case::create(dir.path(), "CASE-A", &BTreeMap::new(), None).unwrap();
        let path_a = case_a.path().to_path_buf();
        state.replace_current_case(case_a);

        let (job, _cancel) = state.start_job();
        let case_b = Case::create(dir.path(), "CASE-B", &BTreeMap::new(), None).unwrap();
        assert_eq!(replace_if_idle(&state, case_b).unwrap_err(), CASE_BUSY);
        assert!(state.is_current_case(&path_a));
        assert!(state.take_current_case_if_idle().is_err());
        assert!(state.is_current_case(&path_a));

        state.finish_job(job);
        let (_acquisition, _) = state.start_caseless_job();
        let case_b = Case::open(&dir.path().join("CASE-B").join("CASE-B.sqlite")).unwrap();
        close_replaced_case(replace_if_idle(&state, case_b).unwrap());
        assert!(!state.is_current_case(&path_a));
    }
}
