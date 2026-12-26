use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use forensics_core::case::{hosts, sources};
use forensics_core::datasource::provider::OpenHint;
use forensics_core::datasource::DataSource;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use super::host_commands::HostChoiceDto;
use crate::events::{FolderScanDonePayload, FolderScanProgressPayload};
use crate::state::{AppState, JobId, SourceId};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceInfo {
    pub source_id: SourceId,
    pub host_id: i64,
    /// This source's own row id in the case's `source` table — exposed so
    /// the frontend can resolve a tree node's parent by durable case
    /// identity (`AddedSourceNode`'s `'persisted'.source.parentId`) rather
    /// than by the runtime `source_id`, which is reassigned every time a
    /// source is reopened. Needed by a disk image's partition children to
    /// find their already-open parent's current `source_id` before calling
    /// `open_partition`.
    pub source_row_id: i64,
    pub display_name: String,
    pub backend_kind: String,
    pub origin_path: Option<String>,
    pub size: u64,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub accessed: Option<u64>,
    pub readonly_verified: bool,
    /// This source's own timezone override (§6.6) -- `None` means it
    /// inherits the case's own (`CaseSummary::display_timezone`), resolved
    /// client-side, not here.
    pub display_timezone: Option<String>,
    /// `true` only for a partition `open_partition` detected as an
    /// encrypted BitLocker volume that none of the case's own trousseau
    /// secrets (`crate::commands::bitlocker_commands`) could unlock --
    /// `false` everywhere else, including a BitLocker volume that *did*
    /// unlock (it's then just an ordinary readable source, same as any
    /// other partition). `to_source_info` always sets this `false`;
    /// `open_partition` is the only caller that ever overrides it.
    pub locked: bool,
    /// Where a file of a volume added as a source of its own was found
    /// (`volume_file_commands`): the chain of sources down to its volume, then its path
    /// there. `None` for every other source; the tree marks the ones that have it.
    pub volume_file_origin: Option<String>,
    /// Secret-free BitLocker facts (§9's "Détails" tab) for a partition
    /// `open_partition` detected as a BitLocker volume -- `Some` whether or
    /// not the trousseau could unlock it. `None` for every other source.
    pub bitlocker_info: Option<BitLockerInfoDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BitLockerInfoDto {
    pub version: u16,
    pub volume_identifier: String,
    pub encryption_method: String,
    pub creation_time: Option<String>,
    pub bytes_per_sector: u16,
    pub sector_count: u64,
    pub key_protectors: Vec<BitLockerKeyProtectorDto>,
    /// The case secret that unlocked it (`None` while still locked).
    pub unlocked_with: Option<BitLockerUnlockDto>,
}

/// Which case secret opened the volume: its kind (`password`,
/// `recovery_key`, `bek`) and its label as shown in "Secrets du cas" (the
/// password or recovery key itself, the `.bek` file's path).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BitLockerUnlockDto {
    pub kind: String,
    pub label: String,
    /// When the case first recorded this secret as the one that opens the
    /// volume (`case::source_unlocks`); `None` if it couldn't be recorded.
    pub recorded_on: Option<String>,
    #[serde(skip)]
    pub secret_id: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BitLockerKeyProtectorDto {
    pub identifier: String,
    pub protection_type: String,
    pub last_modification_time: Option<String>,
}

impl From<forensics_core::crypto::bitlocker::info::BitLockerKeyProtectorInfo>
    for BitLockerKeyProtectorDto
{
    fn from(p: forensics_core::crypto::bitlocker::info::BitLockerKeyProtectorInfo) -> Self {
        Self {
            identifier: p.identifier,
            protection_type: p.protection_type,
            last_modification_time: p.last_modification_time,
        }
    }
}

impl From<forensics_core::crypto::bitlocker::info::BitLockerVolumeInfo> for BitLockerInfoDto {
    fn from(info: forensics_core::crypto::bitlocker::info::BitLockerVolumeInfo) -> Self {
        Self {
            version: info.version,
            volume_identifier: info.volume_identifier,
            encryption_method: info.encryption_method,
            creation_time: info.creation_time,
            bytes_per_sector: info.bytes_per_sector,
            sector_count: info.sector_count,
            key_protectors: info.key_protectors.into_iter().map(Into::into).collect(),
            unlocked_with: None,
        }
    }
}

fn to_millis(t: Option<SystemTime>) -> Option<u64> {
    t.and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

/// Shared with `device_commands.rs` — an opened physical device produces a
/// `SourceInfo` exactly like an opened file does, so the rest of the
/// pipeline (hex viewer, hash, search) never needs to know the difference.
/// `host_id`/`display_timezone` come from `AppState::get_source_host`/
/// `get_source_timezone` (or, at open time, straight from
/// `record_source_in_case`'s return value) rather than the source's own
/// metadata, which has no notion of a case host or timezone at all.
pub(crate) fn to_source_info(
    source_id: SourceId,
    source: &dyn DataSource,
    host_id: i64,
    source_row_id: i64,
    display_timezone: Option<String>,
) -> SourceInfo {
    let m = source.metadata();
    SourceInfo {
        source_id,
        host_id,
        source_row_id,
        display_name: m.display_name.clone(),
        backend_kind: m.backend_kind.as_str().to_string(),
        origin_path: m
            .origin_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        size: m.size,
        created: to_millis(m.created),
        modified: to_millis(m.modified),
        accessed: to_millis(m.accessed),
        readonly_verified: m.readonly_verified,
        display_timezone,
        locked: false,
        volume_file_origin: None,
        bitlocker_info: None,
    }
}

/// Opens `path` via the source-provider registry and registers it in
/// `AppState`. Shared by `open_file` and `open_image` below, which differ
/// only in which `OpenHint` they construct -- everything downstream (case
/// recording, host/timezone metadata, journal, `SourceInfo`) is identical
/// regardless of which menu entry the user picked. Runs on a blocking
/// thread since opening + stat'ing a file is a blocking syscall.
///
/// Requires an open case (§6.4) — checked before touching the filesystem,
/// so a source is never opened only to be rejected a moment later.
/// `host: None` silently reuses the last-used host (or auto-names one
/// after the file, today's exact behavior, for the very first source in a
/// case) rather than prompting — adding a file stays a single, frictionless
/// gesture; only "Ajouter un disque" shows an explicit host picker (a
/// later Phase 3 step), since a device is more often a genuinely different
/// machine than a repeated file add is.
///
/// `expected_row_id`: set when *reopening* a source the frontend already
/// knows as that case row (a persisted tree node, the partition re-scan on
/// case open) -- then nothing is ever inserted, and the call fails unless
/// the currently open case really holds that row for this path. Without
/// it, a reopen still in flight when the user switched cases recorded the
/// previous case's source into the new one (with a fresh auto-named host).
async fn open_path_like(
    state: State<'_, AppState>,
    path: String,
    host: Option<HostChoiceDto>,
    expected_row_id: Option<i64>,
    hint: fn(PathBuf) -> OpenHint,
) -> Result<SourceInfo, String> {
    let case_path = state
        .with_case(|c| c.path().to_path_buf())
        .map_err(|e| e.to_string())?;

    let owned_state = (*state).clone();
    let path_buf = PathBuf::from(&path);

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .provider_registry()
            .open(hint(path_buf))
            .map_err(|e| e.to_string())?;
        // Another case opened while it was read: not recorded in that one.
        same_case(&owned_state, &case_path)?;

        let display_name = source.metadata().display_name.clone();
        let backend_kind = source.metadata().backend_kind.as_str().to_string();
        // Resolved before registering the source, so a rejected reopen
        // leaves no orphan handle behind.
        let resolved = match expected_row_id {
            Some(row_id) => reopen_source_in_case(&owned_state, row_id, &path),
            None => record_source_in_case(
                &owned_state,
                &display_name,
                &backend_kind,
                Some(&path),
                None,
                host.as_ref().map(HostChoiceDto::as_host_choice),
            ),
        }
        .map_err(|e| e.to_string())?;
        // Files and images used to be recorded without their size -- the
        // one thing a later relocation can check them against (§6.4,
        // `case::relocation`). Best-effort: never fails the open.
        let size = source.len();
        let _ = owned_state.with_case_retrying(|case| {
            forensics_core::case::relocation::set_size_if_unknown(
                case.connection(),
                resolved.source_row_id,
                size,
            )
        });
        let source_id = owned_state.insert_source(source);
        crate::journal::source_opened(&owned_state, source_id, &display_name, &backend_kind);
        owned_state.set_source_case_meta(
            source_id,
            resolved.host_id,
            resolved.source_row_id,
            resolved.display_timezone.clone(),
        );

        attach_bitlocker(
            &owned_state,
            source_id,
            resolved.source_row_id,
            &display_name,
        );

        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        let mut info = to_source_info(
            source_id,
            stored.as_ref(),
            resolved.host_id,
            resolved.source_row_id,
            resolved.display_timezone,
        );
        fill_bitlocker(&owned_state, &mut info);
        Ok(info)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn open_file(
    state: State<'_, AppState>,
    path: String,
    host: Option<HostChoiceDto>,
    expected_row_id: Option<i64>,
) -> Result<SourceInfo, String> {
    open_path_like(state, path, host, expected_row_id, OpenHint::Path).await
}

/// Opens a `folder` or plain-file source of the case as a volume
/// (`filesystem::host::HostFolderFs`): what lets a treatment run on
/// something that isn't a disk image. The source is an empty stand-in whose
/// mounted filesystem is already in place (`mount_volume` finds it cached),
/// so the inventory and every treatment work on it like on any volume.
/// Asked twice for the same row, the first handle is returned.
#[tauri::command]
pub async fn open_host_source(
    state: State<'_, AppState>,
    path: String,
    expected_row_id: i64,
) -> Result<SourceInfo, String> {
    state.with_case(|_| ()).map_err(|e| e.to_string())?;
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let resolved = reopen_source_in_case(&owned_state, expected_row_id, &path)
            .map_err(|e| e.to_string())?;
        let described = |source_id: SourceId| -> Result<SourceInfo, String> {
            let stored = owned_state
                .get_source(source_id)
                .map_err(|e| e.to_string())?;
            Ok(to_source_info(
                source_id,
                stored.as_ref(),
                resolved.host_id,
                resolved.source_row_id,
                resolved.display_timezone.clone(),
            ))
        };
        for id in owned_state.sources_of_row(resolved.source_row_id) {
            if matches!(owned_state.mounted_filesystem(id), Some(Ok(_))) {
                return described(id);
            }
        }
        let fs = forensics_core::filesystem::host::HostFolderFs::open(std::path::Path::new(&path))
            .map_err(|e| e.to_string())?;
        let name = std::path::Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.clone());
        let source_id = owned_state.insert_source(Box::new(
            forensics_core::datasource::memory::BytesSource::placeholder(
                name.clone(),
                PathBuf::from(&path),
            ),
        ));
        owned_state.set_source_case_meta(
            source_id,
            resolved.host_id,
            resolved.source_row_id,
            resolved.display_timezone.clone(),
        );
        owned_state.cache_mounted_filesystem(source_id, Ok(Arc::new(fs)));
        crate::journal::source_opened(&owned_state, source_id, &name, "folder");
        described(source_id)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens an iPhone/iPad backup found in a volume (`ios_backup` source) as a
/// volume of its own: the device's file tree rebuilt from its `Manifest.db`
/// (`filesystem::ios_backup`). `parent_source_id` is the open volume that
/// holds the backup folder `folder`; like a host folder, the source is an
/// empty stand-in whose mounted filesystem is already in place. Asked twice
/// for the same row, the first handle is returned.
#[tauri::command]
pub async fn open_ios_backup(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    folder: String,
    expected_row_id: i64,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let parent_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;
        let (host_id, display_timezone, name) = owned_state
            .with_case(|case| {
                let conn = case.connection();
                if sources::find_ios_backup_id(conn, parent_row_id, &folder)?
                    != Some(expected_row_id)
                {
                    return Ok(None);
                }
                let (host_id, tz) = sources::host_and_timezone_of(conn, expected_row_id)?;
                let name = sources::list_sources(conn)?
                    .into_iter()
                    .find(|s| s.id == expected_row_id)
                    .map(|s| s.display_name)
                    .unwrap_or_default();
                Ok::<_, forensics_core::case::CaseError>(Some((host_id, tz, name)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "this backup is not part of the currently open case".to_string())?;
        let described = |source_id: SourceId| -> Result<SourceInfo, String> {
            let stored = owned_state
                .get_source(source_id)
                .map_err(|e| e.to_string())?;
            Ok(to_source_info(
                source_id,
                stored.as_ref(),
                host_id,
                expected_row_id,
                display_timezone.clone(),
            ))
        };
        for id in owned_state.sources_of_row(expected_row_id) {
            if matches!(owned_state.mounted_filesystem(id), Some(Ok(_))) {
                return described(id);
            }
        }
        let parent_fs =
            crate::commands::filesystem_commands::mount_volume(&owned_state, parent_source_id)?;
        let tried_with = newest_secret(&owned_state);
        let opened = open_backup(&owned_state, expected_row_id, parent_fs, &folder);
        // Locked (encrypted, no password of the case opens it): the volume is
        // still opened, so that the view can ask for the password.
        let refusal = match &opened {
            Err(e) if e.is_locked() => Some(e.to_string()),
            Err(e) => return Err(e.to_string()),
            Ok(_) => None,
        };
        let source_id = owned_state.insert_source(Box::new(
            forensics_core::datasource::memory::BytesSource::placeholder(
                name.clone(),
                PathBuf::from(&folder),
            ),
        ));
        owned_state.set_source_case_meta(
            source_id,
            host_id,
            expected_row_id,
            display_timezone.clone(),
        );
        owned_state.register_backup_opener(source_id, parent_source_id, folder.clone());
        match (opened, refusal) {
            (Ok(fs), _) => {
                crate::commands::filesystem_commands::keep_phone_keychain(
                    &owned_state,
                    source_id,
                    fs.as_ref(),
                );
                owned_state.cache_mounted_filesystem(source_id, Ok(fs));
            }
            (Err(_), Some(refusal)) => {
                owned_state.note_locked_volume(source_id, tried_with, refusal)
            }
            (Err(_), None) => {}
        }
        crate::journal::source_opened(&owned_state, source_id, &name, "ios_backup");
        described(source_id)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// "Ajouter une image disque…" (§5.3) — a separate menu entry from
/// "Ajouter un fichier…" so the resulting `backend_kind` (`raw_image`,
/// later E01/... as those formats land) is exactly what the user asked
/// for, not a guess made from the file's extension.
#[tauri::command]
pub async fn open_image(
    state: State<'_, AppState>,
    path: String,
    host: Option<HostChoiceDto>,
    expected_row_id: Option<i64>,
) -> Result<SourceInfo, String> {
    open_path_like(state, path, host, expected_row_id, OpenHint::Image).await
}

/// The reopen half of `open_path_like`: the currently open case must hold
/// `row_id` for `origin_path` (looked up in whichever case is open at that
/// moment, under its lock). Never inserts anything -- a reopen racing a
/// case switch fails instead of recording into the wrong case.
fn reopen_source_in_case(
    state: &AppState,
    row_id: i64,
    origin_path: &str,
) -> Result<ResolvedSource, forensics_core::ForensicsError> {
    state
        .with_case(
            |case| -> Result<Option<ResolvedSource>, forensics_core::case::CaseError> {
                let conn = case.connection();
                if sources::find_id(conn, Some(origin_path), None, None)? != Some(row_id) {
                    return Ok(None);
                }
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some(ResolvedSource {
                    host_id,
                    source_row_id: row_id,
                    display_timezone,
                }))
            },
        )??
        .ok_or_else(|| {
            forensics_core::ForensicsError::Unsupported(
                "this source is not part of the currently open case".into(),
            )
        })
}

/// What `record_source_in_case` resolves for a source, new or already
/// known: which host it's under, its own row id in the case's `source`
/// table (needed later by `set_source_timezone` to target the right row),
/// and its own timezone override if it already has one (always `None` for
/// a brand new source -- an override is only ever set after the fact, via
/// `set_source_timezone`, never at add time).
#[derive(Debug)]
pub(crate) struct ResolvedSource {
    pub host_id: i64,
    pub source_row_id: i64,
    pub display_timezone: Option<String>,
}

/// Attaches a source to the case's SQLite file and returns what it ended
/// up under. `host_choice: None` auto-names a new host after the source
/// (§6.4's original fallback, kept for callers with no explicit choice);
/// `Some(choice)` resolves through `hosts::resolve_host`. Shared by
/// `open_file` and `open_device` (`device_commands.rs`), including when
/// either is called to lazily reopen an already-known source (a click on a
/// locked node in `AddedSourcesTree`) — in that case the already-recorded source's own
/// host/timezone are returned via `sources::host_and_timezone_of`,
/// `host_choice` is ignored, and no duplicate row is inserted
/// (`sources::find_id`).
/// Refuses when the open case is no longer the one at `case_path` (another
/// was opened while a slow open ran): what was asked for the first is never
/// recorded in the second.
pub(crate) fn same_case(state: &AppState, case_path: &std::path::Path) -> Result<(), String> {
    match state.with_case(|c| c.path() == case_path) {
        Ok(true) => Ok(()),
        _ => Err("le cas a changé pendant l'ouverture : la source n'y est pas ajoutée".into()),
    }
}

pub(crate) fn record_source_in_case(
    state: &AppState,
    display_name: &str,
    backend_kind: &str,
    origin_path: Option<&str>,
    device_id: Option<&str>,
    host_choice: Option<hosts::HostChoice>,
) -> Result<ResolvedSource, forensics_core::ForensicsError> {
    state.with_case_retrying(|case| {
        let conn = case.connection();
        if let Some(existing_id) = sources::find_id(conn, origin_path, device_id, None)? {
            let (host_id, display_timezone) = sources::host_and_timezone_of(conn, existing_id)?;
            return Ok(ResolvedSource {
                host_id,
                source_row_id: existing_id,
                display_timezone,
            });
        }
        let host_id = match host_choice {
            Some(choice) => hosts::resolve_host(conn, choice)?,
            None => hosts::create_host(conn, display_name)?,
        };
        let source_row_id = sources::add_source(
            conn,
            &sources::NewSource {
                host_id,
                display_name,
                backend_kind,
                origin_path,
                device_id,
                ..Default::default()
            },
        )?;
        Ok(ResolvedSource {
            host_id,
            source_row_id,
            display_timezone: None,
        })
    })
}

/// Moves the case source `source_row_id` (and its whole persisted subtree)
/// to another host (§6.4) -- a source pinned under the wrong host (or one
/// that just needs splitting out of a host it shares with unrelated
/// evidence) without re-adding it. `host` resolves exactly like adding a
/// source does (`hosts::resolve_host`); returns the resolved host id, so
/// the caller knows it even when `host` was `{kind:"new", ...}`.
#[tauri::command]
pub fn move_source_to_host(
    state: State<'_, AppState>,
    source_row_id: i64,
    host: HostChoiceDto,
) -> Result<i64, String> {
    state
        .with_case_retrying(|case| {
            let conn = case.connection();
            let host_id = hosts::resolve_host(conn, host.as_host_choice())?;
            sources::move_to_host(conn, source_row_id, host_id)?;
            Ok(host_id)
        })
        .map_err(|e| e.to_string())
        .inspect(|host_id| crate::journal::source_moved_to_host(&state, source_row_id, *host_id))
}

// `async`: a secret added since may be tried on a locked volume here
// (BitLocker, LUKS key derivations) -- never on the window's thread.
#[tauri::command(async)]
pub fn get_source_info(
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<SourceInfo, String> {
    let source = state.get_source(source_id).map_err(|e| e.to_string())?;
    let host_id = state
        .get_source_host(source_id)
        .map_err(|e| e.to_string())?;
    let source_row_id = state
        .get_source_case_row_id(source_id)
        .map_err(|e| e.to_string())?;
    let display_timezone = state.get_source_timezone(source_id).flatten();
    retry_if_locked(&state, source_id);
    let mut info = to_source_info(
        source_id,
        source.as_ref(),
        host_id,
        source_row_id,
        display_timezone,
    );
    fill_bitlocker(&state, &mut info);
    Ok(info)
}

/// Opens a disk image's partition (§5.3, "traiter les images de disques
/// comme les disques physiques") as its own addressable source: a byte-range
/// view over the already-open parent image, never a fresh privileged open --
/// unlike a physical device's volume, a partition inside an image has no OS
/// handle of its own, it is only ever an offset+size within a source that's
/// already being read. The case row for this partition must already exist
/// (`record_partition_children` creates it at discovery time, right after
/// the image itself was opened) — this only looks it up, via
/// `sources::find_partition_child_id`, mirroring how `open_file`/
/// `open_device` resolve an already-known source's host/timezone rather
/// than inserting a fresh row on every reopen.
#[tauri::command]
pub async fn open_partition(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    offset: u64,
    size: u64,
    display_name: String,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let parent = owned_state
            .get_source(parent_source_id)
            .map_err(|e| e.to_string())?;
        let parent_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;

        // A partition of a PlayStation 4's disk: told by its entry in the disk's GPT.
        let ps4_first_lba = forensics_core::crypto::ps4::partition_at(parent.as_ref(), offset);
        let view: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(
            forensics_core::datasource::partition_view::PartitionViewSource::new(
                parent,
                offset,
                size,
                display_name.clone(),
            ),
        );
        let found = owned_state
            .with_case(|case| {
                let conn = case.connection();
                let Some(row_id) = sources::find_partition_child_id(conn, parent_row_id, offset)?
                else {
                    return Ok::<_, forensics_core::case::CaseError>(None);
                };
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some((row_id, host_id, display_timezone)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (row_id, host_id, display_timezone) =
            found.ok_or_else(|| "partition not recorded in case".to_string())?;
        let (view, locked, bitlocker_info) = match ps4_first_lba {
            // Kept as its raw bytes, the decrypted view mounted (`attach_ps4` below).
            Some(_) => (view, false, None),
            None => maybe_unlock_bitlocker(&owned_state, view, row_id),
        };
        let source_id = owned_state.insert_source_arc(view);
        crate::journal::source_opened(&owned_state, source_id, &display_name, "partition");

        let mut bitlocker_info = bitlocker_info;
        if let Some(unlock) = bitlocker_info
            .as_mut()
            .and_then(|i| i.unlocked_with.as_mut())
        {
            record_unlock(&owned_state, row_id, &display_name, unlock);
        }
        owned_state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());
        if let Some(first_lba) = ps4_first_lba {
            attach_ps4(&owned_state, source_id, row_id, &display_name, first_lba);
        }

        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        let mut info = to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone,
        );
        if bitlocker_info.is_some() || locked {
            // Registered as its decrypted view already: nothing else to mount.
            owned_state.set_bitlocker(
                source_id,
                crate::state::BitLockerState {
                    decrypted: None,
                    info: bitlocker_info,
                    locked,
                    secrets_tried: newest_secret(&owned_state),
                    ps4_first_lba: None,
                },
            );
        }
        fill_bitlocker(&owned_state, &mut info);
        Ok(info)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A source whose whole content is a BitLocker volume -- an image with no
/// partition table, a volume opened as a device (a BitLocker To Go key) --
/// unlocked with the case's secrets like a partition (`open_partition`),
/// but kept registered as its raw bytes: the decrypted view is only what
/// its filesystem is mounted on (`AppState::volume_source`). A no-op for
/// anything else (one 512-byte signature check).
pub(crate) fn attach_bitlocker(state: &AppState, source_id: SourceId, row_id: i64, name: &str) {
    use forensics_core::crypto::bitlocker::BitLockerProvider;
    use forensics_core::crypto::{DecryptionProvider, EncryptionKind};
    let Ok(raw) = state.get_source(source_id) else {
        return;
    };
    // A PS4/PS5 "USB extended storage": its key is on the disk, no secret needed.
    if let Some(open) = forensics_core::crypto::ps4::extended_storage(raw.clone()) {
        state.set_bitlocker(
            source_id,
            crate::state::BitLockerState {
                decrypted: Some(open),
                info: None,
                locked: false,
                secrets_tried: newest_secret(state),
                ps4_first_lba: None,
            },
        );
        return;
    }
    if BitLockerProvider.detect(raw.as_ref()) != Some(EncryptionKind::BitLocker)
        && !forensics_core::crypto::luks::detect(raw.as_ref())
    {
        return;
    }
    let (view, locked, mut info) = maybe_unlock_bitlocker(state, raw, row_id);
    // A clear key is no secret of the case: nothing to record.
    if let Some(unlock) = info
        .as_mut()
        .and_then(|i| i.unlocked_with.as_mut())
        .filter(|u| u.kind != "clear_key" && u.secret_id != 0)
    {
        record_unlock(state, row_id, name, unlock);
    }
    state.set_bitlocker(
        source_id,
        crate::state::BitLockerState {
            decrypted: (!locked).then_some(view),
            info,
            locked,
            secrets_tried: newest_secret(state),
            ps4_first_lba: None,
        },
    );
}

/// A partition of a PlayStation 4's disk (`crypto::ps4`), starting at sector
/// `first_lba` of its disk, decrypted with the first EAP HDD key of the case's
/// secrets that shows a filesystem behind it -- a key file (its 32 bytes) or a
/// password (64 hexadecimal digits); the one that opened it last time first. Kept
/// registered as its raw bytes, the decrypted view what is mounted
/// (`AppState::volume_source`); locked while no key opens it.
pub(crate) fn attach_ps4(
    state: &AppState,
    source_id: SourceId,
    row_id: i64,
    name: &str,
    first_lba: u64,
) {
    use forensics_core::crypto::ps4;
    let Ok(raw) = state.get_source(source_id) else {
        return;
    };
    let (mut secrets, last) = state
        .with_case(|case| {
            let conn = case.connection();
            let last = forensics_core::case::source_unlocks::current_unlock(conn, row_id)
                .ok()
                .flatten()
                .map(|u| u.secret_id);
            (
                forensics_core::case::secrets::list_secrets(conn).unwrap_or_default(),
                last,
            )
        })
        .unwrap_or_default();
    secrets.sort_by_key(|row| Some(row.id) != last);
    let mut opened = None;
    for row in secrets {
        if row.kind != "password" && row.kind != "keyfile" {
            continue;
        }
        let Some(key) = ps4::key_of_secret(&row.secret_data) else {
            continue;
        };
        if let Some(view) = ps4::unlock(raw.clone(), first_lba, &key) {
            let mut unlock = BitLockerUnlockDto {
                kind: row.kind,
                label: row.label,
                recorded_on: None,
                secret_id: row.id,
            };
            record_unlock(state, row_id, name, &mut unlock);
            opened = Some(view);
            break;
        }
    }
    if opened.is_none() {
        // What was typed on the volume for this session only.
        opened = forensics_core::crypto::document_passwords::session()
            .iter()
            .filter_map(|typed| ps4::key_of_secret(typed.as_bytes()))
            .find_map(|key| ps4::unlock(raw.clone(), first_lba, &key));
    }
    let locked = opened.is_none();
    state.set_bitlocker(
        source_id,
        crate::state::BitLockerState {
            decrypted: opened,
            info: None,
            locked,
            secrets_tried: newest_secret(state),
            ps4_first_lba: Some(first_lba),
        },
    );
}

/// [`attach_ps4`] for a partition the OS lists on its own (`/dev/disk5s27`,
/// `/dev/sdb27`), told by the type the OS gives its GPT entry -- never by opening
/// its disk, which unmounts the disk's volumes on macOS; that disk is opened only
/// for a PS4 partition, to find where on it the partition starts. A no-op for any
/// other device.
pub(crate) fn attach_ps4_device(
    state: &AppState,
    source_id: SourceId,
    row_id: i64,
    name: &str,
    device_id: &str,
) {
    use forensics_core::crypto::ps4;
    use forensics_core::datasource::device_enum;
    use forensics_core::datasource::provider::OpenHint;
    let is_ps4 = device_enum::partition_type_guid(device_id)
        .is_some_and(|guid| ps4::is_ps4_type_guid(&guid));
    if !is_ps4 {
        return;
    }
    let Ok(raw) = state.get_source(source_id) else {
        return;
    };
    let first_lba = device_enum::physical_disks_of_device(device_id)
        .and_then(|disks| disks.into_iter().next())
        .filter(|disk| disk != device_id)
        .and_then(|disk| state.provider_registry().open(OpenHint::Device(disk)).ok())
        .and_then(|disk| ps4::locate_on_disk(disk.as_ref(), raw.as_ref()));
    if first_lba.is_none() {
        tracing::warn!("PS4 partition {device_id}: its place on its disk was not found");
    }
    attach_ps4(state, source_id, row_id, name, first_lba.unwrap_or(0));
}

/// Whether `text`, typed on the locked BitLocker or LUKS volume `source_id`,
/// opens it: a BitLocker recovery key when it has one's shape, else a
/// password. `None`: the source is neither. When it opens, it joins the
/// case's secrets with `remember` (then the volume is opened the ordinary
/// way, which records the secret as what opened it), else the volume stays
/// open for this session only. A wrong one is kept nowhere.
pub(crate) fn try_locked_volume_secret(
    state: &AppState,
    source_id: SourceId,
    text: &str,
    remember: bool,
) -> Option<Result<bool, String>> {
    use forensics_core::crypto::bitlocker::{info as bitlocker_info, keys, BitLockerProvider};
    use forensics_core::crypto::{DecryptionProvider, EncryptionKind, Secret};
    let raw = state.get_source(source_id).ok()?;
    if let Some(first_lba) = state.bitlocker(source_id).and_then(|b| b.ps4_first_lba) {
        return Some(try_ps4_key(
            state, source_id, raw, first_lba, text, remember,
        ));
    }
    let bitlocker = BitLockerProvider.detect(raw.as_ref()) == Some(EncryptionKind::BitLocker);
    if !bitlocker && !forensics_core::crypto::luks::detect(raw.as_ref()) {
        return None;
    }
    let kind = if bitlocker && keys::validate_recovery_key(text).is_ok() {
        "recovery_key"
    } else {
        "password"
    };
    let opened = if !bitlocker {
        match forensics_core::crypto::luks::unlock(raw.clone(), text) {
            Ok(open) => open,
            Err(e) => return Some(Err(e.to_string())),
        }
    } else {
        let secret = if kind == "recovery_key" {
            Secret::recovery_key(text.to_string())
        } else {
            Secret::password(text.to_string())
        };
        BitLockerProvider.unlock(raw.clone(), &secret).ok()
    };
    let Some(view) = opened else {
        return Some(Ok(false));
    };
    // Proven: kept, and the volume set open now -- the ordinary unlock would
    // first try every secret of the case again, each a slow derivation.
    let mut unlock = BitLockerUnlockDto {
        kind: kind.to_string(),
        label: text.to_string(),
        recorded_on: None,
        secret_id: 0,
    };
    if remember {
        let added = state.with_case_retrying(|case| {
            forensics_core::case::secrets::add_secret(
                case.connection(),
                kind,
                text,
                text.as_bytes(),
            )
        });
        match added {
            Ok(id) => {
                crate::journal::case_secret_added(state, id, kind);
                unlock.secret_id = id;
                let row = state.get_source_case_row_id(source_id).unwrap_or(-1);
                let name = raw.metadata().display_name.clone();
                record_unlock(state, row, &name, &mut unlock);
            }
            Err(e) => return Some(Err(e.to_string())),
        }
    } else {
        // Tried again, after the case's secrets, when the source is reopened.
        forensics_core::crypto::document_passwords::add_session(text.to_string());
    }
    let mut info: Option<BitLockerInfoDto> = bitlocker
        .then(|| bitlocker_info::describe(raw.as_ref()).ok().map(Into::into))
        .flatten();
    if let Some(i) = info.as_mut() {
        i.unlocked_with = Some(unlock);
    }
    state.set_bitlocker(
        source_id,
        crate::state::BitLockerState {
            decrypted: Some(view),
            info,
            locked: false,
            secrets_tried: newest_secret(state),
            ps4_first_lba: None,
        },
    );
    Some(Ok(true))
}

/// [`try_locked_volume_secret`] on a PS4 partition: `text` is the EAP HDD key in
/// hexadecimal, kept as a password when it opens the partition and `remember`.
fn try_ps4_key(
    state: &AppState,
    source_id: SourceId,
    raw: Arc<dyn DataSource>,
    first_lba: u64,
    text: &str,
    remember: bool,
) -> Result<bool, String> {
    use forensics_core::crypto::ps4;
    let Some(key) = ps4::key_of_secret(text.as_bytes()) else {
        return Ok(false);
    };
    let Some(view) = ps4::unlock(raw.clone(), first_lba, &key) else {
        return Ok(false);
    };
    if remember {
        let id = state
            .with_case_retrying(|case| {
                forensics_core::case::secrets::add_secret(
                    case.connection(),
                    "password",
                    "PS4 EAP HDD key",
                    text.trim().as_bytes(),
                )
            })
            .map_err(|e| e.to_string())?;
        crate::journal::case_secret_added(state, id, "password");
        let mut unlock = BitLockerUnlockDto {
            kind: "password".into(),
            label: "PS4 EAP HDD key".into(),
            recorded_on: None,
            secret_id: id,
        };
        let row = state.get_source_case_row_id(source_id).unwrap_or(-1);
        let name = raw.metadata().display_name.clone();
        record_unlock(state, row, &name, &mut unlock);
    } else {
        forensics_core::crypto::document_passwords::add_session(text.trim().to_string());
    }
    state.set_bitlocker(
        source_id,
        crate::state::BitLockerState {
            decrypted: Some(view),
            info: None,
            locked: false,
            secrets_tried: newest_secret(state),
            ps4_first_lba: Some(first_lba),
        },
    );
    Ok(true)
}

/// The newest secret of the case's trousseau (`0`: none).
pub(crate) fn newest_secret(state: &AppState) -> i64 {
    state
        .with_case(|case| forensics_core::case::secrets::newest_secret_id(case.connection()))
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0)
}

/// A source still locked is tried again -- once a secret was added to the
/// case since its last try (each wrong password costs a deliberately slow
/// key derivation: never repeated for nothing). What lets "add the secret,
/// then Recharger" work on a source opened earlier in the session. Returns
/// whether it is still locked.
pub(crate) fn retry_if_locked(state: &AppState, source_id: SourceId) -> bool {
    let Some(b) = state.bitlocker(source_id) else {
        return false;
    };
    if !b.locked {
        return false;
    }
    if newest_secret(state) <= b.secrets_tried {
        return true;
    }
    let row = state.get_source_case_row_id(source_id).unwrap_or(-1);
    let name = state
        .get_source(source_id)
        .map(|s| s.metadata().display_name.clone())
        .unwrap_or_default();
    match b.ps4_first_lba {
        Some(first_lba) => attach_ps4(state, source_id, row, &name, first_lba),
        None => attach_bitlocker(state, source_id, row, &name),
    }
    state.bitlocker(source_id).is_some_and(|b| b.locked)
}

/// `info`'s BitLocker fields from what the source's opening found.
pub(crate) fn fill_bitlocker(state: &AppState, info: &mut SourceInfo) {
    if let Some(b) = state.bitlocker(info.source_id) {
        info.locked = b.locked;
        info.bitlocker_info = b.info;
    }
}

/// The phone backup in `folder` of `parent_fs`, case row `row_id`: the
/// password recorded as opening it is tried first (each wrong one costs a slow
/// derivation, and a case's trousseau can hold thousands), and the one that
/// opens it is recorded (`case::source_unlocks`, journaled when it is new) --
/// a password typed for the session only, in no secret, is not.
pub(crate) fn open_backup(
    state: &AppState,
    row_id: i64,
    parent_fs: Arc<dyn forensics_core::filesystem::FileSystem>,
    folder: &str,
) -> Result<Arc<dyn forensics_core::filesystem::FileSystem>, forensics_core::error::ForensicsError>
{
    use forensics_core::case::{secrets, source_unlocks, CaseError};
    // A Cellebrite UFED extraction's backup: its `.ufd` says the password UFED gave it, which joins the
    // case's secrets (a password found in the clear), and the dump's other folders are grafted in.
    let ufed = ufed_of(state, row_id, folder);
    if let Some(password) = ufed.as_ref().and_then(|(u, _)| u.backup_password()) {
        let added = state.with_case_retrying(|case| {
            let conn = case.connection();
            let n = secrets::add_discovered_passwords(conn, &[password.to_string()])?;
            if n > 0 {
                secrets::publish_passwords(conn);
            }
            Ok(())
        });
        if let Err(e) = added {
            tracing::warn!("UFED backup password not added to the secrets: {e}");
        }
    }
    let recorded = state
        .with_case(|case| {
            let conn = case.connection();
            let Some(u) = source_unlocks::current_unlock(conn, row_id)? else {
                return Ok(None);
            };
            // A secret deleted since is not tried.
            Ok::<_, CaseError>(
                secrets::list_secrets(conn)?
                    .into_iter()
                    .find(|s| s.id == u.secret_id && s.kind == "password")
                    .and_then(|s| String::from_utf8(s.secret_data).ok()),
            )
        })
        .ok()
        .and_then(Result::ok)
        .flatten();
    let first = recorded.clone().or_else(|| {
        ufed.as_ref()
            .and_then(|(u, _)| u.backup_password().map(str::to_string))
    });
    let fs = forensics_core::filesystem::ios_backup::IosBackupFs::open_preferring(
        Arc::clone(&parent_fs),
        folder,
        first.as_deref(),
    )?;
    if let Some(password) = fs.password().filter(|p| Some(*p) != recorded.as_deref()) {
        let found = state.with_case_retrying(|case| {
            let conn = case.connection();
            let Some(secret) = secrets::list_secrets(conn)?
                .into_iter()
                .find(|s| s.kind == "password" && s.secret_data == password.as_bytes())
            else {
                return Ok(None);
            };
            let new = source_unlocks::record_unlock(conn, row_id, secret.id)?;
            let name = sources::list_sources(conn)?
                .into_iter()
                .find(|s| s.id == row_id)
                .map(|s| s.display_name)
                .unwrap_or_default();
            Ok(Some((new, secret.id, name)))
        });
        if let Ok(Some((true, secret_id, name))) = found {
            crate::journal::source_unlocked(state, row_id, &name, "password", secret_id);
        }
    }
    Ok(match ufed {
        Some((ufd, root)) => ufed_volume(fs, parent_fs, &ufd, &root),
        None => Arc::new(fs),
    })
}

/// The `.ufd` of the UFED dump a backup (`folder` of its parent source's volume) is in, and the dump's root
/// folder in that volume: the backup is `<root>/Backup Service/<UDID>/Snapshot`, the parent source a ZIP that
/// a `.ufd` beside it names as its dump.
fn ufed_of(
    state: &AppState,
    row_id: i64,
    folder: &str,
) -> Option<(forensics_core::filesystem::ufed::Ufd, String)> {
    let (before, _) = folder.rsplit_once("/Backup Service/")?;
    if !folder.ends_with("/Snapshot") {
        return None;
    }
    let zip = state
        .with_case(|case| {
            let list = sources::list_sources(case.connection()).ok()?;
            let parent = list.iter().find(|s| s.id == row_id)?.parent_id?;
            list.into_iter().find(|s| s.id == parent)?.origin_path
        })
        .ok()
        .flatten()?;
    let ufd = forensics_core::filesystem::ufed::beside(std::path::Path::new(&zip))?;
    let root = if before.is_empty() { "/" } else { before };
    Some((ufd, root.to_string()))
}

/// The phone a UFED dump rebuilds: the backup's device tree, the `Media` folder AFC read grafted where the
/// phone keeps it, the lockdown values and the shared documents under `/_UFED`.
fn ufed_volume(
    backup: forensics_core::filesystem::ios_backup::IosBackupFs,
    dump: Arc<dyn forensics_core::filesystem::FileSystem>,
    ufd: &forensics_core::filesystem::ufed::Ufd,
    root: &str,
) -> Arc<dyn forensics_core::filesystem::FileSystem> {
    use forensics_core::filesystem::ufed::{Graft, Grafted};
    use forensics_core::filesystem::FileSystem;
    let mut info = match backup.info() {
        Ok(i) => i,
        Err(_) => return Arc::new(backup),
    };
    info.fs_type = format!("{} + UFED", info.fs_type);
    info.properties.extend(ufd.properties());
    let at = |dir: &str| format!("{}/{dir}", root.trim_end_matches('/'));
    let grafts = [
        ("AFC Service", "/private/var/mobile/Media"),
        ("Lockdown Service", "/_UFED/Lockdown Service"),
        ("Applications", "/_UFED/Applications"),
    ]
    .into_iter()
    .filter(|(dir, _)| dump.read_dir(&at(dir)).is_ok())
    .map(|(dir, to)| Graft {
        at: to.to_string(),
        fs: Arc::clone(&dump),
        dir: at(dir),
    })
    .collect();
    Arc::new(Grafted::new(Some(Arc::new(backup)), grafts, info))
}

/// Records in the case which secret unlocked `row_id` (journaled when it's
/// new) and fills in when that was first recorded. Best effort: the volume
/// is open either way.
fn record_unlock(state: &AppState, row_id: i64, name: &str, unlock: &mut BitLockerUnlockDto) {
    use forensics_core::case::source_unlocks;
    let secret_id = unlock.secret_id;
    let recorded = state.with_case_retrying(|case| {
        let conn = case.connection();
        let new = source_unlocks::record_unlock(conn, row_id, secret_id)?;
        let current = source_unlocks::current_unlock(conn, row_id)?;
        Ok::<_, forensics_core::case::CaseError>((new, current))
    });
    if let Ok((new, current)) = recorded {
        if new {
            crate::journal::source_unlocked(state, row_id, name, &unlock.kind, unlock.secret_id);
        }
        unlock.recorded_on = current.map(|c| c.unlocked_on);
    }
}

/// Tries every password/recovery-key/BEK secret in the case's trousseau
/// (`case::secrets`, managed via the "Source" menu's "Secrets du cas…")
/// against `view` -- the one recorded as opening this volume last time
/// first, then in the order they were added -- returning the first
/// successful unlock. Not a BitLocker volume at all (by far the common
/// case): returns `view` unchanged, `locked: false`, after one cheap
/// 512-byte signature check. A BitLocker volume none of the stored
/// secrets open: also returns `view` unchanged (still the raw encrypted
/// partition -- its filesystem simply won't mount, same as any partition
/// with no recognized filesystem), but `locked: true`, so the tree can
/// show it as such and the case owner knows to add the right secret and
/// reopen it.
fn maybe_unlock_bitlocker(
    state: &AppState,
    view: std::sync::Arc<dyn DataSource>,
    row_id: i64,
) -> (
    std::sync::Arc<dyn DataSource>,
    bool,
    Option<BitLockerInfoDto>,
) {
    use forensics_core::crypto::bitlocker::{info as bitlocker_info, BitLockerProvider};
    use forensics_core::crypto::{DecryptionProvider, EncryptionKind, Secret};

    let provider = BitLockerProvider;
    if provider.detect(view.as_ref()) != Some(EncryptionKind::BitLocker) {
        // Not BitLocker: LUKS (Linux), opened with the case's pass phrases, or untouched --
        // and locked, for the interface, while none of them opens it.
        let (view, locked) = maybe_unlock_luks(state, view, row_id);
        return (view, locked, None);
    }
    // Read before any unlock attempt -- once unlocked, `view` is replaced by
    // the decrypted filesystem's own bytes, which no longer carry the FVE
    // signature/metadata `describe` looks for.
    let mut bitlocker_info: Option<BitLockerInfoDto> =
        bitlocker_info::describe(view.as_ref()).ok().map(Into::into);

    // A suspended BitLocker (or one not yet activated: Windows' "device
    // encryption" before its key is backed up) keeps its key in the clear: it
    // opens with no secret at all, and none of the trousseau's would.
    if let Ok(unlocked) = provider.unlock(view.clone(), &Secret::clear_key()) {
        if let Some(info) = bitlocker_info.as_mut() {
            info.unlocked_with = Some(BitLockerUnlockDto {
                kind: "clear_key".into(),
                label: String::new(),
                recorded_on: None,
                secret_id: 0,
            });
        }
        return (unlocked, false, bitlocker_info);
    }

    // The secret that opened this volume last time first: each wrong
    // password costs a deliberately slow key derivation.
    let (mut secrets, last) = state
        .with_case(|case| {
            let conn = case.connection();
            let last = forensics_core::case::source_unlocks::current_unlock(conn, row_id)
                .ok()
                .flatten()
                .map(|u| u.secret_id);
            (
                forensics_core::case::secrets::list_secrets(conn).unwrap_or_default(),
                last,
            )
        })
        .unwrap_or_default();
    secrets.sort_by_key(|row| Some(row.id) != last);

    for row in secrets {
        let secret = match row.kind.as_str() {
            "password" => Secret::password(String::from_utf8_lossy(&row.secret_data).into_owned()),
            "recovery_key" => {
                Secret::recovery_key(String::from_utf8_lossy(&row.secret_data).into_owned())
            }
            "bek" => Secret::external_key(row.secret_data.clone()),
            _ => continue,
        };
        if let Ok(unlocked) = provider.unlock(view.clone(), &secret) {
            if let Some(info) = bitlocker_info.as_mut() {
                info.unlocked_with = Some(BitLockerUnlockDto {
                    kind: row.kind,
                    label: row.label,
                    recorded_on: None,
                    secret_id: row.id,
                });
            }
            return (unlocked, false, bitlocker_info);
        }
    }
    // What was typed on the volume for this session only (`try_locked_volume_secret`).
    for typed in forensics_core::crypto::document_passwords::session() {
        let (kind, secret) =
            if forensics_core::crypto::bitlocker::keys::validate_recovery_key(&typed).is_ok() {
                ("recovery_key", Secret::recovery_key(typed.clone()))
            } else {
                ("password", Secret::password(typed.clone()))
            };
        if let Ok(unlocked) = provider.unlock(view.clone(), &secret) {
            if let Some(info) = bitlocker_info.as_mut() {
                info.unlocked_with = Some(BitLockerUnlockDto {
                    kind: kind.into(),
                    label: typed,
                    recorded_on: None,
                    secret_id: 0,
                });
            }
            return (unlocked, false, bitlocker_info);
        }
    }
    (view, true, bitlocker_info)
}

/// A LUKS volume (Linux disk encryption) opened with the case's pass phrases -- the one that
/// opened it last time first (each wrong one costs a deliberately slow key derivation) -- as
/// its decrypted view; anything else, or a volume no pass phrase opens, is returned as it was
/// (`locked: true`, like a BitLocker volume: add the pass phrase to the case's secrets and
/// the source is tried again). One 8-byte signature check for a source that is not LUKS.
fn maybe_unlock_luks(
    state: &AppState,
    view: std::sync::Arc<dyn DataSource>,
    row_id: i64,
) -> (std::sync::Arc<dyn DataSource>, bool) {
    if !forensics_core::crypto::luks::detect(view.as_ref()) {
        return (view, false);
    }
    let (mut secrets, last) = state
        .with_case(|case| {
            let conn = case.connection();
            let last = forensics_core::case::source_unlocks::current_unlock(conn, row_id)
                .ok()
                .flatten()
                .map(|u| u.secret_id);
            (
                forensics_core::case::secrets::list_secrets(conn).unwrap_or_default(),
                last,
            )
        })
        .unwrap_or_default();
    secrets.sort_by_key(|row| Some(row.id) != last);
    for row in secrets {
        // A pass phrase, or a key file's content (`crypttab`): bytes a key slot takes.
        if row.kind != "password" && row.kind != "keyfile" {
            continue;
        }
        match forensics_core::crypto::luks::unlock_key(view.clone(), &row.secret_data) {
            Ok(Some(open)) => {
                let mut unlock = BitLockerUnlockDto {
                    kind: row.kind,
                    label: row.label,
                    recorded_on: None,
                    secret_id: row.id,
                };
                record_unlock(state, row_id, "LUKS volume", &mut unlock);
                return (open, false);
            }
            Ok(None) => {}
            // A header this reader cannot use (an unsupported cipher): said once, the other
            // pass phrases would say the same, and no secret will ever open it -- not
            // marked locked (a pass phrase would change nothing); `mount_volume`'s
            // refusal says so.
            Err(e) => {
                tracing::warn!("LUKS volume not opened: {e}");
                return (view, false);
            }
        }
    }
    // What was typed on the volume for this session only.
    for typed in forensics_core::crypto::document_passwords::session() {
        if let Ok(Some(open)) = forensics_core::crypto::luks::unlock(view.clone(), &typed) {
            return (open, false);
        }
    }
    (view, true)
}

/// Opens a VSS shadow copy as its own addressable source: a full
/// [`forensics_core::vss::VssSnapshotSource`] reconstructed from the
/// already-open parent partition's image, `store_guid`-selected. Mirrors
/// `open_partition` in every way that matters (the case row already exists
/// from `record_partition_children`, this only looks it up via
/// `sources::find_vss_snapshot_id`) -- the one difference is what gets
/// constructed: a reconstructed volume instead of a plain byte-range view.
/// From here on it behaves exactly like any other NTFS volume:
/// `mount_volume` mounts these reconstructed bytes with no changes needed
/// in `filesystem::ntfs` at all.
#[tauri::command]
pub async fn open_vss_snapshot(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    partition_offset: u64,
    store_guid: String,
    display_name: String,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let parent = owned_state
            .get_source(parent_source_id)
            .map_err(|e| e.to_string())?;
        let parent_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;

        let snapshot = forensics_core::vss::VssSnapshotSource::new(
            parent,
            partition_offset,
            &store_guid,
            display_name.clone(),
        )
        .map_err(|e| e.to_string())?;
        let source_id = owned_state.insert_source(Box::new(snapshot));
        crate::journal::source_opened(&owned_state, source_id, &display_name, "vss_snapshot");

        let found = owned_state
            .with_case(|case| {
                let conn = case.connection();
                // `parent_row_id` is the *image's* row -- a shadow copy is
                // recorded one level deeper, under its own NTFS partition
                // (`record_partition_children`'s own nesting), so the
                // partition's row has to be resolved first.
                let Some(partition_row_id) =
                    sources::find_partition_child_id(conn, parent_row_id, partition_offset)?
                else {
                    return Ok::<_, forensics_core::case::CaseError>(None);
                };
                let Some(row_id) =
                    sources::find_vss_snapshot_id(conn, partition_row_id, &store_guid)?
                else {
                    return Ok(None);
                };
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some((row_id, host_id, display_timezone)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (row_id, host_id, display_timezone) =
            found.ok_or_else(|| "shadow copy not recorded in case".to_string())?;
        owned_state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());

        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        Ok(to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens a local APFS snapshot as its own addressable source (e.g. a Big
/// Sur+ system volume's sealed `com.apple.os.update-...`): a real
/// [`forensics_core::apfs::ApfsVolumeSource`] built via `new_snapshot`
/// rather than `new`, `xid`-selected. Mirrors `open_apfs_volume` in every
/// way that matters, one nesting level deeper: the case row already exists
/// from `record_partition_children`'s own recursion into
/// `apfs_volumes[].snapshots`, resolved here via `sources::
/// find_apfs_snapshot_id` -- but `parent_source_id` is the *image's*
/// runtime id (an `ApfsVolumeSource` always reads through the whole image,
/// container-offset-adjusted, never through an opened volume, which has no
/// linear byte range of its own to open anything through), so both the
/// container partition's and the APFS volume's own case rows have to be
/// resolved first.
#[tauri::command]
pub async fn open_apfs_snapshot(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    partition_offset: u64,
    volume_uuid: String,
    xid: String,
    display_name: String,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let xid: u64 = xid
            .parse()
            .map_err(|_| "invalid snapshot transaction id".to_string())?;
        let parent = owned_state
            .get_source(parent_source_id)
            .map_err(|e| e.to_string())?;
        let parent_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;

        let snapshot = forensics_core::apfs::ApfsVolumeSource::new_snapshot(
            parent,
            partition_offset,
            &volume_uuid,
            xid,
            display_name.clone(),
        )
        .map_err(|e| e.to_string())?;
        let source_id = owned_state.insert_source(Box::new(snapshot));
        crate::journal::source_opened(&owned_state, source_id, &display_name, "apfs_snapshot");

        let found = owned_state
            .with_case(|case| {
                let conn = case.connection();
                let Some(partition_row_id) =
                    sources::find_partition_child_id(conn, parent_row_id, partition_offset)?
                else {
                    return Ok::<_, forensics_core::case::CaseError>(None);
                };
                let Some(volume_row_id) =
                    sources::find_apfs_volume_id(conn, partition_row_id, &volume_uuid)?
                else {
                    return Ok(None);
                };
                let Some(row_id) =
                    sources::find_apfs_snapshot_id(conn, volume_row_id, &xid.to_string())?
                else {
                    return Ok(None);
                };
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some((row_id, host_id, display_timezone)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (row_id, host_id, display_timezone) =
            found.ok_or_else(|| "snapshot not recorded in case".to_string())?;
        owned_state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());

        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        Ok(to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens an LVM logical volume as a real source. `parent_source_id` is the
/// **image's** runtime id (an LV's own `lvm::LvSource` always reads through
/// the whole image, offset-adjusted, exactly like `VssSnapshotSource` does
/// -- never through an opened partition), and `pv_offset` is `0` for a
/// physical volume with no partition table or a partition's own start for
/// one nested inside a partition typed `Linux LVM`.
///
/// The LV's own case row nests under whichever of those two the caller
/// (`record_lvm_children`) actually recorded it under -- resolved here by
/// trying the partition first (`find_partition_child_id`) and falling back
/// to the image's own row when there is none, rather than requiring the
/// frontend to say which case applies. Learned from `open_vss_snapshot`'s
/// own bug: never assume a child's row sits directly under the id the
/// frontend happens to pass in.
#[tauri::command]
pub async fn open_lv(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    pv_offset: u64,
    lv_uuid: String,
    display_name: String,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let parent = owned_state
            .get_source(parent_source_id)
            .map_err(|e| e.to_string())?;
        let image_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;

        let lv =
            forensics_core::lvm::LvSource::new(parent, pv_offset, &lv_uuid, display_name.clone())
                .map_err(|e| e.to_string())?;
        let source_id = owned_state.insert_source(Box::new(lv));
        crate::journal::source_opened(&owned_state, source_id, &display_name, "lv");

        let found = owned_state
            .with_case(|case| {
                let conn = case.connection();
                let lv_parent_row_id =
                    match sources::find_partition_child_id(conn, image_row_id, pv_offset)? {
                        Some(partition_row_id) => partition_row_id,
                        None => image_row_id,
                    };
                let Some(row_id) = sources::find_lv_id(conn, lv_parent_row_id, &lv_uuid)? else {
                    return Ok::<_, forensics_core::case::CaseError>(None);
                };
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some((row_id, host_id, display_timezone)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (row_id, host_id, display_timezone) =
            found.ok_or_else(|| "logical volume not recorded in case".to_string())?;
        owned_state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());

        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        Ok(to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One other state of a virtual machine disk (§5.4 snapshots, see
/// `forensics_core::datasource::vdisk::snapshots`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VmSnapshotDto {
    pub key: String,
    pub name: String,
    pub created: Option<String>,
    /// `earlier` | `later` | `internal`.
    pub kind: &'static str,
    pub size_bytes: u64,
}

/// The snapshots of the virtual machine disk open as `source_id` (none for
/// any other source). Off the shared command pool: it opens the chain and
/// looks at the files beside the image.
#[tauri::command]
pub async fn list_vm_snapshots(
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<Vec<VmSnapshotDto>, String> {
    let source = state.get_source(source_id).map_err(|e| e.to_string())?;
    let Some(path) = source.metadata().origin_path.clone() else {
        return Ok(Vec::new());
    };
    tauri::async_runtime::spawn_blocking(move || {
        Ok(forensics_core::datasource::vdisk::snapshots(&path)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|s| VmSnapshotDto {
                key: s.key,
                name: s.name,
                created: s.created,
                kind: s.kind.as_str(),
                size_bytes: s.size,
            })
            .collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens snapshot `key` of the virtual machine disk open as
/// `parent_source_id`, as a disk of its own -- its case row already
/// recorded under the image's (`record_vm_snapshot_children`).
#[tauri::command]
pub async fn open_vm_snapshot(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    key: String,
    display_name: String,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let parent = owned_state
            .get_source(parent_source_id)
            .map_err(|e| e.to_string())?;
        let path = parent
            .metadata()
            .origin_path
            .clone()
            .ok_or_else(|| "image sans chemin d'origine".to_string())?;
        let image_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;
        let disk = forensics_core::datasource::vdisk::open_snapshot(&path, &key)
            .map_err(|e| e.to_string())?;
        let source_id = owned_state.insert_source(Box::new(disk));
        crate::journal::source_opened(&owned_state, source_id, &display_name, "vm_snapshot");
        let found = owned_state
            .with_case(|case| {
                let conn = case.connection();
                let Some(row_id) = sources::find_vm_snapshot_id(conn, image_row_id, &key)? else {
                    return Ok::<_, forensics_core::case::CaseError>(None);
                };
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some((row_id, host_id, display_timezone)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (row_id, host_id, display_timezone) =
            found.ok_or_else(|| "snapshot not recorded in case".to_string())?;
        owned_state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());
        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        Ok(to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens an APFS volume as its own addressable source: a real
/// [`forensics_core::apfs::ApfsVolumeSource`] wrapping the already-open
/// parent image, `volume_uuid`-selected -- mirrors `open_vss_snapshot` in
/// every way that matters (the case row already exists from
/// `record_partition_children`, this only looks it up via
/// `sources::find_apfs_volume_id`). Unlike `open_partition`/
/// `open_vss_snapshot`, the constructed source has no linear byte range of
/// its own (`ApfsVolumeSource::read_at` is deliberately non-functional,
/// see its own doc comment) -- from here on it's reached exclusively
/// through `mount_volume`/`filesystem::apfs`, exactly like any other
/// filesystem.
#[tauri::command]
pub async fn open_apfs_volume(
    state: State<'_, AppState>,
    parent_source_id: SourceId,
    partition_offset: u64,
    volume_uuid: String,
    display_name: String,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let parent = owned_state
            .get_source(parent_source_id)
            .map_err(|e| e.to_string())?;
        let parent_row_id = owned_state
            .get_source_case_row_id(parent_source_id)
            .map_err(|e| e.to_string())?;

        let volume = forensics_core::apfs::ApfsVolumeSource::new(
            parent,
            partition_offset,
            &volume_uuid,
            display_name.clone(),
        )
        .map_err(|e| e.to_string())?;
        let source_id = owned_state.insert_source(Box::new(volume));
        crate::journal::source_opened(&owned_state, source_id, &display_name, "apfs_volume");

        let found = owned_state
            .with_case(|case| {
                let conn = case.connection();
                // `parent_row_id` is the *image's* row -- an APFS volume is
                // recorded one level deeper, under its own container
                // partition (`record_partition_children`'s own nesting),
                // so the partition's row has to be resolved first.
                let Some(partition_row_id) =
                    sources::find_partition_child_id(conn, parent_row_id, partition_offset)?
                else {
                    return Ok::<_, forensics_core::case::CaseError>(None);
                };
                let Some(row_id) =
                    sources::find_apfs_volume_id(conn, partition_row_id, &volume_uuid)?
                else {
                    return Ok(None);
                };
                let (host_id, display_timezone) = sources::host_and_timezone_of(conn, row_id)?;
                Ok(Some((row_id, host_id, display_timezone)))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (row_id, host_id, display_timezone) =
            found.ok_or_else(|| "APFS volume not recorded in case".to_string())?;
        owned_state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());

        let stored = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        Ok(to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Sets (or clears, with `None`) the currently-open source's own timezone
/// override (§6.6) -- editable any time from the InfoPanel/Détails tab,
/// unlike the case's own timezone. Resolves the case-row id via
/// `AppState::get_source_case_row_id` rather than requiring the frontend to
/// track it, mirroring how `host_id` is already resolved server-side.
#[tauri::command]
pub fn set_source_timezone(
    state: State<'_, AppState>,
    source_id: SourceId,
    timezone: Option<String>,
) -> Result<(), String> {
    let case_row_id = state
        .get_source_case_row_id(source_id)
        .map_err(|e| e.to_string())?;
    state
        .with_case_retrying(|case| {
            sources::set_source_display_timezone(
                case.connection(),
                case_row_id,
                timezone.as_deref(),
            )
        })
        .map_err(|e| e.to_string())?;
    crate::journal::source_timezone_set(&state, case_row_id, timezone.as_deref());
    state.set_source_timezone_meta(source_id, timezone);
    Ok(())
}

#[tauri::command]
pub fn close_source(state: State<'_, AppState>, source_id: SourceId) {
    state.close_source(source_id);
}

/// What `add_folder` returns right away, before the walk of the folder's
/// own contents (potentially long) has even started -- `root_row_id` is a
/// case-DB row id, not a `SourceId`: a folder is never a `DataSource` (see
/// `sources::record_folder_tree`'s doc comment), so it never gets a runtime
/// handle of its own.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddFolderResult {
    pub job_id: JobId,
    pub root_row_id: i64,
    pub host_id: i64,
    pub display_name: String,
}

/// How a folder about to be added relates to one already in the case.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderOverlapDto {
    pub display_name: String,
    pub origin_path: String,
    /// `same` (another name for the same folder: a link, another case of the
    /// letters), `inside` (the new folder is within it: all of it is already
    /// there) or `contains` (the new folder holds it).
    pub relation: &'static str,
}

/// The folders of the case that `path` overlaps, by what the system says they
/// are (links and the real case of the names resolved): adding it would
/// inventory the same files twice. Empty when it is independent of them.
pub(crate) fn folder_overlaps(existing: &[(String, String)], path: &str) -> Vec<FolderOverlapDto> {
    let real = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
    let new = real(path);
    existing
        .iter()
        .filter_map(|(name, origin)| {
            let old = real(origin);
            let relation = if new == old {
                "same"
            } else if new.starts_with(&old) {
                "inside"
            } else if old.starts_with(&new) {
                "contains"
            } else {
                return None;
            };
            Some(FolderOverlapDto {
                display_name: name.clone(),
                origin_path: origin.clone(),
                relation,
            })
        })
        .collect()
}

/// The folders already in the case that the folder `path` overlaps (see
/// [`folder_overlaps`]): asked before "Ajouter un dossier…" starts its walk.
#[tauri::command(async)]
pub fn find_folder_overlaps(
    state: State<'_, AppState>,
    path: String,
) -> Result<Vec<FolderOverlapDto>, String> {
    let roots = state
        .with_case(|case| sources::folder_roots(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let existing: Vec<(String, String)> = roots.into_iter().map(|(_, n, p)| (n, p)).collect();
    Ok(folder_overlaps(&existing, &path))
}

/// "Ajouter un dossier…" (§5.1, Phase 4): records the folder itself as a
/// root case source (`backend_kind: "folder"`, a pure container, never
/// opened), then walks its contents on a dedicated thread — same job
/// pattern as `compute_hash`/`start_search` (thread, not `spawn_blocking`,
/// since this can run far longer than either), progress via
/// `folder://progress`/`folder://done` rather than blocking the UI. The
/// root itself is created synchronously first (one fast insert) so its row
/// id is available immediately, before the frontend even has a `JobId` to
/// listen against.
#[tauri::command]
pub fn add_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    host: Option<HostChoiceDto>,
) -> Result<AddFolderResult, String> {
    state.with_case(|_| ()).map_err(|e| e.to_string())?;

    let path_buf = PathBuf::from(&path);
    let display_name = path_buf
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    // The root itself never goes through `record_folder_tree` (which only
    // records its *children*), so its own host timestamps are read here --
    // same convention, same fields.
    let root_metadata = std::fs::metadata(&path_buf).ok();
    let created_on = root_metadata.as_ref().and_then(|m| m.created().ok());
    let modified_on = root_metadata.as_ref().and_then(|m| m.modified().ok());
    let accessed_on = root_metadata.as_ref().and_then(|m| m.accessed().ok());

    // The job holds the case from its first write on: the root below and
    // the walk after it go to the same case.
    let owned_state = (*state).clone();
    let (job_id, cancel) = owned_state.start_job();
    let roots = state
        .with_case_retrying(|case| {
            let conn = case.connection();
            if let Some(existing) = sources::find_id(conn, Some(&path), None, None)? {
                let (host_id, _) = sources::host_and_timezone_of(conn, existing)?;
                return Ok((host_id, existing));
            }
            let host_id = match host.as_ref() {
                Some(choice) => hosts::resolve_host(conn, choice.as_host_choice())?,
                None => hosts::create_host(conn, &display_name)?,
            };
            let root_id = sources::add_source(
                conn,
                &sources::NewSource {
                    host_id,
                    display_name: &display_name,
                    backend_kind: "folder",
                    origin_path: Some(&path),
                    created_on: to_millis(created_on).map(|v| v as i64),
                    modified_on: to_millis(modified_on).map(|v| v as i64),
                    accessed_on: to_millis(accessed_on).map(|v| v as i64),
                    ..Default::default()
                },
            )?;
            Ok((host_id, root_id))
        })
        .map_err(|e| e.to_string());
    let (host_id, root_row_id) = match roots {
        Ok(ids) => ids,
        Err(e) => {
            owned_state.finish_job(job_id);
            return Err(e);
        }
    };

    std::thread::spawn(move || {
        let last_reported = std::cell::Cell::new(0u64);
        let progress_app = app.clone();
        let outcome = sources::record_folder_tree(
            &owned_state.in_parts(),
            host_id,
            root_row_id,
            &path_buf,
            &cancel,
            &mut |found| {
                last_reported.set(found);
                let _ = progress_app.emit(
                    "folder://progress",
                    FolderScanProgressPayload { job_id, found },
                );
            },
        );

        let (found, cancelled, error) = match outcome {
            Ok(outcome) => (outcome.found, outcome.cancelled, None),
            Err(e) => (last_reported.get(), false, Some(e.to_string())),
        };
        let _ = app.emit(
            "folder://done",
            FolderScanDonePayload {
                job_id,
                root_row_id,
                cancelled,
                found,
                error,
            },
        );
        owned_state.finish_job(job_id);
    });

    Ok(AddFolderResult {
        job_id,
        root_row_id,
        host_id,
        display_name,
    })
}

#[cfg(test)]
mod overlap_tests {
    use super::*;

    #[test]
    fn nested_and_same_folders_overlap_and_siblings_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("evidence");
        let inner = a.join("mail");
        let sibling = dir.path().join("other");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let existing = vec![("evidence".to_string(), s(&a))];
        let rel = |p: &std::path::Path| {
            folder_overlaps(&existing, &s(p))
                .first()
                .map(|o| o.relation)
        };
        assert_eq!(rel(&a), Some("same"));
        assert_eq!(rel(&inner), Some("inside"));
        assert_eq!(rel(dir.path()), Some("contains"));
        assert_eq!(rel(&sibling), None);
        // `evidence-2` is not inside `evidence`: whole path components.
        let near = dir.path().join("evidence-2");
        std::fs::create_dir_all(&near).unwrap();
        assert_eq!(rel(&near), None);
        // A link to the folder is the same folder.
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&a, &link).unwrap();
            assert_eq!(rel(&link), Some("same"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use forensics_core::case::Case;

    use super::*;

    #[test]
    fn recording_a_source_without_an_open_case_fails() {
        let state = AppState::new();
        let err =
            record_source_in_case(&state, "test.dd", "local_file", None, None, None).unwrap_err();
        assert!(matches!(err, forensics_core::ForensicsError::NoCaseOpen));
    }

    #[test]
    fn recording_a_source_creates_a_host_and_a_source_row() {
        let state = AppState::new();
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-CASE", &BTreeMap::new(), None).unwrap();
        state.replace_current_case(case);

        record_source_in_case(
            &state,
            "test.dd",
            "local_file",
            Some("/tmp/test.dd"),
            None,
            None,
        )
        .unwrap();

        state
            .with_case(|case| {
                let host_count: i64 = case
                    .connection()
                    .query_row("SELECT count(*) FROM host", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(host_count, 1);

                let (display_name, origin_path): (String, Option<String>) = case
                    .connection()
                    .query_row("SELECT display_name, origin_path FROM source", [], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .unwrap();
                assert_eq!(display_name, "test.dd");
                assert_eq!(origin_path.as_deref(), Some("/tmp/test.dd"));
            })
            .unwrap();
    }

    #[test]
    fn a_reopen_never_records_into_a_case_that_does_not_hold_the_row() {
        let state = AppState::new();
        let dir = tempfile::tempdir().unwrap();
        let case_a = Case::create(dir.path(), "CASE-A", &BTreeMap::new(), None).unwrap();
        state.replace_current_case(case_a);
        let row = record_source_in_case(&state, "a.dd", "raw_image", Some("/tmp/a.dd"), None, None)
            .unwrap()
            .source_row_id;

        // The right row in the right case: resolves, nothing new inserted.
        assert_eq!(
            reopen_source_in_case(&state, row, "/tmp/a.dd")
                .unwrap()
                .source_row_id,
            row
        );
        // A row id this path doesn't have: refused.
        assert!(reopen_source_in_case(&state, row + 1, "/tmp/a.dd").is_err());

        // Case B opened meanwhile (the race): the reopen is refused, and
        // case B stays free of case A's source and of any auto-created host.
        let case_b = Case::create(dir.path(), "CASE-B", &BTreeMap::new(), None).unwrap();
        state.replace_current_case(case_b);
        assert!(reopen_source_in_case(&state, row, "/tmp/a.dd").is_err());
        state
            .with_case(|case| {
                let count = |table: &str| -> i64 {
                    case.connection()
                        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                        .unwrap()
                };
                assert_eq!(count("source"), 0);
                assert_eq!(count("host"), 0);
            })
            .unwrap();
    }

    #[test]
    fn recording_the_same_source_twice_does_not_duplicate_it() {
        let state = AppState::new();
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-CASE-2", &BTreeMap::new(), None).unwrap();
        state.replace_current_case(case);

        record_source_in_case(
            &state,
            "test.dd",
            "local_file",
            Some("/tmp/test.dd"),
            None,
            None,
        )
        .unwrap();
        record_source_in_case(
            &state,
            "test.dd",
            "local_file",
            Some("/tmp/test.dd"),
            None,
            None,
        )
        .unwrap();

        state
            .with_case(|case| {
                let source_count: i64 = case
                    .connection()
                    .query_row("SELECT count(*) FROM source", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(source_count, 1);
            })
            .unwrap();
    }

    /// A case with one source row standing for `source`, registered as an
    /// open source of the state.
    fn open_in_case(
        dir: &std::path::Path,
        source: std::sync::Arc<dyn DataSource>,
    ) -> (AppState, SourceId, i64) {
        let state = AppState::new();
        let case = Case::create(dir, "BITLOCKER", &BTreeMap::new(), None).unwrap();
        state.replace_current_case(case);
        let resolved = record_source_in_case(
            &state,
            "volume.dd",
            "raw_image",
            Some("/x/volume.dd"),
            None,
            None,
        )
        .unwrap();
        let id = state.insert_source_arc(source);
        state.set_source_case_meta(id, resolved.host_id, resolved.source_row_id, None);
        (state, id, resolved.source_row_id)
    }

    /// A whole-volume BitLocker source no secret opens is marked locked,
    /// kept as is, and refused at mount with a clear message; an ordinary
    /// source gets no BitLocker state at all.
    #[test]
    fn a_whole_volume_bitlocker_source_without_its_secret_stays_locked() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volume.dd");
        let mut bytes = vec![0u8; 64 * 1024];
        bytes[3..11].copy_from_slice(b"-FVE-FS-");
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        let source = std::sync::Arc::new(
            forensics_core::datasource::file_source::FileDataSource::open(&path).unwrap(),
        );
        let (state, id, row) = open_in_case(dir.path(), source);
        attach_bitlocker(&state, id, row, "volume.dd");
        assert!(state.bitlocker(id).unwrap().locked);
        let mut info = to_source_info(id, state.get_source(id).unwrap().as_ref(), 1, row, None);
        fill_bitlocker(&state, &mut info);
        assert!(info.locked);
        let err = crate::commands::filesystem_commands::mount_volume(&state, id).err();
        assert!(err.unwrap().contains("verrouill"));
        // A secret added since: tried at the next mount (wrong here, so
        // still locked), and recorded as tried -- not tried again for nothing.
        let added = state
            .with_case(|case| {
                forensics_core::case::secrets::add_secret(case.connection(), "password", "x", b"x")
                    .unwrap()
            })
            .unwrap();
        assert_eq!(state.bitlocker(id).unwrap().secrets_tried, 0);
        assert!(crate::commands::filesystem_commands::mount_volume(&state, id).is_err());
        assert_eq!(state.bitlocker(id).unwrap().secrets_tried, added);

        let plain = dir.path().join("plain.dd");
        std::fs::write(&plain, vec![0u8; 4096]).unwrap();
        let plain_id = state.insert_source_arc(std::sync::Arc::new(
            forensics_core::datasource::file_source::FileDataSource::open(&plain).unwrap(),
        ));
        attach_bitlocker(&state, plain_id, row, "plain.dd");
        assert!(state.bitlocker(plain_id).is_none());
    }

    /// A LUKS volume (a valid header, no key slot any pass phrase here takes) is locked
    /// like a BitLocker one: marked, refused at mount with a clear message, tried again
    /// only when a newer secret was added.
    #[test]
    fn a_whole_volume_luks_source_without_its_pass_phrase_stays_locked() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volume.dd");
        let mut bytes = vec![0u8; 64 * 1024];
        bytes[..6].copy_from_slice(b"LUKS\xba\xbe");
        bytes[6..8].copy_from_slice(&1u16.to_be_bytes());
        bytes[8..11].copy_from_slice(b"aes");
        bytes[40..51].copy_from_slice(b"xts-plain64");
        bytes[72..78].copy_from_slice(b"sha256");
        bytes[104..108].copy_from_slice(&8u32.to_be_bytes());
        bytes[108..112].copy_from_slice(&64u32.to_be_bytes());
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        let source = std::sync::Arc::new(
            forensics_core::datasource::file_source::FileDataSource::open(&path).unwrap(),
        );
        let (state, id, row) = open_in_case(dir.path(), source);
        attach_bitlocker(&state, id, row, "volume.dd");
        assert!(state.bitlocker(id).unwrap().locked);
        let mut info = to_source_info(id, state.get_source(id).unwrap().as_ref(), 1, row, None);
        fill_bitlocker(&state, &mut info);
        assert!(info.locked && info.bitlocker_info.is_none());
        let err = crate::commands::filesystem_commands::mount_volume(&state, id).err();
        assert!(err.unwrap().contains("verrouill"));
        let added = state
            .with_case(|case| {
                forensics_core::case::secrets::add_secret(
                    case.connection(),
                    "password",
                    "x",
                    b"a phrase",
                )
                .unwrap()
            })
            .unwrap();
        assert_eq!(state.bitlocker(id).unwrap().secrets_tried, 0);
        assert!(crate::commands::filesystem_commands::mount_volume(&state, id).is_err());
        assert_eq!(state.bitlocker(id).unwrap().secrets_tried, added);
    }

    /// A partition of a PS4 disk (`crypto::ps4`): locked without its key; a wrong
    /// key changes nothing; the right one typed in hexadecimal opens it and, kept,
    /// joins the case's secrets; a key file among the secrets opens it on its own.
    #[test]
    fn a_ps4_partition_opens_with_its_key() {
        use std::io::Read;
        const KEY: [u8; 32] = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed,
            0xfe, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
            0x3c, 0x2d, 0x1e, 0x0f,
        ];
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/ps4_fat.img.gz"
        );
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(fixture).unwrap())
            .read_to_end(&mut bytes)
            .unwrap();
        let hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
        for by_file in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("update.img");
            std::fs::write(&path, &bytes).unwrap();
            let source = std::sync::Arc::new(
                forensics_core::datasource::file_source::FileDataSource::open(&path).unwrap(),
            );
            let (state, id, row) = open_in_case(dir.path(), source);
            let _held = crate::state::SESSION_PASSWORDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            attach_ps4(&state, id, row, "update", 0x1000);
            assert!(state.bitlocker(id).unwrap().locked);
            assert!(crate::commands::filesystem_commands::mount_volume(&state, id).is_err());
            if by_file {
                state
                    .with_case(|case| {
                        forensics_core::case::secrets::add_secret(
                            case.connection(),
                            "keyfile",
                            "eap_hdd_key.bin",
                            &KEY,
                        )
                        .unwrap()
                    })
                    .unwrap();
                assert!(!retry_if_locked(&state, id));
            } else {
                let mut wrong = hex.clone();
                wrong.replace_range(0..2, "ff");
                assert_eq!(
                    try_locked_volume_secret(&state, id, &wrong, true),
                    Some(Ok(false))
                );
                assert!(state.bitlocker(id).unwrap().locked);
                assert_eq!(
                    try_locked_volume_secret(&state, id, &hex, true),
                    Some(Ok(true))
                );
                let secrets = state
                    .with_case(|case| {
                        forensics_core::case::secrets::list_secrets(case.connection()).unwrap()
                    })
                    .unwrap();
                assert_eq!(secrets.len(), 1);
            }
            assert!(!state.bitlocker(id).unwrap().locked);
            let fs = crate::commands::filesystem_commands::mount_volume(&state, id).unwrap();
            assert!(!fs.read_dir("/").unwrap().is_empty(), "by file {by_file}");
            // Opened again: the case's secret opens it.
            attach_ps4(&state, id, row, "update", 0x1000);
            assert!(!state.bitlocker(id).unwrap().locked, "by file {by_file}");
            forensics_core::crypto::document_passwords::clear_session();
        }
    }

    /// A pass phrase typed on a locked volume (`try_volume_password`): a
    /// wrong one changes nothing; a right one for the session opens it and
    /// still does when the source is opened again, without a secret in the
    /// case; kept, it joins the case's secrets and is recorded as what opened
    /// the volume.
    #[test]
    fn a_pass_phrase_typed_on_a_locked_volume_opens_it() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/luks_small.img"
        );
        for remember in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("luks.img");
            std::fs::copy(fixture, &path).unwrap();
            let source = std::sync::Arc::new(
                forensics_core::datasource::file_source::FileDataSource::open(&path).unwrap(),
            );
            let (state, id, row) = open_in_case(dir.path(), source);
            // Opening the case forgot the session's passwords; no other test's may now.
            let _held = crate::state::SESSION_PASSWORDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            attach_bitlocker(&state, id, row, "luks.img");
            assert!(state.bitlocker(id).unwrap().locked);
            assert_eq!(
                try_locked_volume_secret(&state, id, "wrong", remember),
                Some(Ok(false))
            );
            assert!(state.bitlocker(id).unwrap().locked);
            assert_eq!(
                try_locked_volume_secret(&state, id, "correct horse battery", remember),
                Some(Ok(true))
            );
            assert!(!state.bitlocker(id).unwrap().locked);
            let (secrets, unlock) = state
                .with_case(|case| {
                    let conn = case.connection();
                    (
                        forensics_core::case::secrets::list_secrets(conn)
                            .unwrap()
                            .len(),
                        forensics_core::case::source_unlocks::current_unlock(conn, row).unwrap(),
                    )
                })
                .unwrap();
            assert_eq!(secrets, usize::from(remember), "remember {remember}");
            assert_eq!(unlock.is_some(), remember, "remember {remember}");
            // Opened again: still open (the session's list, or the case's secret).
            attach_bitlocker(&state, id, row, "luks.img");
            assert!(!state.bitlocker(id).unwrap().locked, "remember {remember}");
            forensics_core::crypto::document_passwords::clear_session();
        }
        // Not an encrypted volume: not this command's.
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.dd");
        std::fs::write(&plain, vec![0u8; 4096]).unwrap();
        let (state, id, _) = open_in_case(
            dir.path(),
            std::sync::Arc::new(
                forensics_core::datasource::file_source::FileDataSource::open(&plain).unwrap(),
            ),
        );
        assert_eq!(try_locked_volume_secret(&state, id, "x", true), None);
    }

    /// A key file among the case's secrets (what `/etc/crypttab` names) opens the LUKS
    /// volume it is for, like a pass phrase.
    #[test]
    fn a_key_file_of_the_case_opens_a_luks_volume() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/luks_small.img"
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("luks.img");
        std::fs::copy(fixture, &path).unwrap();
        let source = std::sync::Arc::new(
            forensics_core::datasource::file_source::FileDataSource::open(&path).unwrap(),
        );
        let (state, id, row) = open_in_case(dir.path(), source);
        state
            .with_case(|case| {
                forensics_core::case::secrets::add_discovered_keyfiles(
                    case.connection(),
                    &[(
                        "/etc/keys/data.key".into(),
                        b"correct horse battery".to_vec(),
                    )],
                )
                .unwrap()
            })
            .unwrap();
        attach_bitlocker(&state, id, row, "luks.img");
        assert!(!state.bitlocker(id).unwrap().locked);
    }

    /// The real fixture's volume opened as a whole volume (no partition
    /// table in front of it): unlocked by the case's own secret, its NTFS
    /// root listed through the decrypted view while the source itself stays
    /// the raw bytes, and the secret recorded in the case.
    #[test]
    #[ignore]
    fn the_real_fixture_unlocks_as_a_whole_volume() {
        let (Ok(path), Ok(password)) = (
            std::env::var("FORENSICS_BITLOCKER_E01_FIXTURE"),
            std::env::var("FORENSICS_BITLOCKER_E01_PASSWORD"),
        ) else {
            eprintln!("skipping: set FORENSICS_BITLOCKER_E01_FIXTURE and _PASSWORD");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let image: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(
            forensics_core::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&path))
                .unwrap(),
        );
        let volume = std::sync::Arc::new(
            forensics_core::datasource::partition_view::PartitionViewSource::new(
                image,
                1_048_576,
                4_040_159_232,
                "volume".to_string(),
            ),
        );
        let (state, id, row) = open_in_case(dir.path(), volume);
        state
            .with_case(|case| {
                forensics_core::case::secrets::add_secret(
                    case.connection(),
                    "password",
                    &password,
                    password.as_bytes(),
                )
                .unwrap()
            })
            .unwrap();
        attach_bitlocker(&state, id, row, "volume");
        let b = state.bitlocker(id).unwrap();
        assert!(!b.locked);
        assert_eq!(
            b.info.unwrap().unlocked_with.unwrap().kind,
            "password".to_string()
        );
        let fs = crate::commands::filesystem_commands::mount_volume(&state, id).unwrap();
        assert!(!fs.read_dir("/").unwrap().is_empty());
        let mut head = [0u8; 11];
        state.get_source(id).unwrap().read_at(0, &mut head).unwrap();
        assert_eq!(&head[3..11], b"-FVE-FS-", "the source itself stays raw");
        let recorded = state
            .with_case(|case| {
                forensics_core::case::source_unlocks::current_unlock(case.connection(), row)
                    .unwrap()
            })
            .unwrap();
        assert!(recorded.is_some());
    }
}

/// One extraction of a phone: its ZIP (what is added as the source) and the device.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneExtractionDto {
    pub zip_path: String,
    pub device: Option<String>,
}

/// The extractions a picked file or folder gives, and the names to tell with them.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneExtractionsDto {
    pub extractions: Vec<PhoneExtractionDto>,
    pub others: Vec<String>,
}

/// The extractions of a Cellebrite `.ufd` (one) or `.ufdx` (those it lists), `others`: the files they name
/// that are not there.
#[tauri::command(async)]
pub fn ufed_extractions(path: String) -> Result<PhoneExtractionsDto, String> {
    let (found, others) =
        forensics_core::filesystem::ufed::extractions(std::path::Path::new(&path))
            .map_err(|e| e.to_string())?;
    let extractions = found
        .into_iter()
        .map(|e| {
            let device = [
                e.ufd.get("DeviceInfo", "Vendor"),
                e.ufd.get("DeviceInfo", "Model"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
            PhoneExtractionDto {
                zip_path: e.file.to_string_lossy().into_owned(),
                device: (!device.is_empty()).then_some(device),
            }
        })
        .collect();
    Ok(PhoneExtractionsDto {
        extractions,
        others,
    })
}

/// What a picked folder or ZIP is as a GrayKey extraction (`filesystem::graykey`): the ZIPs to add, with
/// the device's identifier, and the names of the folder that are not part of any -- none of either when
/// it is not one.
#[tauri::command(async)]
pub fn graykey_extractions(path: String) -> PhoneExtractionsDto {
    use forensics_core::filesystem::graykey;
    let path = std::path::Path::new(&path);
    if !path.is_dir() {
        return PhoneExtractionsDto {
            extractions: graykey::of_zip(path)
                .map(|e| PhoneExtractionDto {
                    zip_path: path.to_string_lossy().into_owned(),
                    device: Some(e.id),
                })
                .into_iter()
                .collect(),
            others: Vec::new(),
        };
    }
    let (found, others) = graykey::in_folder(path).unwrap_or_default();
    let extractions: Vec<_> = found
        .into_iter()
        .flat_map(|e| {
            let id = e.id;
            e.zips.into_iter().map(move |zip| PhoneExtractionDto {
                zip_path: path.join(zip).to_string_lossy().into_owned(),
                device: Some(id.clone()),
            })
        })
        .collect();
    PhoneExtractionsDto {
        others: if extractions.is_empty() {
            Vec::new()
        } else {
            others
        },
        extractions,
    }
}
