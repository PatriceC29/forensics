//! A file of a volume added as a source of its own (a virtual machine's disk the
//! examiner found, a memory dump, an archive, a file nothing recognises):
//! `detect_volume_file` says what it is from its content, `add_volume_file`
//! records it as a source of **the volume's host** (`case::sources::record_volume_file`:
//! a root beside the image the volume is in, never under the volume; keyed by the
//! volume and the file's address, with the kind said) and opens it,
//! `open_volume_file` opens it again when the case is.
//!
//! What each kind is opened as:
//! - `disk`: the file read through its volume as the image of a disk (partitions,
//!   file systems), nothing copied;
//! - `memory`: a memory image, whatever its signature (none: the file is the
//!   address space), mounted as the volume of its parts;
//! - `archive`: mounted as its volume;
//! - `virtual_disk`: read **in place**, never copied: the volume is given a place in
//!   the paths the readers of the virtual disk formats use (`datasource::vfs`), so
//!   the disk, its parents, its extents and its descriptors are found beside it by
//!   name, as on the host.

use std::path::PathBuf;
use std::sync::Arc;

use forensics_core::case::sources::{self, VolumeFileChild};
use forensics_core::datasource::memory::BytesSource;
use forensics_core::datasource::provider::OpenHint;
use forensics_core::datasource::DataSource;
use forensics_core::filesystem::volume_file::{self, Detected, FileAsImage};
use serde::Serialize;
use tauri::State;

use super::case_commands::CaseSourceDto;
use super::filesystem_commands::mount_volume;
use super::source_commands::to_source_info;
use super::source_commands::SourceInfo;
use crate::state::{AppState, SourceId};

/// What a file is, for the window that asks the examiner.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeFileDetection {
    /// `disk`, `memory`, `archive`, `virtual_disk`; `None` when nothing tells.
    pub kind: Option<String>,
    /// The format, the scheme: what was recognised, for the window to say.
    pub label: String,
    pub name: String,
    pub size: u64,
}

/// The source added, as the tree wants it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddedVolumeFile {
    pub source: CaseSourceDto,
    pub info: SourceInfo,
}

fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(path)
        .to_string()
}

/// Where the file `path` of the source `row_id` was found, for the properties: the
/// sources from the host's image down to its volume, then its path in the volume.
fn origin_label(state: &AppState, row_id: i64, path: &str) -> String {
    let rows = state
        .with_case(|case| sources::list_sources(case.connection()))
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let mut names = Vec::new();
    let mut at = rows.iter().find(|r| r.id == row_id).and_then(|r| {
        r.volume_uuid
            .as_deref()
            .and_then(sources::parse_volume_file_key)
            .map(|(volume, _)| volume)
    });
    // A chain of sources is short; the bound keeps a damaged case from looping.
    for _ in 0..16 {
        let Some(row) = at.and_then(|id| rows.iter().find(|r| r.id == id)) else {
            break;
        };
        names.push(row.display_name.clone());
        at = row.parent_id;
    }
    names.reverse();
    names.push(path.to_string());
    names.join(" › ")
}

/// The file `address` of the volume open as `volume`.
fn open_in_volume(
    state: &AppState,
    volume: SourceId,
    path: &str,
    address: &str,
) -> Result<Arc<dyn DataSource>, String> {
    let fs = mount_volume(state, volume)?;
    let file = fs
        .open_entry(path, Some(address))
        .map_err(|e| e.to_string())?;
    Ok(Arc::from(file))
}

#[tauri::command]
pub async fn detect_volume_file(
    state: State<'_, AppState>,
    volume_source_id: SourceId,
    address: String,
    path: String,
) -> Result<VolumeFileDetection, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let file = open_in_volume(&owned_state, volume_source_id, &path, &address)?;
        let detected: Detected = volume_file::detect(&file);
        Ok(VolumeFileDetection {
            kind: detected.kind().map(String::from),
            label: detected.label(),
            name: file_name(&path),
            size: file.len(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Records the file as a source of the volume's host and opens it.
#[tauri::command]
pub async fn add_volume_file(
    state: State<'_, AppState>,
    volume_source_id: SourceId,
    address: String,
    path: String,
    kind: String,
) -> Result<AddedVolumeFile, String> {
    state.with_case(|_| ()).map_err(|e| e.to_string())?;
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let volume_row = owned_state
            .get_source_case_row_id(volume_source_id)
            .map_err(|e| e.to_string())?;
        let host_id = owned_state
            .get_source_host(volume_source_id)
            .map_err(|e| e.to_string())?;
        let name = file_name(&path);
        let size = open_in_volume(&owned_state, volume_source_id, &path, &address)?.len();
        let row_id = owned_state
            .with_case_retrying(|case| {
                sources::record_volume_file(
                    case.connection(),
                    host_id,
                    volume_row,
                    &VolumeFileChild {
                        display_name: &name,
                        address: &address,
                        path: &path,
                        kind: &kind,
                        size_bytes: size,
                    },
                )
            })
            .map_err(|e| e.to_string())?;
        let info = open_recorded(
            &owned_state,
            volume_source_id,
            &address,
            &path,
            &kind,
            row_id,
        )?;
        let source = owned_state
            .with_case(|case| sources::list_sources(case.connection()))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|s| s.id == row_id)
            .map(CaseSourceDto::from)
            .ok_or_else(|| "the source was not recorded".to_string())?;
        Ok(AddedVolumeFile { source, info })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens a source added this way again (the case was reopened).
#[tauri::command]
pub async fn open_volume_file(
    state: State<'_, AppState>,
    volume_source_id: SourceId,
    address: String,
    path: String,
    kind: String,
    expected_row_id: i64,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let volume_row = owned_state
            .get_source_case_row_id(volume_source_id)
            .map_err(|e| e.to_string())?;
        let recorded = owned_state
            .with_case(|case| sources::find_volume_file_id(case.connection(), volume_row, &address))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        if recorded != Some(expected_row_id) {
            return Err("this file is not a source of the currently open case".to_string());
        }
        open_recorded(
            &owned_state,
            volume_source_id,
            &address,
            &path,
            &kind,
            expected_row_id,
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens the recorded source `row_id` as what `kind` says. Asked twice for the same
/// row, the first handle is returned.
fn open_recorded(
    state: &AppState,
    volume: SourceId,
    address: &str,
    path: &str,
    kind: &str,
    row_id: i64,
) -> Result<SourceInfo, String> {
    let (host_id, display_timezone) = state
        .with_case(|case| sources::host_and_timezone_of(case.connection(), row_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let described = |source_id: SourceId| -> Result<SourceInfo, String> {
        let stored = state.get_source(source_id).map_err(|e| e.to_string())?;
        let mut info = to_source_info(
            source_id,
            stored.as_ref(),
            host_id,
            row_id,
            display_timezone.clone(),
        );
        // Its place is in a volume, not on the host: the readers' internal path
        // (`datasource::vfs`) is neither shown nor the node's identity (the row is).
        info.origin_path = None;
        info.volume_file_origin = Some(origin_label(state, row_id, path));
        Ok(info)
    };
    if let Some(id) = state.sources_of_row(row_id).into_iter().next() {
        return described(id);
    }
    let name = file_name(path);
    let file = open_in_volume(state, volume, path, address)?;
    // The source the case holds, and the file system already in place for what is
    // mounted from its parts (as a folder or a phone backup is).
    let (source, mounted): (
        Box<dyn DataSource>,
        Option<Box<dyn forensics_core::filesystem::FileSystem>>,
    ) = match kind {
        "disk" => (Box::new(FileAsImage::new(file, &name)), None),
        "memory" => (
            Box::new(BytesSource::placeholder(name.clone(), PathBuf::from(path))),
            Some(forensics_core::filesystem::archive::memdump::open_as_memory(file)),
        ),
        "archive" => {
            let fs = forensics_core::filesystem::archive::open_volume(file)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "this file is not an archive that can be read".to_string())?;
            (
                Box::new(BytesSource::placeholder(name.clone(), PathBuf::from(path))),
                Some(fs),
            )
        }
        "virtual_disk" => {
            // The volume's files named by path, the disk opened through its own.
            let fs = mount_volume(state, volume)?;
            let prefix = forensics_core::datasource::vfs::register(Arc::new(
                volume_file::VolumeNamespace::new(fs),
            ));
            let virtual_path = PathBuf::from(prefix).join(path.trim_start_matches('/'));
            let opened = state
                .provider_registry()
                .open(OpenHint::Image(virtual_path))
                .map_err(|e| e.to_string())?;
            (opened, None)
        }
        other => return Err(format!("unknown kind of source file: {other}")),
    };
    let source_id = state.insert_source(source);
    state.set_source_case_meta(source_id, host_id, row_id, display_timezone.clone());
    if let Some(fs) = mounted {
        state.cache_mounted_filesystem(source_id, Ok(Arc::from(fs)));
    }
    crate::journal::source_opened(state, source_id, &name, "volume_file");
    described(source_id)
}
