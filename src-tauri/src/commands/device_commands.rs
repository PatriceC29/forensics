use forensics_core::datasource::device_enum;
use forensics_core::datasource::provider::OpenHint;
use serde::Serialize;
use tauri::State;

use super::source_commands::{record_source_in_case, to_source_info, SourceInfo};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfoDto {
    pub device_id: String,
    pub display_name: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub bus_type: Option<String>,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub is_removable: bool,
    pub is_os_reserved: bool,
    pub is_snapshot: bool,
    // Serializes as "physical"/"logical" — `DeviceKind` derives
    // `#[serde(rename_all = "lowercase")]`, so no manual string match is
    // needed here (and none of the wire protocol between the app and the
    // privileged helper is affected: postcard encodes enum variants by
    // index, never by name, so this rename only changes this JSON-facing
    // DTO's output).
    pub kind: forensics_device_protocol::DeviceKind,
    pub parent_device_id: Option<String>,
    pub volume_uuid: Option<String>,
    pub filesystem_name: Option<String>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
}

impl From<forensics_device_protocol::DeviceInfo> for DeviceInfoDto {
    fn from(info: forensics_device_protocol::DeviceInfo) -> Self {
        Self {
            device_id: info.device_id,
            display_name: info.display_name,
            vendor: info.vendor,
            model: info.model,
            serial: info.serial,
            bus_type: info.bus_type,
            size_bytes: info.size_bytes,
            sector_size: info.sector_size,
            is_removable: info.is_removable,
            is_os_reserved: info.is_os_reserved,
            is_snapshot: info.is_snapshot,
            kind: info.kind,
            parent_device_id: info.parent_device_id,
            volume_uuid: info.volume_uuid,
            filesystem_name: info.filesystem_name,
            used_bytes: info.used_bytes,
            free_bytes: info.free_bytes,
        }
    }
}

/// Unprivileged device listing — no helper launch, no elevation prompt.
/// Opening one for raw reads (`open_device`) is a separate, explicit step.
#[tauri::command]
pub async fn list_devices() -> Result<Vec<DeviceInfoDto>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        device_enum::list_devices()
            .map(|devices| devices.into_iter().map(DeviceInfoDto::from).collect())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The moment the user consciously chose to unlock a specific device (see
/// the confirmation modal in the UI). This is the only path that can ever
/// trigger the device helper's elevation prompt — it never happens
/// implicitly from listing, selecting, or hovering.
///
/// Requires an open case (§6.4) — checked before touching the device, so
/// elevation is never triggered only for the open to be rejected right
/// after.
#[tauri::command]
pub async fn open_device(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<SourceInfo, String> {
    let case_path = state
        .with_case(|c| c.path().to_path_buf())
        .map_err(|e| e.to_string())?;

    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .provider_registry()
            .open(OpenHint::Device(device_id.clone()))
            .map_err(|e| e.to_string())?;
        // Another case opened during the elevation: not recorded in that one.
        crate::commands::source_commands::same_case(&owned_state, &case_path)?;

        let display_name = source.metadata().display_name.clone();
        let backend_kind = source.metadata().backend_kind.as_str().to_string();
        let source_id = owned_state.insert_source(source);
        crate::journal::source_opened(&owned_state, source_id, &display_name, &backend_kind);
        crate::journal::device_opened(&owned_state, source_id, &device_id, &display_name);
        let resolved = record_source_in_case(
            &owned_state,
            &display_name,
            &backend_kind,
            None,
            Some(&device_id),
            None,
        )
        .map_err(|e| e.to_string())?;
        owned_state.set_source_case_meta(
            source_id,
            resolved.host_id,
            resolved.source_row_id,
            resolved.display_timezone.clone(),
        );

        crate::commands::source_commands::attach_bitlocker(
            &owned_state,
            source_id,
            resolved.source_row_id,
            &display_name,
        );
        crate::commands::source_commands::attach_ps4_device(
            &owned_state,
            source_id,
            resolved.source_row_id,
            &display_name,
            &device_id,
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
        crate::commands::source_commands::fill_bitlocker(&owned_state, &mut info);
        Ok(info)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Which devices, of the unprivileged list, can actually be raw-read right
/// now -- for the disk-image-acquisition picker (§19), which should only
/// ever offer a source that will actually work rather than letting the
/// user configure a whole acquisition around one that fails immediately.
/// `DeviceInfo.is_os_reserved` can't answer this: it's DiskArbitration's
/// "attached internally vs. externally" flag, not a real-EPERM predictor
/// (an internal secondary drive reads `true` despite being perfectly
/// readable; an external boot-clone reads `false` despite being
/// protected) -- the only trustworthy signal is attempting the open
/// itself. Opens (and, via `Drop`, immediately closes) every device in
/// turn, not case-recorded, exactly like `start_acquisition`'s own source
/// open -- one elevation prompt total, since the shared helper connection
/// stays authorized for the rest of the app's life, but every volume
/// probed is briefly unmounted in the process.
#[tauri::command]
pub async fn probe_copyable_devices(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let devices = device_enum::list_devices().map_err(|e| e.to_string())?;
        let mut copyable = Vec::new();
        let mut refused: Vec<String> = Vec::new();
        for d in devices {
            let reason = match owned_state
                .provider_registry()
                .open(OpenHint::Device(d.device_id.clone()))
            {
                Ok(source) => match source.read_at(0, &mut [0u8; 1]) {
                    Ok(_) => None,
                    Err(e) => Some(format!("read: {e}")),
                },
                Err(e) => Some(format!("open: {e}")),
            };
            match reason {
                None => copyable.push(d.device_id),
                Some(why) => refused.push(format!("{} ({why})", d.device_id)),
            }
        }
        // One summary line: a "my disk isn't in the acquisition picker"
        // report then has a concrete reason. A mounted system volume
        // refusing is normal; every physical disk refusing points at the
        // helper lacking Full Disk Access (macOS gates /dev/rdiskN on it
        // even for root).
        log::info!("probe: copyable={copyable:?} refused={refused:?}");
        Ok(copyable)
    })
    .await
    .map_err(|e| e.to_string())?
}
