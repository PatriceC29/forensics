use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::Command;

use forensics_device_protocol::{DeviceHandle, DeviceInfo, DeviceKind, ProtocolError};

use crate::state::{HelperState, OpenDevice};

const SYS_BLOCK: &str = "/sys/block";

fn io_err(e: std::io::Error) -> ProtocolError {
    ProtocolError::Io(e.to_string())
}

// Deliberately duplicated from `forensics_core::datasource::device_enum`'s
// `linux` module rather than shared -- see that module's doc comment, and
// `macos.rs`'s copy of this same comment, for why: the helper must not
// depend on `forensics-core`, so its dependency graph stays small enough
// to audit end to end.
fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_size_bytes(path: impl AsRef<Path>) -> Option<u64> {
    Some(read_trimmed(path)?.parse::<u64>().ok()? * 512)
}

fn read_removable(disk_dir: &Path) -> bool {
    read_trimmed(disk_dir.join("removable")).as_deref() == Some("1")
}

fn is_real_disk(name: &str) -> bool {
    !name.starts_with("loop")
        && !name.starts_with("ram")
        && Path::new(SYS_BLOCK).join(name).join("device").exists()
}

fn label_by_device_name() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/dev/disk/by-label") else {
        return map;
    };
    for entry in entries.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let (Some(dev_name), Some(label)) = (
            target.file_name().and_then(|n| n.to_str()),
            entry.file_name().to_str().map(str::to_string),
        ) else {
            continue;
        };
        map.insert(dev_name.to_string(), label);
    }
    map
}

fn bus_type_for(disk_name: &str) -> Option<String> {
    if disk_name.starts_with("nvme") {
        return Some("NVMe".to_string());
    }
    let real = fs::canonicalize(Path::new(SYS_BLOCK).join(disk_name).join("device")).ok()?;
    let path_str = real.to_string_lossy();
    if path_str.contains("/usb") {
        Some("USB".to_string())
    } else if path_str.contains("/ata") {
        Some("SATA".to_string())
    } else if path_str.contains("/virtio") {
        Some("Virtio".to_string())
    } else if path_str.contains("/mmc") {
        Some("MMC".to_string())
    } else {
        None
    }
}

// Serial number from udev's cache -- see the identical comment on the
// forensics-core copy of this function for why `device/serial` alone isn't
// enough on SATA/SCSI disks.
fn udev_serial(disk_name: &str) -> Option<String> {
    let dev_field = read_trimmed(Path::new(SYS_BLOCK).join(disk_name).join("dev"))?;
    let contents = fs::read_to_string(format!("/run/udev/data/b{dev_field}")).ok()?;
    let mut serial = None;
    for line in contents.lines() {
        if let Some(short) = line.strip_prefix("E:ID_SERIAL_SHORT=") {
            return Some(short.to_string());
        }
        if let Some(full) = line.strip_prefix("E:ID_SERIAL=") {
            serial = Some(full.to_string());
        }
    }
    serial
}

fn disk_info(disk_name: &str, labels: &HashMap<String, String>) -> Option<DeviceInfo> {
    let disk_dir = Path::new(SYS_BLOCK).join(disk_name);
    let sector_size = read_trimmed(disk_dir.join("queue/logical_block_size"))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(512);
    let size_bytes = read_size_bytes(disk_dir.join("size"))?;
    let model = read_trimmed(disk_dir.join("device/model"));
    let display_name = model
        .clone()
        .or_else(|| labels.get(disk_name).cloned())
        .unwrap_or_else(|| format!("/dev/{disk_name}"));

    Some(DeviceInfo {
        device_id: format!("/dev/{disk_name}"),
        display_name,
        vendor: read_trimmed(disk_dir.join("device/vendor")),
        model,
        serial: read_trimmed(disk_dir.join("device/serial")).or_else(|| udev_serial(disk_name)),
        bus_type: bus_type_for(disk_name),
        size_bytes,
        sector_size,
        is_removable: read_removable(&disk_dir),
        kind: DeviceKind::Physical,
        parent_device_id: None,
        is_os_reserved: false,
        is_snapshot: false,
        volume_uuid: None,
        filesystem_name: None,
        used_bytes: None,
        free_bytes: None,
    })
}

fn partition_info(
    disk_name: &str,
    part_name: &str,
    disk_sector_size: u32,
    disk_is_removable: bool,
    labels: &HashMap<String, String>,
) -> Option<DeviceInfo> {
    let part_dir = Path::new(SYS_BLOCK).join(disk_name).join(part_name);
    let size_bytes = read_size_bytes(part_dir.join("size"))?;
    let display_name = labels
        .get(part_name)
        .cloned()
        .unwrap_or_else(|| format!("/dev/{part_name}"));

    Some(DeviceInfo {
        device_id: format!("/dev/{part_name}"),
        display_name,
        vendor: None,
        model: None,
        serial: None,
        bus_type: None,
        size_bytes,
        sector_size: disk_sector_size,
        is_removable: disk_is_removable,
        kind: DeviceKind::Logical,
        parent_device_id: Some(format!("/dev/{disk_name}")),
        is_os_reserved: false,
        is_snapshot: false,
        volume_uuid: None,
        filesystem_name: None,
        used_bytes: None,
        free_bytes: None,
    })
}

/// Resolves a `device_id` (`"/dev/sda"` or `"/dev/sda1"`) back to its
/// sysfs disk name and, for a partition, the partition's own sysfs name --
/// by checking `/sys/block` directly rather than pattern-matching the
/// device name, so any block device naming scheme sysfs itself recognizes
/// (sd*, nvme*n*, vd*, mmcblk*, ...) is accepted without a hardcoded
/// allowlist. Re-derived here, after elevation and right before opening,
/// for the same reason `macos.rs`'s `info_for` re-queries `diskutil`: the
/// geometry used for the sector-alignment contract must never come from a
/// possibly-stale pre-elevation listing. Also rejects path traversal or
/// anything that isn't a bare device name, since `device_id` arrives over
/// IPC from the (unprivileged) app.
fn locate_in_sysfs(device_id: &str) -> Result<(String, Option<String>), ProtocolError> {
    let not_found = || ProtocolError::DeviceNotFound(device_id.to_string());
    let name = device_id.strip_prefix("/dev/").ok_or_else(not_found)?;
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return Err(not_found());
    }
    if Path::new(SYS_BLOCK).join(name).join("device").exists() {
        return Ok((name.to_string(), None));
    }
    let entries = fs::read_dir(SYS_BLOCK).map_err(io_err)?;
    for entry in entries.flatten() {
        let Some(disk_name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if entry.path().join(name).join("partition").exists() {
            return Ok((disk_name, Some(name.to_string())));
        }
    }
    Err(not_found())
}

fn info_for(disk_name: &str, part_name: Option<&str>) -> Result<DeviceInfo, ProtocolError> {
    let labels = label_by_device_name();
    match part_name {
        Some(part_name) => {
            let disk = disk_info(disk_name, &labels)
                .ok_or_else(|| ProtocolError::DeviceNotFound(format!("/dev/{disk_name}")))?;
            partition_info(
                disk_name,
                part_name,
                disk.sector_size,
                disk.is_removable,
                &labels,
            )
            .ok_or_else(|| ProtocolError::DeviceNotFound(format!("/dev/{part_name}")))
        }
        None => disk_info(disk_name, &labels)
            .ok_or_else(|| ProtocolError::DeviceNotFound(format!("/dev/{disk_name}"))),
    }
}

pub fn list_devices() -> Result<Vec<DeviceInfo>, ProtocolError> {
    let labels = label_by_device_name();
    let entries = fs::read_dir(SYS_BLOCK).map_err(io_err)?;
    let mut disk_names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| is_real_disk(name))
        .collect();
    disk_names.sort();

    Ok(disk_names
        .iter()
        .filter_map(|name| disk_info(name, &labels))
        .collect())
}

pub fn open_device(
    state: &mut HelperState,
    device_id: &str,
) -> Result<(DeviceHandle, DeviceInfo), ProtocolError> {
    let (disk_name, part_name) = locate_in_sysfs(device_id)?;
    let info = info_for(&disk_name, part_name.as_deref())?;

    // Best-effort unmount so the live filesystem driver stops writing
    // underneath the raw read handle -- same integrity rationale as
    // `macos.rs`'s copy of this step. Not fatal: opening the block device
    // node directly for raw reads works regardless of mount state, and the
    // running system's own root/boot device can never be unmounted live
    // anyway (the same "analyze the machine you're running on" case
    // `macos.rs` documents).
    match Command::new("umount").arg(device_id).status() {
        Ok(status) if !status.success() => {
            crate::logging::log(&format!(
                "umount {device_id} failed (continuing with it still mounted, if it was)"
            ));
        }
        Err(e) => {
            crate::logging::log(&format!("failed to invoke umount for {device_id}: {e}"));
        }
        _ => {}
    }

    let open_entry = match OpenOptions::new().read(true).write(false).open(device_id) {
        Ok(file) => OpenDevice::Ready(file),
        // Deferred rather than failing the whole open -- mirrors
        // `macos.rs`'s copy of this same logic; see `OpenDevice::Failed`'s
        // doc comment. Any other error still fails `open_device` outright,
        // unchanged.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            OpenDevice::Failed(e.to_string())
        }
        Err(e) => return Err(io_err(e)),
    };

    let handle = state.allocate_handle();
    state.open_devices.insert(handle, open_entry);
    Ok((handle, info))
}

pub fn read_at(
    state: &mut HelperState,
    handle: DeviceHandle,
    offset: u64,
    length: u32,
) -> Result<Vec<u8>, ProtocolError> {
    let open = state
        .open_devices
        .get(&handle)
        .ok_or(ProtocolError::UnknownHandle(handle.0))?;
    let file = match open {
        OpenDevice::Ready(file) => file,
        OpenDevice::Failed(msg) => return Err(ProtocolError::Io(msg.clone())),
    };
    if length > forensics_device_protocol::MAX_READ_BYTES {
        return Err(ProtocolError::Io(format!(
            "read of {length} bytes exceeds the {} byte limit",
            forensics_device_protocol::MAX_READ_BYTES
        )));
    }
    let mut buf = vec![0u8; length as usize];
    let n = file.read_at(&mut buf, offset).map_err(io_err)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn close_device(state: &mut HelperState, handle: DeviceHandle) {
    state.open_devices.remove(&handle);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercises the real sysfs-backed listing against whatever hardware
    /// the test machine actually has -- unlike
    /// `forensics_core::datasource::device_enum`'s unprivileged version, no
    /// elevation is needed for this, only for `open_device`/`read_at`, so
    /// this runs as a normal (non-`#[ignore]`) test on any Linux machine
    /// or CI runner.
    #[test]
    fn list_devices_matches_real_hardware() {
        let devices = list_devices().expect("/sys/block-backed listing should succeed");
        assert!(
            !devices.is_empty(),
            "every Linux machine has at least a boot disk"
        );
        for device in &devices {
            assert!(device.device_id.starts_with("/dev/"));
            assert!(device.sector_size > 0);
        }
    }

    #[test]
    fn locate_in_sysfs_rejects_path_traversal() {
        assert!(locate_in_sysfs("../../etc/passwd").is_err());
        assert!(locate_in_sysfs("/dev/../etc/passwd").is_err());
        assert!(locate_in_sysfs("/dev/").is_err());
        assert!(locate_in_sysfs("not-a-dev-path").is_err());
    }
}
