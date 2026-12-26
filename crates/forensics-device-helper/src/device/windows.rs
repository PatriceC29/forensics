use std::ffi::c_void;
use std::mem::size_of;

use forensics_device_protocol::{DeviceHandle, DeviceInfo, DeviceKind, ProtocolError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, SetFilePointerEx, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, STORAGE_BUS_TYPE,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, DISK_GEOMETRY_EX,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_DESCRIPTOR,
    STORAGE_PROPERTY_QUERY,
};
use windows::Win32::System::IO::DeviceIoControl;

use crate::state::{HelperState, OpenDevice};

// Windows doesn't expose a cheap "list physical drive numbers" call, but
// `\\.\PhysicalDriveN` numbers are small and contiguous in practice, so
// probing a generous bounded range and skipping the ones that don't exist
// is the well-established pragmatic approach many disk tools use, instead
// of the considerably more error-prone SetupDiGetClassDevsW device
// interface enumeration dance.
const MAX_PROBE_INDEX: u32 = 64;

fn win_err(e: windows::core::Error) -> ProtocolError {
    ProtocolError::Io(e.to_string())
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Opens a physical drive handle for metadata queries only
/// (`dwDesiredAccess = 0`). Windows allows this without administrator
/// rights — it's specifically requesting `GENERIC_READ` (real data access)
/// that requires elevation, not opening the device object to ask about it.
fn open_query_only(device_path: &str) -> windows::core::Result<HANDLE> {
    let wide = to_wide(device_path);
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
}

/// Opens a physical drive handle for actual data reads. `GENERIC_READ`
/// only, never `GENERIC_WRITE` — the same read-only-at-the-OS-level
/// guarantee `file_source.rs::open_readonly` gives Phase 1's file backend,
/// applied here to the raw device node.
fn open_readonly(device_path: &str) -> windows::core::Result<HANDLE> {
    let wide = to_wide(device_path);
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
}

/// Reads a null-terminated ANSI string out of `buffer` at `offset`, per the
/// `STORAGE_DEVICE_DESCRIPTOR` convention where an offset of 0 means the
/// field is not present.
fn read_ansi_field(buffer: &[u8], offset: u32) -> Option<String> {
    if offset == 0 {
        return None;
    }
    let start = offset as usize;
    if start >= buffer.len() {
        return None;
    }
    let end = buffer[start..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| start + p)
        .unwrap_or(buffer.len());
    let s = String::from_utf8_lossy(&buffer[start..end])
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn bus_type_name(bus_type: STORAGE_BUS_TYPE) -> Option<String> {
    // Matches the subset of `STORAGE_BUS_TYPE` values worth surfacing to
    // the confirmation modal; anything else is left as `None` rather than
    // guessed at.
    let name = match bus_type.0 {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        7 => "USB",
        8 => "RAID",
        10 => "SATA",
        11 => "SAS",
        17 => "NVMe",
        _ => return None,
    };
    Some(name.to_string())
}

struct QueriedInfo {
    vendor: Option<String>,
    model: Option<String>,
    serial: Option<String>,
    bus_type: Option<String>,
    is_removable: bool,
    size_bytes: u64,
    sector_size: u32,
}

fn query_device_info(handle: HANDLE) -> Result<QueriedInfo, ProtocolError> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..Default::default()
    };
    let mut prop_buffer = vec![0u8; 1024];
    let mut bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(prop_buffer.as_mut_ptr() as *mut c_void),
            prop_buffer.len() as u32,
            Some(&mut bytes_returned),
            None,
        )
        .map_err(win_err)?;
    }
    let descriptor = unsafe { &*(prop_buffer.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    let vendor = read_ansi_field(&prop_buffer, descriptor.VendorIdOffset);
    let product = read_ansi_field(&prop_buffer, descriptor.ProductIdOffset);
    let serial = read_ansi_field(&prop_buffer, descriptor.SerialNumberOffset);
    let model = match (&vendor, product) {
        (Some(v), Some(p)) => Some(format!("{v} {p}").trim().to_string()),
        (None, Some(p)) => Some(p),
        (Some(v), None) => Some(v.clone()),
        (None, None) => None,
    };
    let bus_type = bus_type_name(descriptor.BusType);
    let is_removable = descriptor.RemovableMedia;

    let mut geom_buffer = vec![0u8; size_of::<DISK_GEOMETRY_EX>() + 64];
    let mut geom_bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            None,
            0,
            Some(geom_buffer.as_mut_ptr() as *mut c_void),
            geom_buffer.len() as u32,
            Some(&mut geom_bytes_returned),
            None,
        )
        .map_err(win_err)?;
    }
    let geometry = unsafe { &*(geom_buffer.as_ptr() as *const DISK_GEOMETRY_EX) };
    let size_bytes = geometry.DiskSize as u64;
    let sector_size = geometry.Geometry.BytesPerSector.max(1);

    Ok(QueriedInfo {
        vendor,
        model,
        serial,
        bus_type,
        is_removable,
        size_bytes,
        sector_size,
    })
}

fn info_for(device_path: &str) -> Result<DeviceInfo, ProtocolError> {
    let handle = open_query_only(device_path).map_err(win_err)?;
    let result = query_device_info(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    let queried = result?;
    let display_name = queried
        .model
        .clone()
        .unwrap_or_else(|| device_path.to_string());
    Ok(DeviceInfo {
        device_id: device_path.to_string(),
        display_name,
        vendor: queried.vendor,
        model: queried.model,
        serial: queried.serial,
        bus_type: queried.bus_type,
        size_bytes: queried.size_bytes,
        sector_size: queried.sector_size,
        is_removable: queried.is_removable,
        // No known Windows equivalent of macOS's OSInternalMedia.
        is_os_reserved: false,
        // No snapshot concept exposed for Windows physical drives.
        is_snapshot: false,
        // Logical-volume enumeration isn't implemented yet on Windows;
        // every entry this backend produces is a whole physical disk.
        kind: DeviceKind::Physical,
        parent_device_id: None,
        volume_uuid: None,
        filesystem_name: None,
        used_bytes: None,
        free_bytes: None,
    })
}

pub fn list_devices() -> Result<Vec<DeviceInfo>, ProtocolError> {
    let mut devices = Vec::new();
    for n in 0..MAX_PROBE_INDEX {
        let device_path = format!(r"\\.\PhysicalDrive{n}");
        if let Ok(info) = info_for(&device_path) {
            devices.push(info);
        }
    }
    Ok(devices)
}

/// Defends against a malformed/hostile `device_id` being used to build a
/// Win32 path outside `\\.\PhysicalDriveN` or `\\?\Volume{<GUID>}`.
fn validate_device_id(device_id: &str) -> Result<(), ProtocolError> {
    let is_physical_drive = device_id
        .strip_prefix(r"\\.\PhysicalDrive")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    let is_volume = device_id
        .strip_prefix(r"\\?\Volume{")
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(|guid| {
            guid.len() == 36 && guid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        });
    if is_physical_drive || is_volume {
        Ok(())
    } else {
        Err(ProtocolError::DeviceNotFound(device_id.to_string()))
    }
}

pub fn open_device(
    state: &mut HelperState,
    device_id: &str,
) -> Result<(DeviceHandle, DeviceInfo), ProtocolError> {
    validate_device_id(device_id)?;
    let handle = open_query_only(device_id).map_err(win_err)?;
    let queried = match query_device_info(handle) {
        Ok(q) => q,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(e);
        }
    };
    unsafe {
        let _ = CloseHandle(handle);
    }

    // Re-open with real read access. Unlike macOS, Windows does not
    // require an explicit volume dismount to read a physical drive object
    // directly -- flagged in the Phase 2 plan as something to verify
    // empirically in the VM rather than assumed, since driver behavior can
    // vary.
    //
    // Unlike macOS/Linux's copy of this same step, an access-denied error
    // here still fails `open_device` outright rather than deferring to
    // `OpenDevice::Failed` (see that type's doc comment for the general
    // mechanism). `win_err` converts a `windows::core::Error` straight to
    // a `ProtocolError::Io(String)`, losing the structured HRESULT before
    // we'd get a chance to check it -- distinguishing "access denied"
    // from other failures here needs matching `ERROR_ACCESS_DENIED`
    // before that conversion, deliberately not guessed at without a way
    // to verify it against a real access-denied case on Windows.
    let read_handle = open_readonly(device_id).map_err(win_err)?;

    let display_name = queried
        .model
        .clone()
        .unwrap_or_else(|| device_id.to_string());
    let info = DeviceInfo {
        device_id: device_id.to_string(),
        display_name,
        vendor: queried.vendor,
        model: queried.model,
        serial: queried.serial,
        bus_type: queried.bus_type,
        size_bytes: queried.size_bytes,
        sector_size: queried.sector_size,
        is_removable: queried.is_removable,
        // No known Windows equivalent of macOS's OSInternalMedia.
        is_os_reserved: false,
        // No snapshot concept exposed for Windows physical drives.
        is_snapshot: false,
        kind: DeviceKind::Physical,
        parent_device_id: None,
        volume_uuid: None,
        filesystem_name: None,
        used_bytes: None,
        free_bytes: None,
    };

    let handle_id = state.allocate_handle();
    state
        .open_devices
        .insert(handle_id, OpenDevice::Ready(WindowsHandle(read_handle)));
    Ok((handle_id, info))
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
    let win_handle = match open {
        OpenDevice::Ready(h) => h.0,
        // Nothing constructs this variant on Windows yet -- `open_device`
        // above still fails outright on any error -- but the match must
        // stay exhaustive since the enum is shared with macOS/Linux.
        OpenDevice::Failed(msg) => return Err(ProtocolError::Io(msg.clone())),
    };

    // The handle was opened without `FILE_FLAG_OVERLAPPED` (see
    // `open_readonly`), so positioning via an `OVERLAPPED.Offset`/
    // `OffsetHigh` pair passed to `ReadFile` would be silently ignored (it
    // only applies to handles actually opened for overlapped I/O) --
    // `SetFilePointerEx` + a plain, fully synchronous `ReadFile` is the
    // correct pairing here. The dispatch loop that calls this is
    // single-threaded per connection (see `main.rs::serve`), so a
    // stateful seek-then-read has no concurrent-caller race to worry
    // about.
    unsafe {
        SetFilePointerEx(win_handle, offset as i64, None, FILE_BEGIN).map_err(win_err)?;
    }

    if length > forensics_device_protocol::MAX_READ_BYTES {
        return Err(ProtocolError::Io(format!(
            "read of {length} bytes exceeds the {} byte limit",
            forensics_device_protocol::MAX_READ_BYTES
        )));
    }
    let mut buf = vec![0u8; length as usize];
    let mut bytes_read = 0u32;
    unsafe {
        ReadFile(
            win_handle,
            Some(buf.as_mut_slice()),
            Some(&mut bytes_read),
            None,
        )
        .map_err(win_err)?;
    }
    buf.truncate(bytes_read as usize);
    Ok(buf)
}

pub fn close_device(state: &mut HelperState, handle: DeviceHandle) {
    if let Some(OpenDevice::Ready(h)) = state.open_devices.remove(&handle) {
        unsafe {
            let _ = CloseHandle(h.0);
        }
    }
}

/// `HANDLE` isn't `Send` by default in windows-rs (it's just a wrapped
/// pointer-sized value); the helper is single-threaded around its device
/// table (see `main.rs`'s single-connection dispatch loop), so this is
/// sound -- wrapping it makes that explicit rather than fighting the
/// compiler with unsafe impls scattered elsewhere.
pub struct WindowsHandle(pub HANDLE);
unsafe impl Send for WindowsHandle {}
