use std::collections::HashMap;

use forensics_device_protocol::DeviceHandle;

#[cfg(unix)]
pub enum OpenDevice {
    Ready(std::fs::File),
    /// The raw `open()` failed with a permission/access-denied error
    /// (typically macOS EPERM on an individual APFS volume node) -- the
    /// handle is still registered and valid, but every subsequent read
    /// against it fails with this same message. This lets a device that
    /// can't be read at all still become a normal, selectable source
    /// (its own `open_device` call succeeds) instead of failing the whole
    /// open outright -- reusing the exact error path already in place for
    /// "opens fine, some reads fail" (per-region `.hex-row--error` in the
    /// hex viewer) rather than a second, blocking failure mode.
    Failed(String),
}

#[cfg(windows)]
pub enum OpenDevice {
    Ready(crate::device::windows::WindowsHandle),
    // Not constructed yet on Windows -- `open_device` there still fails
    // outright on any error (see `device/windows.rs`'s doc comment on why
    // this wasn't extended to Windows in this pass) -- kept here so the
    // type stays uniform across platforms and `read_at`'s match stays
    // exhaustive against future Windows support.
    #[allow(dead_code)]
    Failed(String),
}

#[derive(Default)]
pub struct HelperState {
    next_handle: u32,
    pub open_devices: HashMap<DeviceHandle, OpenDevice>,
}

impl HelperState {
    pub fn allocate_handle(&mut self) -> DeviceHandle {
        self.next_handle += 1;
        DeviceHandle(self.next_handle)
    }
}
