#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{close_device, list_devices, open_device, read_at};

#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub use windows::{close_device, list_devices, open_device, read_at};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{close_device, list_devices, open_device, read_at};

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod unimplemented_platform {
    use forensics_device_protocol::{DeviceHandle, DeviceInfo, ProtocolError};

    use crate::state::HelperState;

    pub fn list_devices() -> Result<Vec<DeviceInfo>, ProtocolError> {
        Err(ProtocolError::Unsupported)
    }

    pub fn open_device(
        _state: &mut HelperState,
        _device_id: &str,
    ) -> Result<(DeviceHandle, DeviceInfo), ProtocolError> {
        Err(ProtocolError::Unsupported)
    }

    pub fn read_at(
        _state: &mut HelperState,
        _handle: DeviceHandle,
        _offset: u64,
        _length: u32,
    ) -> Result<Vec<u8>, ProtocolError> {
        Err(ProtocolError::Unsupported)
    }

    pub fn close_device(_state: &mut HelperState, _handle: DeviceHandle) {}
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub use unimplemented_platform::{close_device, list_devices, open_device, read_at};
