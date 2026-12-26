//! Owns the connection to the privileged `forensics-device-helper` process:
//! launching it with OS-native elevation, the IPC transport, and the
//! `HelperTransport` implementation `forensics-core`'s `PhysicalDeviceSource`
//! and `PhysicalDeviceProvider` depend on (see
//! `forensics_core::datasource::device`). `forensics-core` itself stays
//! agnostic of Tauri and of how elevation happens on each OS — this module
//! is the only place that knowledge lives.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex, PoisonError};

use forensics_core::datasource::device::HelperTransport;
use forensics_core::error::ForensicsError;
use forensics_device_protocol::{read_message, write_message, Request, Response};

#[cfg(target_os = "macos")]
mod macos;

#[cfg(windows)]
mod windows;

// Design-only, unverified — see linux.rs's module doc comment.
#[cfg(target_os = "linux")]
mod linux;

/// Any full-duplex byte stream the connected helper talks over — a
/// `UnixStream` on macOS/Linux, a named-pipe-backed `File` on Windows.
/// Boxed so `HelperHandle` doesn't need a platform-specific field type.
trait DuplexStream: Read + Write + Send {}
impl<T: Read + Write + Send> DuplexStream for T {}

pub struct HelperHandle {
    stream: Mutex<Box<dyn DuplexStream>>,
}

impl HelperTransport for HelperHandle {
    fn request(&self, req: Request) -> Result<Response, ForensicsError> {
        let mut stream = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        write_message(&mut *stream, &req)
            .map_err(|e| ForensicsError::HelperUnavailable(e.to_string()))?;
        read_message(&mut *stream).map_err(|e| ForensicsError::HelperUnavailable(e.to_string()))
    }
}

/// Builds the lazy connector passed into
/// `SourceProviderRegistry::with_defaults` — invoked only on the first real
/// device request, never at `AppState` construction time.
pub fn connector(
) -> impl Fn() -> Result<Arc<dyn HelperTransport>, ForensicsError> + Send + Sync + 'static {
    || connect()
}

fn connect() -> Result<Arc<dyn HelperTransport>, ForensicsError> {
    #[cfg(target_os = "macos")]
    {
        macos::launch_and_connect()
    }
    #[cfg(windows)]
    {
        windows::launch_and_connect()
    }
    #[cfg(target_os = "linux")]
    {
        linux::launch_and_connect()
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        Err(ForensicsError::Unsupported(
            "device helper elevation not implemented on this platform yet".into(),
        ))
    }
}
