//! Windows elevation: `ShellExecuteExW` with the `"runas"` verb (triggers
//! the UAC prompt), then a named-pipe client connection to the elevated
//! helper. See the Phase 2 plan for why the pipe's security descriptor
//! (set on the helper/server side, `forensics-device-helper`'s
//! `device_helper_windows_ipc` module) is the single highest-risk detail
//! in this whole design and must be verified empirically.

use std::fs::OpenOptions;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use forensics_core::datasource::device::HelperTransport;
use forensics_core::error::ForensicsError;
use forensics_device_protocol::{read_message, write_message, Request, Response, PROTOCOL_VERSION};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::GetProcessId;
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use super::HelperHandle;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(150);

fn helper_unavailable(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::HelperUnavailable(msg.into())
}

/// Same deliberate simplification as the macOS side: locates the helper
/// next to the running app's own executable rather than through Tauri's
/// sidecar (`externalBin`) resolution, which is the correct mechanism for
/// a signed/notarized release but not needed to get this pass working.
fn resolve_helper_path() -> Result<PathBuf, ForensicsError> {
    let exe = std::env::current_exe().map_err(|e| helper_unavailable(e.to_string()))?;
    let dir = exe
        .parent()
        .ok_or_else(|| helper_unavailable("could not determine the app's own directory"))?;
    let candidate = dir.join("forensics-device-helper.exe");
    if candidate.exists() {
        Ok(candidate)
    } else {
        Err(helper_unavailable(format!(
            "device helper binary not found at {} — build it with \
             `cargo build -p forensics-device-helper`",
            candidate.display()
        )))
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// This process's user, as a SID string (`S-1-5-21-...`).
fn current_user_sid() -> Result<String, ForensicsError> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let fail = |e: windows::core::Error| helper_unavailable(format!("user SID unavailable: {e}"));
    // SAFETY: standard token query; the buffer is sized by the first call
    // and 8-byte aligned (u64) for TOKEN_USER; the string ConvertSid...
    // allocates is freed with LocalFree, the token handle closed.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(fail)?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let queried = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        queried.map_err(fail)?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text = windows::core::PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text).map_err(fail)?;
        let sid = text.to_string();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        sid.map_err(|e| helper_unavailable(format!("user SID unavailable: {e}")))
    }
}

fn random_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{nanos:x}-{}", std::process::id())
}

/// Launches the helper elevated via the UAC `"runas"` verb and returns its
/// process handle (kept for the PID cross-check below; also usable later
/// for `WaitForSingleObject`-based death detection, per the plan).
fn launch_elevated(exe: &std::path::Path, args: &str) -> Result<HANDLE, ForensicsError> {
    let exe_wide = to_wide(&exe.to_string_lossy());
    let args_wide = to_wide(args);
    let verb_wide = to_wide("runas");

    // SAFETY: `SHELLEXECUTEINFOW` is a plain-old-data struct; zero-init is
    // valid for every field before we explicitly set the ones we use, and
    // pointers here (exe_wide/args_wide/verb_wide) all outlive the call.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = PCWSTR(verb_wide.as_ptr());
    info.lpFile = PCWSTR(exe_wide.as_ptr());
    info.lpParameters = PCWSTR(args_wide.as_ptr());
    info.nShow = SW_HIDE.0;

    unsafe {
        ShellExecuteExW(&mut info).map_err(|e| {
            // A cancelled UAC prompt surfaces here as an error (commonly
            // ERROR_CANCELLED); we can't reliably distinguish "user clicked
            // No" from other launch failures, so both map to the same
            // outcome: no elevated helper is coming.
            let _ = e;
            ForensicsError::ElevationCancelled
        })?;
    }

    if info.hProcess.is_invalid() {
        return Err(ForensicsError::ElevationCancelled);
    }
    Ok(info.hProcess)
}

fn connect_pipe_with_retry(pipe_path: &str, deadline: Instant) -> io::Result<std::fs::File> {
    loop {
        match OpenOptions::new().read(true).write(true).open(pipe_path) {
            Ok(f) => return Ok(f),
            Err(e) if Instant::now() > deadline => return Err(e),
            Err(_) => std::thread::sleep(POLL_INTERVAL),
        }
    }
}

pub fn launch_and_connect() -> Result<Arc<dyn HelperTransport>, ForensicsError> {
    let helper_path = resolve_helper_path()?;
    let pipe_name = format!(r"\\.\pipe\forensics-device-helper-{}", random_suffix());
    // The helper admits this user's SID and this process only.
    let sid = current_user_sid()?;
    let args = format!(
        r#"--transport pipe --name "{pipe_name}" --client-pid {} --client-sid {sid}"#,
        std::process::id()
    );

    let process_handle = launch_elevated(&helper_path, &args)?;
    let launched_pid = unsafe { GetProcessId(process_handle) };

    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut stream = connect_pipe_with_retry(&pipe_name, deadline)
        .map_err(|e| helper_unavailable(format!("failed to connect to device helper: {e}")))?;

    // Who serves the pipe, as Windows knows it -- not as the server says
    // (a process that took the name first would answer `Hello` with the
    // launched PID): it must be the process just elevated.
    let mut server_pid = 0u32;
    let known = unsafe {
        use std::os::windows::io::AsRawHandle;
        windows::Win32::System::Pipes::GetNamedPipeServerProcessId(
            HANDLE(stream.as_raw_handle()),
            &mut server_pid,
        )
    };
    if known.is_err() || server_pid != launched_pid {
        unsafe {
            let _ = CloseHandle(process_handle);
        }
        return Err(helper_unavailable(format!(
            "device helper PID mismatch: launched {launched_pid}, pipe served by {server_pid}"
        )));
    }

    write_message(
        &mut stream,
        &Request::Hello {
            client_protocol_version: PROTOCOL_VERSION,
        },
    )
    .map_err(|e| helper_unavailable(e.to_string()))?;

    let helper_pid = match read_message::<_, Response>(&mut stream)
        .map_err(|e| helper_unavailable(e.to_string()))?
    {
        Response::Hello {
            helper_protocol_version,
            helper_pid,
        } if helper_protocol_version == PROTOCOL_VERSION => helper_pid,
        Response::Hello {
            helper_protocol_version,
            ..
        } => {
            return Err(ForensicsError::ProtocolVersionMismatch {
                app: PROTOCOL_VERSION,
                helper: helper_protocol_version,
            });
        }
        other => {
            return Err(helper_unavailable(format!(
                "unexpected handshake response from device helper: {other:?}"
            )));
        }
    };

    // A local process feeding fabricated "raw sector" bytes back to a
    // forensics tool would be a serious integrity problem, so this check
    // is cheap insurance directly in service of the project's #1 priority
    // (data-integrity preservation): the process that answered on the pipe
    // must be the exact one we just asked Windows to elevate.
    if helper_pid != launched_pid {
        unsafe {
            let _ = CloseHandle(process_handle);
        }
        return Err(helper_unavailable(format!(
            "device helper PID mismatch: launched {launched_pid}, handshake reported {helper_pid}"
        )));
    }

    forensics_core::log::journal::device_helper_started(helper_pid);
    unsafe {
        let _ = CloseHandle(process_handle);
    }

    Ok(Arc::new(HelperHandle {
        stream: Mutex::new(Box::new(stream)),
    }))
}
