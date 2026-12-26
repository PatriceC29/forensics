//! macOS elevation: `osascript ... with administrator privileges` (see the
//! Phase 2 plan for why this is the deliberate MVP choice over a full
//! `SMAppService`/XPC helper, which is real engineering weight better done
//! once the app is signed/notarized).

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use forensics_core::datasource::device::HelperTransport;
use forensics_core::error::ForensicsError;
use forensics_device_protocol::{read_message, write_message, Request, Response, PROTOCOL_VERSION};

use super::HelperHandle;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(150);

fn helper_unavailable(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::HelperUnavailable(msg.into())
}

/// Locates the helper binary next to the running app's own executable.
///
/// This is a deliberate simplification for the current pass: a properly
/// bundled/signed release should resolve this via Tauri's sidecar
/// (`externalBin`) mechanism instead, so the helper is signed and
/// notarized alongside the app. Both `forensics-desktop` and
/// `forensics-device-helper` are members of the same Cargo workspace and
/// land in the same `target/<profile>/` directory in dev/debug builds,
/// which is what this relies on.
fn resolve_helper_path() -> Result<PathBuf, ForensicsError> {
    let exe = std::env::current_exe().map_err(|e| helper_unavailable(e.to_string()))?;
    let dir = exe
        .parent()
        .ok_or_else(|| helper_unavailable("could not determine the app's own directory"))?;
    let candidate = dir.join("forensics-device-helper");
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

fn random_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{nanos:x}-{}", std::process::id())
}

/// Single-quotes `s` for safe embedding as one shell word.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Escapes `s` for embedding inside an AppleScript double-quoted string
/// literal (as opposed to `shell_quote`, which quotes for the shell
/// command itself — both layers are needed since the shell command is
/// nested inside `do shell script "..."`).
fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn launch_and_connect() -> Result<Arc<dyn HelperTransport>, ForensicsError> {
    let helper_path = resolve_helper_path()?;
    let tmp = std::env::temp_dir();
    let suffix = random_suffix();
    let socket_path = tmp.join(format!("forensics-device-helper-{suffix}.sock"));
    let log_path = tmp.join(format!("forensics-device-helper-{suffix}.log"));

    // `do shell script` is synchronous, so the actual helper is
    // backgrounded *inside* the elevated shell (`... & disown`) —
    // otherwise this call would block forever against a long-lived
    // process. The elevated shell itself just forks and returns almost
    // immediately.
    //
    // Deliberately *not* `nohup`: under Authorization Services'
    // `with administrator privileges` execution context there is no
    // controlling tty at all (not even the limited one a plain,
    // non-privileged `do shell script` gets), and `nohup` trying to
    // detach from it there fails outright — `nohup: can't detach from
    // console: Inappropriate ioctl for device` — with the backgrounded
    // command never actually starting (no process, no socket), rather
    // than the harmless warning-and-continue behavior it has in a normal
    // shell. Explicitly redirecting stdin from `/dev/null` (which is the
    // part that actually matters for a properly detached background
    // process here) avoids the whole codepath and backgrounds reliably in
    // both the elevated and non-elevated cases.
    // `set -C`: the root shell opens the log with `O_EXCL`, so a file or a
    // symbolic link planted at that path (to `/etc/sudoers`...) is refused
    // instead of being truncated as root.
    let shell_cmd = format!(
        "set -C; {} --transport socket --name {} --client-pid {} > {} 2>&1 < /dev/null & disown",
        shell_quote(&helper_path.to_string_lossy()),
        shell_quote(&socket_path.to_string_lossy()),
        std::process::id(),
        shell_quote(&log_path.to_string_lossy()),
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&shell_cmd)
    );

    let status = Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .status()
        .map_err(|e| helper_unavailable(format!("failed to launch device helper: {e}")))?;
    if !status.success() {
        // Covers both "user clicked Cancel" and any other AppleScript
        // failure -- we can't distinguish them from the exit status alone,
        // but both mean "no elevated helper is coming."
        return Err(ForensicsError::ElevationCancelled);
    }

    let deadline = Instant::now() + CONNECT_TIMEOUT;
    while !socket_path.exists() {
        if Instant::now() > deadline {
            return Err(helper_unavailable(
                "timed out waiting for the device helper to start",
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    let mut stream = std::os::unix::net::UnixStream::connect(&socket_path)
        .map_err(|e| helper_unavailable(format!("failed to connect to device helper: {e}")))?;

    write_message(
        &mut stream,
        &Request::Hello {
            client_protocol_version: PROTOCOL_VERSION,
        },
    )
    .map_err(|e| helper_unavailable(e.to_string()))?;

    match read_message::<_, Response>(&mut stream).map_err(|e| helper_unavailable(e.to_string()))? {
        Response::Hello {
            helper_protocol_version,
            helper_pid,
        } if helper_protocol_version == PROTOCOL_VERSION => {
            forensics_core::log::journal::device_helper_started(helper_pid);
        }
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
    }

    Ok(Arc::new(HelperHandle {
        stream: Mutex::new(Box::new(stream)),
    }))
}
