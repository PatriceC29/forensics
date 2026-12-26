//! Linux elevation (cahier des charges §23 Phase 2): `pkexec`, the standard
//! graphical polkit elevation mechanism on Linux desktops — the equivalent
//! of macOS's `osascript ... with administrator privileges` used in
//! `macos.rs`, which this deliberately mirrors closely since the IPC
//! transport (a Unix domain socket under `$TMPDIR`) is *exactly* the same
//! on both platforms; only the elevation launch command differs.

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

/// A directory only this user can enter, for the helper's socket and log.
/// **The access boundary of a root process**: the helper's socket is mode
/// 0666 (the unprivileged app must connect to it) and it serves the first
/// client to connect -- in plain `/tmp` (world-writable, unlike macOS's
/// per-user `$TMPDIR`), another local user could connect first and read any
/// disk raw, or plant a symlink where root then writes its log.
/// `$XDG_RUNTIME_DIR` (`/run/user/<uid>`, 0700) when there is one, else a
/// fresh 0700 directory in `/tmp` -- created, never reused (`create` fails
/// on anything already there, a symlink included).
fn private_dir(suffix: &str) -> Result<PathBuf, ForensicsError> {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("forensics-device-helper-{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| helper_unavailable(format!("failed to create the helper's directory: {e}")))?;
    Ok(dir)
}

/// Single-quotes `s` for safe embedding as one shell word -- identical to
/// `macos.rs`'s copy of this helper, needed here for the same reason (see
/// `launch_and_connect`'s doc comment below).
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub fn launch_and_connect() -> Result<Arc<dyn HelperTransport>, ForensicsError> {
    let helper_path = resolve_helper_path()?;
    let suffix = random_suffix();
    let dir = private_dir(&suffix)?;
    let socket_path = dir.join("helper.sock");
    let log_path = dir.join("helper.log");

    // Pointing `pkexec` straight at the helper binary (as an earlier pass
    // of this code did) hangs forever: unlike `osascript`'s `do shell
    // script`, `pkexec` execs its target directly and blocks in `status()`
    // until *that process* exits -- and the helper is a long-running
    // daemon that never exits on its own, so the app would sit waiting on
    // a process that runs indefinitely. Fixed the same way `macos.rs`
    // handles the analogous case: point the privileged command at a shell
    // that forks the real helper into the background and returns
    // immediately, so `pkexec`'s own child (the shell) exits right away
    // while the backgrounded helper keeps running under the elevated
    // shell's process tree.
    //
    // Unlike `macos.rs`, no `disown` here: `pkexec`'s target is run via
    // `/bin/sh`, which on Ubuntu (and most Linux distros) is `dash`, not
    // bash -- `disown` is a bash job-control builtin `dash` doesn't have,
    // and running it as a plain command fails, giving the whole `-c`
    // script a nonzero exit status that this function would misread as
    // "elevation cancelled" even though the helper had already started
    // successfully (confirmed: the helper survives its `dash` parent
    // exiting even without `disown` -- a background job doesn't get
    // SIGHUP'd by a one-shot `sh -c` script the way an interactive shell's
    // job control would).
    // `set -C`: the root shell opens the log with `O_EXCL`, so a symbolic
    // link planted at that path (to `/etc/shadow`...) is refused instead of
    // being truncated as root.
    let shell_cmd = format!(
        "set -C; {} --transport socket --name {} --client-pid {} > {} 2>&1 < /dev/null &",
        shell_quote(&helper_path.to_string_lossy()),
        shell_quote(&socket_path.to_string_lossy()),
        std::process::id(),
        shell_quote(&log_path.to_string_lossy()),
    );

    let status = Command::new("pkexec")
        .arg("/bin/sh")
        .arg("-c")
        .arg(&shell_cmd)
        .status()
        .map_err(|e| helper_unavailable(format!("failed to launch device helper: {e}")))?;
    if !status.success() {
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
