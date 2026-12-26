//! Minimal, dependency-free logging to a fixed-path file, independent of
//! whatever redirection (or lack of it) the launching mechanism provides.
//! macOS's `osascript` launch redirects stdout/stderr to a log file itself
//! (see `src-tauri`'s `device_helper/macos.rs`), but `ShellExecuteExW` on
//! Windows has no equivalent — without this, a helper crash or unexpected
//! response there would be completely unobservable.

#[cfg(windows)]
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;
use std::time::Instant;

use forensics_device_protocol::Response;

static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);
static START: Mutex<Option<Instant>> = Mutex::new(None);

pub fn init() {
    *START.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
    // Windows only: on macOS and Linux the launcher already sends stderr to
    // `helper.log` in a directory private to the user. A second file under
    // `temp_dir()` -- `/tmp` once `pkexec` has cleared `TMPDIR` -- was a file
    // root opened by a predictable name, following symlinks: another local
    // user could have made root write wherever they liked.
    #[cfg(windows)]
    {
        let path = std::env::temp_dir().join(format!(
            "forensics-device-helper-{}.log",
            std::process::id()
        ));
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&path) {
            *LOG_FILE.lock().unwrap_or_else(|p| p.into_inner()) = Some(file);
        }
    }
    // A real Rust panic (as opposed to a hard access violation, which this
    // can't catch) is otherwise invisible when launched without a console
    // — capture its message before the process exits.
    std::panic::set_hook(Box::new(|info| {
        log(&format!("PANIC: {info}"));
    }));
    log("helper starting");
}

pub fn log(msg: &str) {
    let elapsed_ms = START
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .map(|start| start.elapsed().as_millis())
        .unwrap_or(0);
    let line = format!("[{}][+{elapsed_ms}ms] {msg}", std::process::id());
    eprintln!("{line}");
    if let Some(file) = LOG_FILE.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        let _ = writeln!(file, "{line}");
        let _ = file.flush();
    }
}

/// A human-readable one-liner for `Response` that never dumps `Data`'s raw
/// byte payload (which can be up to `MAX_MESSAGE_BYTES`) into the log.
pub fn summarize_response(resp: &Response) -> String {
    match resp {
        Response::Data { bytes_read, data } => {
            format!(
                "Data {{ bytes_read: {bytes_read}, data.len(): {} }}",
                data.len()
            )
        }
        other => format!("{other:?}"),
    }
}
