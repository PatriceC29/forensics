//! Journaling per spec §20: key operations (source opens, hashing, search,
//! extraction, errors, ...) are recorded as structured JSON-lines events so
//! a later phase can replay the log into an analysis report.

use std::path::Path;

/// Initializes JSON-lines file logging. The returned guard must be kept
/// alive for the process lifetime (dropping it stops the background writer
/// thread and flushes pending records).
///
/// Requires `tracing-subscriber`'s default `tracing-log` feature disabled
/// (see Cargo.toml): that feature makes `.init()` also grab the global `log`
/// crate logger, which panics `tauri_plugin_log`'s own `log::set_logger`
/// call in debug builds ("attempted to set a logger after the logging
/// system was already initialized").
pub fn init_file_logging(
    log_dir: &Path,
) -> std::io::Result<tracing_appender::non_blocking::WorkerGuard> {
    std::fs::create_dir_all(log_dir)?;
    let file_appender = tracing_appender::rolling::daily(log_dir, "forensics.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
    tracing_subscriber::fmt()
        .json()
        .with_writer(non_blocking)
        // `from_default_env()` alone filters out everything (including our
        // own `info!` journal events) when `RUST_LOG` isn't set -- which is
        // always, for an end user running the packaged app. Default to
        // "info" so the journal works out of the box; `RUST_LOG` still
        // overrides for debugging.
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    Ok(guard)
}

/// Typed wrappers over the §20 required event set, so call sites can't
/// misspell an event name or omit a field the journal is meant to capture.
pub mod journal {
    use tracing::{error, info};

    pub fn source_opened(source_id: u64, display_name: &str, backend_kind: &str) {
        info!(
            event = "source_opened",
            source_id, display_name, backend_kind
        );
    }

    pub fn hash_computed(source_id: u64, algorithm: &str, digest_hex: &str) {
        info!(event = "hash_computed", source_id, algorithm, digest_hex);
    }

    pub fn raw_search_performed(search_id: i64, kind: &str, hits: usize, state: &str) {
        info!(event = "raw_search_performed", search_id, kind, hits, state);
    }

    pub fn device_helper_started(pid: u32) {
        info!(event = "device_helper_started", pid);
    }

    pub fn device_opened(source_id: u64, device_id: &str, display_name: &str) {
        info!(event = "device_opened", source_id, device_id, display_name);
    }

    pub fn device_helper_lost() {
        error!(event = "device_helper_lost");
    }

    pub fn acquisition_completed(
        source_id: u64,
        dest_path: &str,
        format: &str,
        bytes_copied: u64,
        cancelled: bool,
    ) {
        info!(
            event = "acquisition_completed",
            source_id, dest_path, format, bytes_copied, cancelled
        );
    }

    pub fn error(context: &str, message: &str) {
        error!(event = "error", context, message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_event_reaches_the_log_file() {
        let dir = tempfile::tempdir().unwrap();
        let guard = init_file_logging(dir.path()).unwrap();
        journal::source_opened(1, "test.img", "file");
        drop(guard);

        let log_file = std::fs::read_dir(dir.path())
            .unwrap()
            .find_map(|entry| entry.ok())
            .expect("a log file should have been created");
        let contents = std::fs::read_to_string(log_file.path()).unwrap();
        assert!(contents.contains("source_opened"));
    }
}
