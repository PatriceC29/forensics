//! Case-aware journal wrappers (§21). Each function here calls the
//! existing file-based journal (`forensics_core::log::journal`) exactly as
//! before -- unconditionally, whether or not a case is open -- and, if a
//! case *is* open, also records the same event into that case's own
//! journal (`Case::record_journal_entry`), making it part of that case's
//! history rather than only the app-wide log.

use std::sync::OnceLock;

use forensics_core::case::reset::ResetCounts;
use serde_json::json;

use crate::state::{AppState, SourceId};

pub fn source_opened(
    state: &AppState,
    source_id: SourceId,
    display_name: &str,
    backend_kind: &str,
) {
    forensics_core::log::journal::source_opened(source_id, display_name, backend_kind);
    record(
        state,
        "source_opened",
        json!({
            "source_id": source_id,
            "display_name": display_name,
            "backend_kind": backend_kind,
        }),
    );
}

pub fn device_opened(state: &AppState, source_id: SourceId, device_id: &str, display_name: &str) {
    forensics_core::log::journal::device_opened(source_id, device_id, display_name);
    record(
        state,
        "device_opened",
        json!({
            "source_id": source_id,
            "device_id": device_id,
            "display_name": display_name,
        }),
    );
}

pub fn acquisition_completed(
    state: &AppState,
    source_id: SourceId,
    dest_path: &str,
    format: &str,
    bytes_copied: u64,
    cancelled: bool,
) {
    forensics_core::log::journal::acquisition_completed(
        source_id,
        dest_path,
        format,
        bytes_copied,
        cancelled,
    );
    record(
        state,
        "acquisition_completed",
        json!({
            "source_id": source_id,
            "dest_path": dest_path,
            "format": format,
            "bytes_copied": bytes_copied,
            "cancelled": cancelled,
        }),
    );
}

pub fn hash_computed(state: &AppState, source_id: SourceId, algorithm: &str, digest_hex: &str) {
    forensics_core::log::journal::hash_computed(source_id, algorithm, digest_hex);
    record(
        state,
        "hash_computed",
        json!({
            "source_id": source_id,
            "algorithm": algorithm,
            "digest_hex": digest_hex,
        }),
    );
}

/// An AFF4 container's recorded hash was checked against the bytes it covers.
pub fn aff4_hash_checked(
    state: &AppState,
    source_id: SourceId,
    urn: &str,
    algorithm: &str,
    recorded: &str,
    matches: bool,
) {
    record(
        state,
        "aff4_hash_checked",
        json!({
            "source_id": source_id,
            "urn": urn,
            "algorithm": algorithm,
            "recorded": recorded,
            "matches": matches,
        }),
    );
}

/// A raw search ("Recherche simple") ran: what was looked for stays in the
/// case's search itself, the journal says it ran, where and with what end.
pub fn raw_search_performed(
    state: &AppState,
    search_id: i64,
    kind: &str,
    sources: &str,
    hits: usize,
    end: &str,
) {
    forensics_core::log::journal::raw_search_performed(search_id, kind, hits, end);
    record(
        state,
        "raw_search_performed",
        json!({
            "search_id": search_id,
            "kind": kind,
            "sources": sources,
            "hits": hits,
            "state": end,
        }),
    );
}

/// A source was carved ("Récupérer des fichiers (carving)"): how many files
/// were found, whether part of it was unreadable or the scan hit its cap.
pub fn carving_performed(
    state: &AppState,
    source_row_id: i64,
    files: usize,
    unreadable: u64,
    truncated: bool,
) {
    record(
        state,
        "carving_performed",
        json!({
            "source_id": source_row_id,
            "files": files,
            "unreadable_bytes": unreadable,
            "truncated": truncated,
        }),
    );
}

/// A list of files was exported from the file browser (`list_export_commands`):
/// how many rows, in what format, into which files.
pub fn list_exported(state: &AppState, rows: usize, format: &str, files: &[String]) {
    record(
        state,
        "list_exported",
        json!({ "rows": rows, "format": format, "files": files }),
    );
}

pub fn text_search_deleted(state: &AppState, search_id: i64) {
    record(
        state,
        "text_search_deleted",
        json!({ "search_id": search_id }),
    );
}

pub fn raw_search_deleted(state: &AppState, search_id: i64) {
    record(
        state,
        "raw_search_deleted",
        json!({ "search_id": search_id }),
    );
}

// Tags and notes (§6.1, §6.5) are case-level operations with no meaning
// outside a case, so -- unlike the wrappers above -- they record only into
// the case's own journal, never the app-wide file log.

pub fn tag_created(state: &AppState, name: &str) {
    record(state, "tag_created", json!({ "name": name }));
}

/// The case was saved by itself when `reason` (a treatment, an inventory) ended.
pub fn case_autosaved(state: &AppState, reason: &str) {
    record(state, "case_autosaved", json!({ "reason": reason }));
}

/// An attachment of a mail message was written out of the application.
pub fn mail_attachment_saved(state: &AppState, message_id: i64, index: u32, path: &str, size: u64) {
    record(
        state,
        "mail_attachment_saved",
        json!({ "message_id": message_id, "attachment": index, "path": path, "size": size }),
    );
}

/// A mail message was shown decrypted: by which key, or by a passphrase alone
/// (the passphrase itself is never journalled).
pub fn mail_pgp_decrypted(state: &AppState, message_id: i64, fingerprint: Option<&str>) {
    record(
        state,
        "mail_pgp_decrypted",
        match fingerprint {
            Some(key) => json!({ "message_id": message_id, "key": key }),
            None => json!({ "message_id": message_id, "passphrase_only": true }),
        },
    );
}

/// An OpenPGP file of a volume was decrypted for the viewer: by which key, or
/// by a passphrase alone (never the passphrase).
pub fn pgp_file_decrypted(state: &AppState, path: &str, fingerprint: Option<&str>) {
    record(
        state,
        "pgp_file_decrypted",
        match fingerprint {
            Some(key) => json!({ "path": path, "key": key }),
            None => json!({ "path": path, "passphrase_only": true }),
        },
    );
}

/// Several rows (`file`, `artifact`, `mail`...) were tagged in one go.
pub fn items_tagged(state: &AppState, item: &str, count: usize, tag_id: i64) {
    record(
        state,
        "items_tagged",
        json!({ "item": item, "count": count, "tag_id": tag_id }),
    );
}

pub fn items_untagged(state: &AppState, item: &str, count: usize, tag_id: i64) {
    record(
        state,
        "items_untagged",
        json!({ "item": item, "count": count, "tag_id": tag_id }),
    );
}

pub fn tag_deleted(state: &AppState, tag_id: i64) {
    record(state, "tag_deleted", json!({ "tag_id": tag_id }));
}

/// Deliberately logs only `kind`/`id`, never `label` or the secret bytes
/// themselves (unlike a tag's own name) -- the journal is a second file
/// alongside the case's own, and a password/recovery key shouldn't gain a
/// second place to leak from just by being added to the trousseau.
pub fn case_secret_added(state: &AppState, id: i64, kind: &str) {
    record(
        state,
        "case_secret_added",
        json!({ "id": id, "kind": kind }),
    );
}

/// A list imported into the trousseau: how many, never which.
pub fn case_secrets_imported(state: &AppState, count: usize, kind: &str) {
    record(
        state,
        "case_secrets_imported",
        json!({ "count": count, "kind": kind }),
    );
}

/// The trousseau's passwords written to a file: how many, never which.
pub fn case_secrets_exported(state: &AppState, count: usize) {
    record(
        state,
        "case_secrets_exported",
        json!({ "count": count, "kind": "password" }),
    );
}

/// Passwords found in the evidence and added to the trousseau: how many, never which.
pub fn case_secrets_discovered(state: &AppState, count: usize, origin: &str) {
    record(
        state,
        "case_secrets_discovered",
        json!({ "count": count, "origin": origin }),
    );
}

/// A certificate file imported into the case's: how many certificates, how many
/// with their key, from which file -- never the keys nor the password.
pub fn case_certificates_imported(state: &AppState, count: usize, with_key: usize, file: &str) {
    record(
        state,
        "case_certificates_imported",
        json!({ "count": count, "with_key": with_key, "file": file }),
    );
}

pub fn case_certificate_deleted(state: &AppState, id: i64) {
    record(state, "case_certificate_deleted", json!({ "id": id }));
}

/// Never the keys: how many certificates joined the case's, and from what.
pub fn case_certificates_discovered(state: &AppState, count: usize, origin: &str) {
    record(
        state,
        "case_certificates_discovered",
        json!({ "count": count, "origin": origin }),
    );
}

/// Never the user names or passwords, nor the master password tried.
pub fn mail_logins_decrypted(
    state: &AppState,
    profile_id: i64,
    outcome: &str,
    with: Option<&str>,
    fields: usize,
    total: usize,
) {
    record(
        state,
        "mail_logins_decrypted",
        json!({
            "profile_id": profile_id, "outcome": outcome, "with": with,
            "fields": fields, "total": total,
        }),
    );
}

pub fn case_secret_deleted(state: &AppState, id: i64) {
    record(state, "case_secret_deleted", json!({ "id": id }));
}

/// A source reset to how it was when added: the case purged of its file
/// table and everything attached to it (what was removed is counted here),
/// its inventory to run again.
pub fn source_reset(state: &AppState, source_row_id: i64, counts: &ResetCounts) {
    let mut entry = counts.fields();
    entry["source_row_id"] = json!(source_row_id);
    record(state, "source_reset", entry);
}

/// The case purged of what the sources removed from it had left there.
pub fn removed_sources_purged(state: &AppState, counts: &ResetCounts) {
    record(state, "removed_sources_purged", counts.fields());
}

/// An encrypted source (a BitLocker volume) unlocked by a case secret not
/// recorded for it before -- the secret's id and kind, never its value.
pub fn source_unlocked(
    state: &AppState,
    source_row_id: i64,
    name: &str,
    kind: &str,
    secret_id: i64,
) {
    record(
        state,
        "source_unlocked",
        json!({
            "source_row_id": source_row_id,
            "name": name,
            "secret_kind": kind,
            "secret_id": secret_id,
        }),
    );
}

/// An encrypted APFS volume was opened with a secret of the case (which one
/// is not recorded: a password never reaches the journal).
pub fn apfs_volume_unlocked(state: &AppState, source_id: SourceId, name: &str) {
    record(
        state,
        "apfs_volume_unlocked",
        json!({ "source_id": source_id, "name": name }),
    );
}

/// A source pointed at a new location (§6.4) -- both locations kept, so
/// the case's history says where its evidence was read from, and when.
pub fn source_relocated(state: &AppState, source_row_id: i64, from: &str, to: &str) {
    record(
        state,
        "source_relocated",
        json!({ "source_row_id": source_row_id, "from": from, "to": to }),
    );
}

/// A missing source left unavailable at case open (§6.4): it stays in the
/// case, unreachable until relocated.
pub fn source_unavailable(state: &AppState, source_row_id: i64, location: &str) {
    record(
        state,
        "source_unavailable",
        json!({ "source_row_id": source_row_id, "location": location }),
    );
}

pub fn source_tagged(state: &AppState, source_row_id: i64, tag_id: i64) {
    record(
        state,
        "source_tagged",
        json!({ "source_id": source_row_id, "tag_id": tag_id }),
    );
}

pub fn source_untagged(state: &AppState, source_row_id: i64, tag_id: i64) {
    record(
        state,
        "source_untagged",
        json!({ "source_id": source_row_id, "tag_id": tag_id }),
    );
}

pub fn source_note_added(state: &AppState, source_row_id: i64, note_id: i64) {
    record(
        state,
        "source_note_added",
        json!({ "source_id": source_row_id, "note_id": note_id }),
    );
}

pub fn source_note_removed(state: &AppState, note_id: i64) {
    record(state, "source_note_removed", json!({ "note_id": note_id }));
}

pub fn file_tagged(state: &AppState, file_id: i64, tag_id: i64) {
    record(
        state,
        "file_tagged",
        json!({ "file_id": file_id, "tag_id": tag_id }),
    );
}

pub fn file_untagged(state: &AppState, file_id: i64, tag_id: i64) {
    record(
        state,
        "file_untagged",
        json!({ "file_id": file_id, "tag_id": tag_id }),
    );
}

pub fn file_note_added(state: &AppState, file_id: i64, note_id: i64) {
    record(
        state,
        "file_note_added",
        json!({ "file_id": file_id, "note_id": note_id }),
    );
}

pub fn file_note_removed(state: &AppState, note_id: i64) {
    record(state, "file_note_removed", json!({ "note_id": note_id }));
}

/// A volume inventory (§9) ended: complete, cancelled, or stopped on an
/// error. No start entry -- the end one carries everything that matters.
pub fn volume_inventoried(
    state: &AppState,
    source_row_id: i64,
    found: u64,
    cancelled: bool,
    error: Option<&str>,
) {
    record(
        state,
        "volume_inventoried",
        json!({
            "source_row_id": source_row_id,
            "found": found,
            "cancelled": cancelled,
            "error": error,
        }),
    );
}

// Hosts and a source's place in the case (§6.4, §6.6): which machine a
// piece of evidence is attributed to, whether it's still part of the case,
// and how its dates are displayed -- all case-level decisions.

pub fn host_created(state: &AppState, host_id: i64, name: &str) {
    record(
        state,
        "host_created",
        json!({ "host_id": host_id, "name": name }),
    );
}

pub fn host_renamed(state: &AppState, host_id: i64, from: Option<&str>, to: &str) {
    record(
        state,
        "host_renamed",
        json!({ "host_id": host_id, "from": from, "to": to }),
    );
}

pub fn hosts_merged(state: &AppState, from_id: i64, into_id: i64) {
    record(
        state,
        "hosts_merged",
        json!({ "from_host_id": from_id, "into_host_id": into_id }),
    );
}

/// Out of the case, sources included (`hosts::delete_host`); what came from them
/// goes next ([`removed_sources_purged`]).
pub fn host_deleted(state: &AppState, host_id: i64, sources_deleted: usize) {
    record(
        state,
        "host_deleted",
        json!({ "host_id": host_id, "sources_deleted": sources_deleted }),
    );
}

/// A source and its whole subtree out of the case (`sources::soft_delete`); what
/// came from them goes next ([`removed_sources_purged`]).
pub fn source_deleted(state: &AppState, source_row_id: i64) {
    record(
        state,
        "source_deleted",
        json!({ "source_row_id": source_row_id }),
    );
}

pub fn source_moved_to_host(state: &AppState, source_row_id: i64, host_id: i64) {
    record(
        state,
        "source_moved_to_host",
        json!({ "source_row_id": source_row_id, "host_id": host_id }),
    );
}

/// `None`: back to the case's own timezone.
pub fn source_timezone_set(state: &AppState, source_row_id: i64, timezone: Option<&str>) {
    record(
        state,
        "source_timezone_set",
        json!({ "source_row_id": source_row_id, "timezone": timezone }),
    );
}

/// A treatment ("Traitements" menu) run over a volume (§21): what ran, on
/// which case source, over how many files, with how many threads. Named by
/// `treatment` so every future treatment shares these two entries.
pub fn treatment_started(
    state: &AppState,
    treatment: &str,
    source_row_id: i64,
    files: u64,
    threads: usize,
) {
    // In the application's log too: what it says next is this run's.
    tracing::info!(
        treatment,
        source_row_id,
        files,
        threads,
        "treatment started"
    );
    record(
        state,
        "treatment_started",
        json!({
            "treatment": treatment,
            "source_row_id": source_row_id,
            "files": files,
            "threads": threads,
        }),
    );
}

/// How a treatment ended -- completed, cancelled or failed (with why) --
/// plus its own result summary (`details`, e.g. files per type status),
/// and how long it took. Also written for a run refused before it started.
pub fn treatment_finished(
    state: &AppState,
    treatment: &str,
    source_row_id: Option<i64>,
    cancelled: bool,
    error: Option<&str>,
    duration_ms: u128,
    details: serde_json::Value,
) {
    tracing::info!(
        treatment,
        source_row_id,
        cancelled,
        error,
        duration_ms = duration_ms as u64,
        "treatment finished"
    );
    record(
        state,
        "treatment_finished",
        json!({
            "treatment": treatment,
            "source_row_id": source_row_id,
            "cancelled": cancelled,
            "error": error,
            "duration_ms": duration_ms as u64,
            "details": details,
        }),
    );
}

/// No-op (not an error) when no case is open -- the file-based journal
/// above already recorded the event regardless; the case's own journal is
/// an additional record, not the only one.
fn record(state: &AppState, event: &str, fields: serde_json::Value) {
    let _ = state.with_case(|case| case.record_journal_entry("INFO", event, &fields.to_string()));
}

// A crash isn't a case-level operation (source add, treatment result) --
// unlike the four event wrappers above, it belongs in the app-wide journal
// by default (§20's "détails de fonctionnement... pour le débogage"), with
// only a succinct breadcrumb in the case's own journal, best-effort.
static GLOBAL_STATE: OnceLock<AppState> = OnceLock::new();

/// Called once at startup (`lib.rs::run`), before `install_panic_hook` can
/// be of any use -- the hook is a plain `fn`, with no way to receive
/// `AppState` except through a shared static set up ahead of time.
pub fn set_global_state(state: AppState) {
    let _ = GLOBAL_STATE.set(state);
}

/// Chains onto whatever hook Rust already had installed (so the default
/// stderr panic message is never lost), then records the full panic
/// message in the app-wide journal unconditionally, and, best-effort, a
/// succinct "crash" entry in the open case's journal if there is one.
/// "Best-effort": `AppState::try_with_case` never blocks and never panics
/// even if some other thread holds the case lock already (plausible if
/// *that* thread is the one that panicked) -- it just skips the case-side
/// entry in that case. The app-wide entry above always has the full
/// detail either way, so nothing is silently lost, only the case-side
/// breadcrumb is sometimes missing.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        previous(info);

        forensics_core::log::journal::error("panic", &info.to_string());

        if let Some(state) = GLOBAL_STATE.get() {
            let message = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".to_string());
            let _ = state.try_with_case(|case| {
                case.record_journal_entry(
                    "ERROR",
                    "crash",
                    &json!({ "message": message }).to_string(),
                )
            });
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use forensics_core::case::Case;

    use super::*;

    // Covers the piece `install_panic_hook` actually relies on --
    // `try_with_case` succeeding and reaching `record_journal_entry` when
    // the case lock is free -- without touching the real global panic
    // hook, which would affect every other test sharing this process.
    #[test]
    fn try_with_case_records_a_journal_entry_when_the_case_is_free() {
        let state = AppState::new();
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-CRASH-JOURNAL", &BTreeMap::new(), None).unwrap();
        state.replace_current_case(case);

        let wrote = state.try_with_case(|case| {
            case.record_journal_entry("ERROR", "crash", r#"{"message":"boom"}"#)
        });
        assert!(wrote.is_some_and(|r| r.is_ok()));

        let entries = state
            .with_case(|case| case.journal_entries())
            .unwrap()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, "crash");
    }

    #[test]
    fn try_with_case_is_none_without_an_open_case() {
        let state = AppState::new();
        assert!(state.try_with_case(|_| ()).is_none());
    }
}
