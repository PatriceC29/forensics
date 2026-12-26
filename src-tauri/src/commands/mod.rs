pub mod acquisition_commands;
pub mod carving_commands;
pub mod case_commands;
pub mod device_commands;
pub mod file_tag_commands;
pub mod filesystem_commands;
pub mod fulltext_commands;
pub mod hash_commands;
pub mod hashdb_commands;
pub mod hex_commands;
pub mod host_commands;
pub mod item_tag_commands;
pub mod journal_commands;
pub mod list_export_commands;
pub mod mail_commands;
pub mod mail_pgp;
pub mod media_commands;
pub mod messenger_commands;
pub mod ocr_commands;
pub mod partition_commands;
pub mod pgp_commands;
pub mod registry_commands;
pub mod relocation_commands;
pub mod search_commands;
pub mod secrets_commands;
pub mod settings_commands;
pub mod source_commands;
pub mod status_commands;
pub mod tag_commands;
pub mod text_search_commands;
pub mod thumbnail_commands;
pub mod timeline_commands;
pub mod treatment_commands;
pub mod ui_state_commands;
pub mod viewer_commands;
pub mod volume_file_commands;
pub mod windows_artifact_commands;

/// Refuses an output folder whose files would change the case's evidence: a
/// folder added to the case, that of a phone's extraction, or the disk of a
/// device of the case (`case::sources::evidence`). No case open: nothing to compare.
pub fn refuse_evidence_folder(
    state: &crate::state::AppState,
    dir: &std::path::Path,
) -> Result<(), String> {
    let held = state
        .with_case(|case| forensics_core::case::sources::evidence(case.connection()))
        .ok()
        .transpose()
        .map_err(|e| e.to_string())?
        .and_then(|evidence| evidence.holding(dir));
    match held {
        Some(source) => Err(format!(
            "{} est sur la source « {source} » du cas : rien n'est jamais écrit sur la preuve, \
             choisissez un autre dossier",
            dir.display()
        )),
        None => Ok(()),
    }
}
