//! Case-wide secrets trousseau (§17): passwords, BitLocker recovery keys,
//! and BEK (startup key file) key bytes, added once per case from the
//! "Source" menu's "Secrets du cas…" and tried automatically against any
//! locked BitLocker volume (`source_commands::open_partition`'s own
//! `maybe_unlock_bitlocker`). A plain password row is reusable beyond
//! BitLocker (protected archives, a LUKS passphrase prompt, …) the moment
//! those modules exist -- see `forensics_core::case::secrets`'s own doc
//! comment. Same shape as `tag_commands.rs`: camelCase DTOs with
//! `From<core-row>` impls, reads via `with_case`, writes via
//! `with_case_retrying`.

use forensics_core::case::{certificates, secrets};
use forensics_core::crypto::bitlocker::{format, keys};
use serde::Serialize;
use tauri::State;

use crate::state::AppState;

/// No `secret_data`, deliberately -- for `password`/`recovery_key` the
/// stored value already is the human-readable `label` (the trousseau
/// modal shows it in the clear, on the user's own explicit request), but
/// a `bek` row's raw 256-bit key never needs to leave the backend once
/// extracted, only its origin file path (`label`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseSecretDto {
    pub id: i64,
    pub kind: String,
    pub label: String,
}

impl From<secrets::CaseSecretRow> for CaseSecretDto {
    fn from(row: secrets::CaseSecretRow) -> Self {
        Self {
            id: row.id,
            kind: row.kind,
            label: row.label,
        }
    }
}

/// Whether `password` opens the encrypted volume `source_id` -- APFS, a
/// locked phone backup, BitLocker (a recovery key too) or LUKS; when it
/// does it is kept -- in the case's secrets with `remember`, else until the
/// case is closed -- and the volume is tried again by the next command.
/// A wrong one is kept nowhere.
#[tauri::command(async)]
pub fn try_volume_password(
    state: State<'_, AppState>,
    source_id: crate::state::SourceId,
    password: String,
    remember: bool,
) -> Result<bool, String> {
    if let Some(done) = crate::commands::source_commands::try_locked_volume_secret(
        &state, source_id, &password, remember,
    ) {
        return done;
    }
    let opens = if let Some((parent, folder)) = state.backup_opener(source_id) {
        // A locked phone backup: the password is tried on its key bag.
        let parent_fs = crate::commands::filesystem_commands::mount_volume(&state, parent)?;
        forensics_core::filesystem::ios_backup::IosBackupFs::password_opens(
            parent_fs.as_ref(),
            &folder,
            &password,
        )
    } else {
        let source = state.volume_source(source_id).map_err(|e| e.to_string())?;
        forensics_core::filesystem::apfs::password_opens(source.as_ref(), &password)
    }
    .map_err(|e| e.to_string())?;
    if !opens {
        return Ok(false);
    }
    if remember {
        let id = state
            .with_case_retrying(|case| {
                secrets::add_secret(
                    case.connection(),
                    "password",
                    &password,
                    password.as_bytes(),
                )
            })
            .map_err(|e| e.to_string())?;
        crate::journal::case_secret_added(&state, id, "password");
    } else {
        forensics_core::crypto::document_passwords::add_session(password);
    }
    state.forget_locked_volume(source_id);
    Ok(true)
}

/// Whether `password` opens the encrypted disk image (DMG) at `path` -- refused
/// when added because no password of the case opened it; when it does it is
/// kept (the case's secrets with `remember`, else until the case is closed),
/// and adding the image again opens it. A wrong one is kept nowhere.
#[tauri::command(async)]
pub fn try_image_password(
    state: State<'_, AppState>,
    path: String,
    password: String,
    remember: bool,
) -> Result<bool, String> {
    use forensics_core::datasource::{encrypted_dmg, file_source::FileDataSource};
    let file = FileDataSource::open(std::path::Path::new(&path)).map_err(|e| e.to_string())?;
    if !encrypted_dmg::password_opens(&file, &password) {
        return Ok(false);
    }
    if remember {
        let id = state
            .with_case_retrying(|case| {
                secrets::add_secret(
                    case.connection(),
                    "password",
                    &password,
                    password.as_bytes(),
                )
            })
            .map_err(|e| e.to_string())?;
        crate::journal::case_secret_added(&state, id, "password");
    } else {
        forensics_core::crypto::document_passwords::add_session(password);
    }
    Ok(true)
}

#[tauri::command(async)]
pub fn list_case_secrets(state: State<'_, AppState>) -> Result<Vec<CaseSecretDto>, String> {
    state
        .with_case(|case| secrets::list_secrets(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(CaseSecretDto::from).collect())
}

#[tauri::command]
pub fn add_case_secret_password(
    state: State<'_, AppState>,
    password: String,
) -> Result<CaseSecretDto, String> {
    let id = state
        .with_case_retrying(|case| {
            secrets::add_secret(
                case.connection(),
                "password",
                &password,
                password.as_bytes(),
            )
        })
        .map_err(|e| e.to_string())?;
    crate::journal::case_secret_added(&state, id, "password");
    Ok(CaseSecretDto {
        id,
        kind: "password".to_string(),
        label: password,
    })
}

#[tauri::command]
pub fn add_case_secret_recovery_key(
    state: State<'_, AppState>,
    recovery_key: String,
) -> Result<CaseSecretDto, String> {
    keys::validate_recovery_key(&recovery_key).map_err(|e| e.to_string())?;
    let id = state
        .with_case_retrying(|case| {
            secrets::add_secret(
                case.connection(),
                "recovery_key",
                &recovery_key,
                recovery_key.as_bytes(),
            )
        })
        .map_err(|e| e.to_string())?;
    crate::journal::case_secret_added(&state, id, "recovery_key");
    Ok(CaseSecretDto {
        id,
        kind: "recovery_key".to_string(),
        label: recovery_key,
    })
}

// `async`: it reads a file the user chose (a share, a slow disk), never on
// the window's thread.
#[tauri::command(async)]
pub fn add_case_secret_bek_file(
    state: State<'_, AppState>,
    path: String,
) -> Result<CaseSecretDto, String> {
    // A BEK file is a few hundred bytes: one far larger is not one, and is
    // not read whole.
    const MAX_BEK: u64 = 64 * 1024;
    let bytes = {
        use std::io::Read;
        let file = std::fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
        let mut bytes = Vec::new();
        file.take(MAX_BEK + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{path}: {e}"))?;
        if bytes.len() as u64 > MAX_BEK {
            return Err(format!("{path}: pas un fichier BEK (trop grand)"));
        }
        bytes
    };
    let key = format::parse_bek_file(&bytes).map_err(|e| e.to_string())?;
    let id = state
        .with_case_retrying(|case| secrets::add_secret(case.connection(), "bek", &path, &key))
        .map_err(|e| e.to_string())?;
    crate::journal::case_secret_added(&state, id, "bek");
    Ok(CaseSecretDto {
        id,
        kind: "bek".to_string(),
        label: path,
    })
}

/// A key file of a LUKS volume (what `/etc/crypttab` names) picked on the host: its
/// bytes are the key, kept whole as a secret of kind `keyfile`.
#[tauri::command(async)]
pub fn add_case_secret_keyfile(
    state: State<'_, AppState>,
    path: String,
) -> Result<CaseSecretDto, String> {
    // cryptsetup's own limit is 8 MiB; real key files are a few KiB.
    const MAX_KEYFILE: u64 = 8 << 20;
    let bytes = {
        use std::io::Read;
        let file = std::fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
        let mut bytes = Vec::new();
        file.take(MAX_KEYFILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{path}: {e}"))?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_KEYFILE {
            return Err(format!("{path}: pas un fichier-clé (vide ou trop grand)"));
        }
        bytes
    };
    let id = state
        .with_case_retrying(|case| secrets::add_secret(case.connection(), "keyfile", &path, &bytes))
        .map_err(|e| e.to_string())?;
    crate::journal::case_secret_added(&state, id, "keyfile");
    Ok(CaseSecretDto {
        id,
        kind: "keyfile".to_string(),
        label: path,
    })
}

/// One password per line (`.txt`/`.csv`, matching the trousseau modal's
/// own caption) -- decoded UTF-8 with a lossy fallback rather than full
/// ANSI/code-page detection (a documented, minor limitation, see
/// `TODO.md`). Empty lines are skipped; each surviving line becomes its
/// own `case_secret` row -- all in one write, with one journal entry giving
/// their number (a line a write froze the window on a long list). Runs off
/// the window's thread: it may wait for the case a treatment is writing.
#[tauri::command(async)]
pub fn import_case_secret_password_list(
    state: State<'_, AppState>,
    path: String,
) -> Result<Vec<CaseSecretDto>, String> {
    // Every stored password is tried at each unlock: a list far past this
    // is not a trousseau but a dictionary, refused rather than read whole.
    const MAX_LIST: u64 = 256 << 20;
    let size = std::fs::metadata(&path)
        .map_err(|e| format!("{path}: {e}"))?
        .len();
    if size > MAX_LIST {
        return Err(format!(
            "{path} : liste trop grande ({} Mo, {} Mo au plus)",
            size >> 20,
            MAX_LIST >> 20
        ));
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    // One password per line, kept verbatim: leading/trailing spaces can be
    // part of a real password (`lines()` already drops the `\r\n`). Blank
    // lines, a UTF-8 BOM, and passwords already in the trousseau are
    // skipped -- every stored secret costs a full key stretch on each
    // BitLocker unlock attempt, so duplicates are pure waste.
    let mut known: std::collections::HashSet<String> = state
        .with_case(|case| secrets::list_secrets(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|row| row.kind == "password")
        .map(|row| row.label)
        .collect();
    let passwords: Vec<String> = text
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .filter(|p| known.insert(p.clone()))
        .collect();
    // One write for the whole list, one journal entry saying how many.
    let ids = state
        .with_case_retrying(|case| secrets::add_passwords(case.connection(), &passwords))
        .map_err(|e| e.to_string())?;
    crate::journal::case_secrets_imported(&state, ids.len(), "password");
    Ok(ids
        .into_iter()
        .zip(passwords)
        .map(|(id, label)| CaseSecretDto {
            id,
            kind: "password".to_string(),
            label,
        })
        .collect())
}

/// Where the passwords were written, how many, and how many were left out.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedPasswordsDto {
    pub path: String,
    pub count: usize,
    pub skipped: usize,
}

/// The case's passwords written to `path`, one a line (what "Importer une liste..."
/// reads back). **Never over a file already there** (`create_list_file`: a name
/// taken gets ` (2)`), and readable by the user only on Unix: the list is in the
/// clear. The journal says how many, never which.
#[tauri::command(async)]
pub fn export_case_secret_password_list(
    state: State<'_, AppState>,
    path: String,
) -> Result<ExportedPasswordsDto, String> {
    use std::io::Write;
    let passwords = state
        .with_case(|case| secrets::password_candidates(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let (text, skipped) = secrets::password_list_text(&passwords);
    let count = passwords.len() - skipped;
    if count == 0 {
        return Err("aucun mot de passe à exporter".to_string());
    }
    if let Some(dir) = std::path::Path::new(&path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
    {
        crate::commands::refuse_evidence_folder(&state, dir)?;
    }
    let (written, mut file) =
        forensics_core::export::list::create_list_file(std::path::Path::new(&path), 0, 1)
            .map_err(|e| format!("{path}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    file.write_all(text.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|e| format!("{}: {e}", written.display()))?;
    crate::journal::case_secrets_exported(&state, count);
    Ok(ExportedPasswordsDto {
        path: written.to_string_lossy().into_owned(),
        count,
        skipped,
    })
}

#[tauri::command]
pub fn delete_case_secret(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|case| secrets::soft_delete_secret(case.connection(), id))
        .map_err(|e| e.to_string())?;
    crate::journal::case_secret_deleted(&state, id);
    Ok(())
}

/// A certificate of the case's (`case::certificates`): never its key, only its size.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseCertificateDto {
    pub id: i64,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub thumbprint: String,
    pub key_bits: Option<usize>,
    pub origin: String,
    pub created_on: String,
}

impl From<certificates::CertificateRow> for CaseCertificateDto {
    fn from(r: certificates::CertificateRow) -> Self {
        Self {
            id: r.id,
            subject: r.subject,
            issuer: r.issuer,
            serial: r.serial,
            not_before: r.not_before,
            not_after: r.not_after,
            thumbprint: r.thumbprint,
            key_bits: r.key_bits,
            origin: r.origin,
            created_on: r.created_on,
        }
    }
}

#[tauri::command(async)]
pub fn list_case_certificates(
    state: State<'_, AppState>,
) -> Result<Vec<CaseCertificateDto>, String> {
    state
        .with_case(|case| certificates::list(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|list| list.into_iter().map(CaseCertificateDto::from).collect())
}

/// What importing a certificate file did.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateImportDto {
    /// `done`, `needsPassword` (a PKCS#12 file none of the passwords opens),
    /// `unsupported` (protected in a way this does not read), `notACertificate`.
    pub outcome: &'static str,
    pub certificates: usize,
    pub with_key: usize,
    pub new: usize,
    /// What stayed closed in the file.
    pub unread: usize,
}

impl CertificateImportDto {
    fn nothing(outcome: &'static str) -> Self {
        Self {
            outcome,
            certificates: 0,
            with_key: 0,
            new: 0,
            unread: 0,
        }
    }
}

/// Imports a certificate (`.cer`, `.crt`, `.pem`) or a PKCS#12 file (`.pfx`,
/// `.p12`) into the case's certificates, opened with the empty password, the
/// case's, then `password`; that one, when it opened the file, joins the case's
/// secrets with `remember`.
#[tauri::command(async)]
pub fn import_case_certificate(
    state: State<'_, AppState>,
    path: String,
    password: Option<String>,
    remember: bool,
) -> Result<CertificateImportDto, String> {
    // Real ones are a few KiB; a chain with its keys, a few tens.
    const MAX_FILE: u64 = 4 << 20;
    let mut bytes = Vec::new();
    {
        use std::io::Read;
        forensics_core::datasource::file_source::open_readonly(std::path::Path::new(&path))
            .and_then(|file| file.take(MAX_FILE + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("{path}: {e}"))?;
    }
    if bytes.len() as u64 > MAX_FILE {
        return Ok(CertificateImportDto::nothing("notACertificate"));
    }
    let origin = std::path::Path::new(&path)
        .file_name()
        .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
    let (case_path, passwords) = state
        .with_case(|case| {
            secrets::password_candidates(case.connection()).map(|p| (case.path().to_path_buf(), p))
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    // Without the case: hundreds of passwords may be tried.
    let import = match certificates::read(&bytes, &passwords, password.as_deref()) {
        certificates::Read::Certificates(import) => import,
        certificates::Read::NeedsPassword => {
            return Ok(CertificateImportDto::nothing("needsPassword"))
        }
        certificates::Read::Unsupported => return Ok(CertificateImportDto::nothing("unsupported")),
        certificates::Read::NotACertificate => {
            return Ok(CertificateImportDto::nothing("notACertificate"))
        }
    };
    // Into the case they were asked for, not one opened since.
    if !state.is_current_case(&case_path) {
        return Err("the case was closed meanwhile".into());
    }
    let stored = state
        .with_case_retrying(|case| certificates::store(case.connection(), &import, &origin))
        .map_err(|e| e.to_string())?;
    if let (true, Some(password)) = (remember, &import.password) {
        let id = state
            .with_case_retrying(|case| {
                secrets::add_secret(case.connection(), "password", password, password.as_bytes())
            })
            .map_err(|e| e.to_string())?;
        crate::journal::case_secret_added(&state, id, "password");
    }
    crate::journal::case_certificates_imported(
        &state,
        stored.certificates,
        stored.with_key,
        &origin,
    );
    Ok(CertificateImportDto {
        outcome: "done",
        certificates: stored.certificates,
        with_key: stored.with_key,
        new: stored.new,
        unread: import.unread,
    })
}

#[tauri::command]
pub fn delete_case_certificate(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state
        .with_case_retrying(|case| certificates::soft_delete(case.connection(), id))
        .map_err(|e| e.to_string())?;
    crate::journal::case_certificate_deleted(&state, id);
    Ok(())
}
