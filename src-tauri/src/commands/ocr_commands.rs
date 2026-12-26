//! OCR: where the engine's pieces are and whether they can be used.
//!
//! The helper (`forensics-ocr-helper`) is a sibling of the running program,
//! like the device helper; Tesseract's libraries and language data ship apart
//! in `<app data>/ocr` (`lib/`, `tessdata/` -- `FORENSICS_OCR_ROOT` overrides
//! it for development). See `forensics_core::ocr`.

use std::path::PathBuf;
use std::time::Duration;

use forensics_core::ocr::{locate, OcrAvailability, OcrSetup};
use serde::Serialize;
use tauri::{AppHandle, Manager};

/// A picture taking longer than this to read ends its helper.
const OCR_TIMEOUT: Duration = Duration::from_secs(300);

/// The folders the engine may be in, best first: `FORENSICS_OCR_ROOT`
/// (development), the user's own `<app data>/ocr`, the copy the installer put
/// in the application's resources.
fn roots(app: &AppHandle) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dev) = std::env::var_os("FORENSICS_OCR_ROOT") {
        roots.push(PathBuf::from(dev));
    }
    if let Ok(dir) = app.path().app_data_dir() {
        roots.push(dir.join("ocr"));
    }
    if let Ok(dir) = app.path().resource_dir() {
        roots.push(dir.join("ocr"));
    }
    roots
}

/// What is installed, in the first folder that holds a usable engine (else
/// the first one, for the message), and that folder.
fn availability(app: &AppHandle) -> Result<(OcrAvailability, PathBuf), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
    let roots = roots(app);
    let mut first = None;
    for root in &roots {
        let found = locate(&dir, root);
        if found.usable() {
            return Ok((found, root.clone()));
        }
        first.get_or_insert((found, root.clone()));
    }
    first.ok_or_else(|| "no folder for the OCR engine".to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OcrStatusDto {
    /// A run can start: the helper, Tesseract's library and a language.
    pub usable: bool,
    pub helper: bool,
    pub library: bool,
    /// The languages with data (`fra`, `eng`...).
    pub languages: Vec<String>,
    /// Where the engine's `lib/` and `tessdata/` are looked for.
    pub folder: String,
    /// Whether the helper can put itself in the operating system's sandbox
    /// here (macOS today); elsewhere it refuses to run.
    pub sandbox: bool,
}

#[tauri::command(async)]
pub fn get_ocr_status(app: AppHandle) -> Result<OcrStatusDto, String> {
    let (found, root) = availability(&app)?;
    Ok(OcrStatusDto {
        usable: found.usable() && forensics_core::ocr::sandbox_available(),
        helper: found.helper.is_some(),
        library: found.library.is_some(),
        languages: found.languages,
        folder: root.display().to_string(),
        sandbox: forensics_core::ocr::sandbox_available(),
    })
}

/// The setup of a run reading `languages` (Tesseract's list, `fra+eng`), or
/// why it can't be.
pub(crate) fn setup(app: &AppHandle, languages: &[String]) -> Result<OcrSetup, String> {
    let (found, _) = availability(app)?;
    let (Some(helper), Some(library)) = (found.helper.clone(), found.library.clone()) else {
        return Err(
            "le moteur OCR n'est pas installé (voir Recherche › Indexer le contenu)".into(),
        );
    };
    let wanted: Vec<&String> = languages
        .iter()
        .filter(|l| found.languages.contains(l))
        .collect();
    if wanted.is_empty() {
        return Err("aucune langue OCR choisie n'est installée".into());
    }
    Ok(OcrSetup {
        helper,
        library,
        tessdata: found.tessdata,
        languages: wanted
            .iter()
            .map(|l| l.as_str())
            .collect::<Vec<_>>()
            .join("+"),
        timeout: OCR_TIMEOUT,
        extra_args: Vec::new(),
    })
}
