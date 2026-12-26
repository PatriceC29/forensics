use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub cases_folder: Option<String>,
    pub disk_images_folder: Option<String>,
    pub temp_files_folder: Option<String>,
    pub extracted_data_folder: Option<String>,
    /// Where the hash databases live (`hashdb_commands.rs`) -- unset means
    /// the app's own data folder (`hash-databases`).
    #[serde(default)]
    pub hash_databases_folder: Option<String>,
    /// Most-recently-opened case files, newest first, capped at 10 (§6.5's
    /// "Cas récents" menu). `#[serde(default)]` so existing settings.json
    /// files written before this field existed keep loading.
    #[serde(default)]
    pub recent_cases: Vec<String>,
    /// Reusable default values for case-creation fields (§6.3 — e.g.
    /// analyste, service enquêteur), so they don't need retyping per case.
    /// Same key set as a case's `case_field` table; the exact field list is
    /// still provisional (§6.1 leaves it explicitly open), which is exactly
    /// why both sides use a plain key/value map rather than typed columns.
    #[serde(default)]
    pub case_field_defaults: BTreeMap<String, String>,
    /// UI language ("fr"/"en", extensible — a plain string rather than a
    /// closed enum so a future language never requires a backend change,
    /// only a new frontend catalog). `#[serde(default = ...)]` so existing
    /// settings.json files without this field keep loading as French.
    #[serde(default = "default_language")]
    pub language: String,
    /// Interface appearance: `"system"` (follow the OS), `"light"` or
    /// `"dark"`. A plain string like `language`.
    #[serde(default = "default_theme")]
    pub theme: String,
    /// IANA zone name (e.g. `"Europe/Paris"`), reused as the pre-filled
    /// default in `CreateCaseModal` (§6.6) so it doesn't need retyping per
    /// case -- same pattern as `case_field_defaults` above, but a top-level
    /// field rather than a `case_field` row since a case's own timezone is
    /// a first-class `case_info` column, not part of the open-ended
    /// key/value field set. `#[serde(default)]` so existing settings.json
    /// files without this field keep loading (`None`).
    #[serde(default)]
    pub default_timezone: Option<String>,
    /// Memory one open disk image may spend caching decompressed chunks, in
    /// MiB -- the single biggest performance knob for anything that revisits
    /// an image (a deleted/orphan scan, hex viewing, a search), which is why
    /// it's exposed rather than hardcoded. See
    /// `forensics_core::datasource::ewf_image::CACHE_BUDGET_BYTES` for the
    /// measurements behind the default. `#[serde(default = ...)]` so
    /// existing settings.json files without this field keep loading.
    #[serde(default = "default_image_cache_mb")]
    pub image_cache_mb: u32,
    /// Worker threads a "Traitements" job (`treatment_commands/`) uses --
    /// `0` means "every core" (`std::thread::available_parallelism`), the
    /// same meaning an unset value already has at the point of use, so a
    /// settings.json written before this field existed behaves exactly as
    /// before. Never let past what the machine actually has -- see
    /// `get_cpu_count`, what the settings UI uses as the input's own max.
    #[serde(default)]
    pub treatment_threads: u32,
    /// "Hash 1" -- the algorithm of the browser's first digest column and
    /// of the "Calcul des hashs des fichiers" treatment's first digest
    /// (`forensics_core::hash::HashAlgorithm::name`). SHA-1 by default.
    #[serde(default = "default_hash1")]
    pub hash1_algorithm: String,
    /// "Hash 2", optional (`None`: one column, one digest). SHA-256 by
    /// default; never the same as `hash1_algorithm` (`hash_columns`).
    #[serde(default = "default_hash2")]
    pub hash2_algorithm: Option<String>,
    /// Save the case when a treatment or an inventory ends (not when it was
    /// cancelled or failed): its results then survive a crash or a close
    /// without saving. On by default.
    #[serde(default = "default_true")]
    pub auto_save: bool,
    /// The size limit a treatment window starts with the first time (hashing
    /// and the two inclusions): `on`, `value`, `unit` (`MB` or `GB`). Each
    /// window then keeps what the examiner set last.
    #[serde(default)]
    pub default_size_limit: DefaultSizeLimit,
}

/// "Skip files larger than `value` `unit`" when `on`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultSizeLimit {
    pub on: bool,
    pub value: u32,
    pub unit: String,
}

impl Default for DefaultSizeLimit {
    fn default() -> Self {
        Self {
            on: false,
            value: 1,
            unit: "GB".into(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_hash1() -> String {
    "SHA-1".to_string()
}

fn default_hash2() -> Option<String> {
    Some("SHA-256".to_string())
}

impl AppSettings {
    /// The configured "Hash 1"/"Hash 2" algorithms, made consistent: an
    /// unknown name falls back (Hash 1 to SHA-1, Hash 2 to none), and Hash 2
    /// is dropped when it names the same algorithm as Hash 1 -- the settings
    /// screen already forbids that, this also covers a hand-edited file.
    pub fn hash_columns(&self) -> (String, Option<String>) {
        let known = |n: &str| forensics_core::hash::algorithm(n).is_some();
        let hash1 = if known(&self.hash1_algorithm) {
            self.hash1_algorithm.clone()
        } else {
            default_hash1()
        };
        let hash2 = self
            .hash2_algorithm
            .clone()
            .filter(|h| known(h) && *h != hash1);
        (hash1, hash2)
    }
}

/// Every algorithm offered for "Hash 1"/"Hash 2", in display order.
#[tauri::command]
pub fn list_hash_algorithms() -> Vec<String> {
    forensics_core::hash::all_algorithms()
        .iter()
        .map(|a| a.name().to_string())
        .collect()
}

fn default_language() -> String {
    "fr".to_string()
}

fn default_theme() -> String {
    "system".to_string()
}

fn default_image_cache_mb() -> u32 {
    (forensics_core::datasource::ewf_image::DEFAULT_CACHE_BUDGET_BYTES / (1024 * 1024)) as u32
}

/// Pushes the persisted cache budget into `forensics-core`, which reads it
/// whenever an image is opened. Called at startup and after every save, so
/// the setting needs no restart -- though images *already* open keep the
/// cache they were opened with.
pub fn apply_image_cache_setting(settings: &AppSettings) {
    forensics_core::datasource::ewf_image::set_cache_budget_bytes(
        settings.image_cache_mb as usize * 1024 * 1024,
    );
    // Where an archive nested in a compressed stream is copied to be read
    // (`archive::random_access`): the temporary folder the user chose.
    forensics_core::filesystem::archive::set_temp_dir(
        settings
            .temp_files_folder
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(std::path::PathBuf::from),
    );
}

// A hand-written `Default` (rather than `#[derive(Default)]`) so the
// missing-file/corrupt-JSON fallbacks in `get_settings` below also get
// `language: "fr"` -- `String::default()` would otherwise silently give an
// empty string, since `#[serde(default = ...)]` only kicks in for
// deserialization, not for this trait.
impl Default for AppSettings {
    fn default() -> Self {
        Self {
            cases_folder: None,
            disk_images_folder: None,
            temp_files_folder: None,
            extracted_data_folder: None,
            hash_databases_folder: None,
            recent_cases: Vec::new(),
            case_field_defaults: BTreeMap::new(),
            language: default_language(),
            theme: default_theme(),
            default_timezone: None,
            image_cache_mb: default_image_cache_mb(),
            treatment_threads: 0,
            hash1_algorithm: default_hash1(),
            hash2_algorithm: default_hash2(),
            auto_save: true,
            default_size_limit: DefaultSizeLimit::default(),
        }
    }
}

/// The machine's own logical core count -- what the Réglages screen shows
/// as the "Nombre de threads pour les traitements" field's max (and what
/// `treatment_commands/` itself ultimately clamps to regardless of the
/// setting, so this is advisory for the UI, not load-bearing).
#[tauri::command]
pub fn get_cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

fn settings_path(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    Ok(dir.join("settings.json"))
}

/// Reads persisted user-configured folder paths (cases, disk images, temp
/// files, extracted data). Missing file (first run) or unreadable/corrupt
/// contents both fall back to all-`None` rather than failing the command.
#[tauri::command]
pub fn get_settings(app: AppHandle) -> Result<AppSettings, String> {
    let path = settings_path(&app)?;
    let Ok(contents) = std::fs::read_to_string(&path) else {
        return Ok(AppSettings::default());
    };
    Ok(serde_json::from_str(&contents).unwrap_or_default())
}

/// Also rebuilds and swaps the native menu (`crate::menu::build`) so a
/// language change from Réglages takes effect immediately, no restart
/// needed. Unconditional even when the language didn't change (e.g. this
/// runs on every case open/create too, via `push_recent_case` below) --
/// cheap enough that diffing old vs. new language first isn't worth it.
#[tauri::command]
pub fn save_settings(app: AppHandle, settings: AppSettings) -> Result<(), String> {
    let path = settings_path(&app)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| e.to_string())?;
    apply_image_cache_setting(&settings);

    let menu = crate::menu::build(&app, &settings.language).map_err(|e| e.to_string())?;
    app.set_menu(menu).map_err(|e| e.to_string())?;
    // A rebuilt menu starts with every case-scoped item disabled (`menu::
    // build`): re-apply the real state, or saving Réglages with a case open
    // left "Traitements" and the case's "Source" items greyed out until the
    // case was reopened (2026-09-30).
    let case_open = app.state::<AppState>().with_case(|_| ()).is_ok();
    crate::menu::set_case_menu_enabled(&app, case_open);
    Ok(())
}

const MAX_RECENT_CASES: usize = 10;

/// Records `case_path` as the most recently opened case (§6.5's "Cas
/// récents"), deduplicated and capped. Called from `case_commands.rs` on
/// every successful create/open.
pub fn push_recent_case(app: &AppHandle, case_path: &str) -> Result<(), String> {
    let mut settings = get_settings(app.clone())?;
    settings.recent_cases.retain(|p| p != case_path);
    settings.recent_cases.insert(0, case_path.to_string());
    settings.recent_cases.truncate(MAX_RECENT_CASES);
    save_settings(app.clone(), settings)
}
