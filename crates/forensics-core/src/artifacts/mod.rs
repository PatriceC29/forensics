//! Windows artefacts ("Artefacts Windows"): the interpreted records of the
//! operating system's own files -- prefetch, jump lists, scheduled tasks,
//! the activity timeline, and (later phases) the registry, event logs, SRUM.
//! `TODO-artefacts-windows.md` is the plan; `docs/artefacts-windows.md` the
//! formats and where they are described.
//!
//! One **catalogue** ([`CATALOG`]) describes every artefact: its id, its
//! parent (MRU and SRUM group several), its columns, and whether a reader
//! exists yet. The treatment's window, the tree under "Windows" of the
//! Artefacts tab and the results table are all driven by it. A **reader**
//! turns one file into [`NewArtifact`] rows; [`classify`] says which files
//! are such a file, by path (case-insensitive: Windows paths are).

use std::collections::HashSet;
use std::sync::Arc;

use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::DataSource;

pub use eventlog::EventFilter;

mod android;
mod bits;
pub(crate) mod browsers;
/// The files of a browser that carry embedded elements ("Navigateurs web"
/// includes them itself when asked).
pub use browsers::{
    carries_elements as browser_carries_elements, ELEMENT_PREFILTERS as BROWSER_ELEMENT_PREFILTERS,
};
mod cortana;
mod credentials;
mod defender;
pub mod dvr;
mod eventlog;
mod hives;
mod ios;
pub mod ios_keepsafe;
pub mod ios_photo_vault;
mod ios_proton;
mod jumplist;
mod linux;
mod logfile;
mod macos;
pub mod memory;
mod mft;
mod msie;
mod notifications;
mod pca;
mod powershell;
pub mod qtox_log;
mod rdp;
mod recycle;
mod setupapi;
pub(crate) mod shellitem;
mod shortcuts;
mod srum;
mod ssh;
mod startup;
mod tasks;
mod timeline;
mod unistore;
mod usn;
mod vault;
mod wer;
pub mod windows_apps;
mod windows_search;
mod windows_update;
mod wlan;
mod wmi;
mod zone;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColKind {
    Text,
    /// A naive date-time string `YYYY-MM-DD HH:MM:SS`.
    Date,
    Number,
    /// A list of strings, shown joined.
    List,
}

#[derive(Debug, Clone, Copy)]
pub struct Col {
    pub id: &'static str,
    pub kind: ColKind,
    /// A date in the machine's local time, not UTC (flagged by the UI).
    pub local: bool,
}

const fn text(id: &'static str) -> Col {
    Col {
        id,
        kind: ColKind::Text,
        local: false,
    }
}
const fn date(id: &'static str) -> Col {
    Col {
        id,
        kind: ColKind::Date,
        local: false,
    }
}
const fn local_date(id: &'static str) -> Col {
    Col {
        id,
        kind: ColKind::Date,
        local: true,
    }
}
const fn number(id: &'static str) -> Col {
    Col {
        id,
        kind: ColKind::Number,
        local: false,
    }
}
const fn list(id: &'static str) -> Col {
    Col {
        id,
        kind: ColKind::List,
        local: false,
    }
}

/// One artefact of the catalogue.
#[derive(Debug, Clone, Copy)]
pub struct Def {
    pub id: &'static str,
    pub parent: Option<&'static str>,
    /// A reader exists. Others are listed, greyed, for the phases to come.
    pub implemented: bool,
    pub columns: &'static [Col],
}

const fn def(id: &'static str, implemented: bool, columns: &'static [Col]) -> Def {
    Def {
        id,
        parent: None,
        implemented,
        columns,
    }
}
const fn child_with(id: &'static str, parent: &'static str, columns: &'static [Col]) -> Def {
    Def {
        id,
        parent: Some(parent),
        implemented: true,
        columns,
    }
}

const EVENT_LOGS: &[Col] = &[
    date("time"),
    number("event_id"),
    text("channel"),
    text("provider"),
    text("level"),
    number("record_id"),
    text("computer"),
    text("user_sid"),
    number("process_id"),
    text("message"),
    list("details"),
    text("state"),
];
const INTERNET_HISTORY: &[Col] = &[
    text("url"),
    text("title"),
    text("entry_type"),
    text("user"),
    date("last_visit"),
    local_date("last_visit_local"),
    date("last_modified"),
    number("visits"),
    number("size"),
    text("cached_file"),
    text("response"),
    text("content_type"),
    text("state"),
];
const PREFETCH: &[Col] = &[
    text("executable"),
    text("path"),
    number("run_count"),
    date("last_run"),
    list("previous_runs"),
    text("hash"),
    text("version"),
    list("volumes"),
    number("files_loaded"),
    list("loaded_files"),
];
const JUMP_LISTS: &[Col] = &[
    text("app_id"),
    text("app_name"),
    text("jump_list_kind"),
    text("linked_path"),
    text("arguments"),
    date("last_modified"),
    number("access_count"),
    text("pinned"),
    text("volume_label"),
    text("volume_serial"),
    date("target_created"),
    date("target_modified"),
    date("target_accessed"),
    text("hostname"),
    text("entry_id"),
];
const SCHEDULED_TASKS: &[Col] = &[
    text("name"),
    text("command"),
    text("arguments"),
    text("author"),
    local_date("created"),
    date("created_utc"),
    text("run_as"),
    text("run_level"),
    list("triggers"),
    text("enabled"),
    text("hidden"),
    text("working_dir"),
    text("description"),
    text("source"),
    date("registered"),
    date("last_run"),
    date("last_success"),
    text("last_result"),
    text("status"),
    local_date("last_run_local"),
    text("hive_state"),
];
const TIMELINE: &[Col] = &[
    text("app_name"),
    text("display_name"),
    text("content"),
    text("clipboard"),
    number("activity_type"),
    number("focus_seconds"),
    date("start"),
    date("end"),
    date("last_modified"),
    date("expires"),
    text("platform"),
    text("deleted"),
];

const SRUM_APPLICATION_USAGE: &[Col] = &[
    date("time"),
    text("application"),
    text("user"),
    number("foreground_cycle_time"),
    number("background_cycle_time"),
    number("face_time"),
    number("foreground_context_switches"),
    number("background_context_switches"),
    number("foreground_bytes_read"),
    number("foreground_bytes_written"),
    number("foreground_num_read_operations"),
    number("foreground_num_write_operations"),
    number("foreground_number_of_flushes"),
    number("background_bytes_read"),
    number("background_bytes_written"),
    number("background_num_read_operations"),
    number("background_num_write_operations"),
    number("background_number_of_flushes"),
    text("db_state"),
];
const SRUM_NETWORK_USAGE: &[Col] = &[
    date("time"),
    text("application"),
    text("user"),
    text("interface_type"),
    number("interface_luid"),
    number("l2_profile_id"),
    text("wifi_profile"),
    number("l2_profile_flags"),
    number("bytes_sent"),
    number("bytes_recvd"),
    text("db_state"),
];
const SRUM_NETWORK_CONNECTIONS: &[Col] = &[
    date("time"),
    text("application"),
    text("user"),
    text("interface_type"),
    number("interface_luid"),
    number("l2_profile_id"),
    text("wifi_profile"),
    number("l2_profile_flags"),
    number("connected_time"),
    date("connect_start_time"),
    text("db_state"),
];
const SRUM_ENERGY_USAGE: &[Col] = &[
    date("time"),
    text("application"),
    text("user"),
    date("event_timestamp"),
    number("state_transition"),
    number("designed_capacity"),
    number("full_charged_capacity"),
    number("charge_level"),
    number("cycle_count"),
    number("battery_count"),
    number("battery_charge_limited"),
    number("active_ac_time"),
    number("cs_ac_time"),
    number("active_dc_time"),
    number("cs_dc_time"),
    number("active_discharge_time"),
    number("cs_discharge_time"),
    number("active_energy"),
    number("cs_energy"),
    number("configuration_hash"),
    text("db_state"),
];
const SRUM_PUSH_NOTIFICATIONS: &[Col] = &[
    date("time"),
    text("application"),
    text("user"),
    number("notification_type"),
    number("payload_size"),
    number("network_type"),
    text("db_state"),
];

const WINDOWS_UPDATE_FILES: &[Col] = &[
    text("name"),
    number("size"),
    date("modified"),
    date("expires"),
    number("download_status"),
    text("local_path"),
    text("urls"),
    text("sha1"),
    text("sha256"),
    text("db_state"),
];
const BITS_JOBS: &[Col] = &[
    text("job_name"),
    text("job_description"),
    text("source_url"),
    text("destination"),
    text("job_type"),
    text("job_state"),
    text("job_priority"),
    text("job_owner"),
    number("downloaded_bytes"),
    number("total_bytes"),
    date("created"),
    date("modified"),
    date("expires"),
    number("retry_delay_s"),
    number("timeout_s"),
    text("error"),
    text("command"),
    text("arguments"),
    text("temp_file"),
    text("job_id"),
];
const WINDOWS_UPDATE: &[Col] = &[
    date("date"),
    text("title"),
    text("client"),
    number("status"),
    text("outcome"),
    text("result"),
    text("result_name"),
    text("detail_result"),
    text("description"),
    text("support_url"),
    text("update_id"),
    text("db_state"),
];

const APPS_STICKY_NOTES: &[Col] = &[
    text("text"),
    date("created"),
    date("modified_on"),
    date("deleted"),
    text("color"),
    text("open"),
    text("on_top"),
    text("recovered"),
    text("note_id"),
];
const APPS_NOTEPAD: &[Col] = &[
    text("file"),
    text("content"),
    text("unsaved"),
    date("saved_on"),
    number("file_size"),
    text("encoding"),
    text("line_endings"),
    text("sha256"),
    number("edits"),
    text("tab"),
    text("state"),
];
const APPS_PHOTOS: &[Col] = &[
    text("media_type"),
    text("file"),
    text("folder"),
    date("taken"),
    local_date("taken_local"),
    date("created"),
    date("modified_on"),
    date("ingested"),
    number("size"),
    text("dimensions"),
    text("camera"),
    text("latitude"),
    text("longitude"),
    number("faces"),
    text("people"),
    number("rating"),
    text("user_tags"),
    text("caption"),
    text("recovered"),
];
const APPS_REGEDIT: &[Col] = &[text("entry_type"), text("registry_key"), text("name")];
const APPS_RECENT: &[Col] = &[text("file"), number("position")];
const DVR_EVENTS: &[Col] = &[
    local_date("time"),
    local_date("logged"),
    text("category"),
    text("action"),
    text("code"),
    text("user"),
    text("group"),
    text("ip_address"),
    text("detail"),
    text("log_index"),
    text("linked"),
    text("record"),
];
const QTOX_LOG: &[Col] = &[
    number("log_session"),
    text("time_of_day"),
    text("deduced_date"),
    text("event"),
    text("friend"),
    text("detail"),
    text("profile"),
    text("dated_by"),
];
const NOTIFICATIONS: &[Col] = &[
    date("arrival"),
    text("application"),
    text("notification_type"),
    text("text"),
    date("expiry"),
    text("tag"),
    text("group"),
    text("app_type"),
    text("deleted"),
    text("payload"),
];

const CORTANA_SEARCHES: &[Col] = &[
    date("last_updated"),
    text("term"),
    text("suggestion"),
    number("launch_count"),
    date("last_launch"),
    text("store"),
    text("db_state"),
];
const CORTANA_WEB: &[Col] = &[
    date("accessed"),
    text("query"),
    text("mode"),
    text("recording"),
    text("form"),
    number("visits"),
    text("container"),
    text("url"),
    text("db_state"),
];
const CORTANA_VOICE: &[Col] = &[
    text("name"),
    text("duration"),
    text("search"),
    date("search_time"),
    number("size"),
    number("sample_rate"),
    number("channels"),
    number("bits"),
];

const CORTANA: &[Col] = &[
    text("name"),
    number("times_used"),
    date("last_used"),
    text("app_type"),
    text("version"),
    text("package"),
    text("parsing_name"),
    text("target"),
];

const WINDOWS_SEARCH: &[Col] = &[
    text("name"),
    text("path"),
    text("item_type"),
    text("kind"),
    number("size"),
    date("modified"),
    date("created"),
    date("accessed"),
    date("gathered"),
    date("date_taken"),
    text("owner"),
    text("computer"),
    text("mime_type"),
    number("attributes"),
    text("display_path"),
    text("cache_id"),
    text("summary"),
    text("db_state"),
];

const MAIL_CONTACTS: &[Col] = &[
    text("name"),
    text("identifier"),
    text("email"),
    text("phone"),
    text("account"),
    list("properties"),
    text("db_state"),
];
const MAIL_ITEMS: &[Col] = &[text("title"), text("account"), list("properties")];
const MAIL_CALENDAR: &[Col] = &[
    text("title"),
    date("start"),
    date("end"),
    text("account"),
    list("properties"),
    text("db_state"),
];
const MAIL_NOTES: &[Col] = &[
    text("title"),
    text("text"),
    text("account"),
    list("properties"),
    text("db_state"),
];
const MAIL_CALLS: &[Col] = &[
    date("start"),
    date("end"),
    text("name"),
    text("number"),
    text("caller_id"),
    text("line"),
    number("call_type"),
    list("properties"),
    text("db_state"),
];
const MAIL_FOLDERS: &[Col] = &[
    text("account"),
    text("path"),
    number("messages"),
    list("properties"),
    text("db_state"),
];

const TIMEZONE: &[Col] = &[
    text("timezone"),
    text("standard_name"),
    text("daylight_name"),
    number("bias"),
    number("active_bias"),
    text("dst_disabled"),
    date("changed"),
    text("hive_state"),
];
const SERVICES: &[Col] = &[
    text("name"),
    text("display_name"),
    text("description"),
    text("image_path"),
    text("start_type"),
    text("service_type"),
    text("account"),
    text("service_dll"),
    date("last_written"),
    text("hive_state"),
];
const SHIM_CACHE: &[Col] = &[
    number("position"),
    text("path"),
    date("last_modified"),
    number("size"),
    date("last_update"),
    text("hive_state"),
];
const DEVICES: &[Col] = &[
    text("bus"),
    text("friendly_name"),
    text("vendor"),
    text("product"),
    text("revision"),
    text("serial"),
    text("class"),
    text("hardware_id"),
    text("container_id"),
    date("first_connected"),
    date("last_connected"),
    date("last_removed"),
    text("hive_state"),
];
const NETWORKING: &[Col] = &[
    text("net_type"),
    text("name"),
    text("ip_address"),
    text("subnet_mask"),
    text("gateway"),
    text("dhcp_server"),
    text("dns"),
    text("domain"),
    date("lease_obtained"),
    date("lease_terminates"),
    text("connection_type"),
    text("category"),
    local_date("first_connected"),
    local_date("last_connected"),
    text("description"),
    text("hive_state"),
];
const OS_INFO: &[Col] = &[
    text("computer_name"),
    text("product_name"),
    text("version"),
    text("build"),
    text("edition"),
    date("install_date"),
    text("registered_owner"),
    text("registered_organization"),
    text("product_id"),
    text("system_root"),
    date("last_shutdown"),
    text("hive_state"),
];
const USER_ACCOUNTS: &[Col] = &[
    text("username"),
    text("full_name"),
    text("connected_account"),
    number("rid"),
    text("sid"),
    text("profile_path"),
    date("last_login"),
    date("password_set"),
    date("last_failed_login"),
    date("account_expires"),
    number("login_count"),
    number("failed_logins"),
    text("disabled"),
    date("profile_loaded"),
    text("hive_state"),
    text("account_password"),
];
const USERASSIST: &[Col] = &[
    text("name"),
    number("run_count"),
    number("focus_count"),
    number("focus_time"),
    date("last_run"),
    text("entry_type"),
    text("hive_state"),
];
const RUN_COMMANDS: &[Col] = &[text("command"), number("position"), text("hive_state")];
const RECENT: &[Col] = &[
    text("name"),
    text("extension"),
    number("position"),
    text("hive_state"),
];
const OPENED_SAVED: &[Col] = &[
    text("path"),
    text("name"),
    text("extension"),
    number("position"),
    local_date("modified"),
    text("hive_state"),
];
const FOLDER_ACCESS: &[Col] = &[
    text("application"),
    text("folder"),
    number("position"),
    text("hive_state"),
];
const SHELLBAGS: &[Col] = &[
    text("path"),
    text("item_name"),
    text("item_type"),
    local_date("created"),
    local_date("modified"),
    local_date("accessed"),
    date("last_written"),
    number("position"),
    number("node_slot"),
    text("bag_key"),
    text("hive_state"),
];
const APPLICATION_USAGE: &[Col] = &[
    text("entry_type"),
    text("name"),
    text("publisher"),
    text("version"),
    date("install_date"),
    text("install_location"),
    number("size"),
    number("app_launch_count"),
    number("app_switch_count"),
    number("jump_view_count"),
    number("badge_update_count"),
    number("click_count"),
    date("key_written"),
    text("hive_state"),
];
const POWERSHELL_HISTORY: &[Col] = &[text("command"), number("line"), text("host")];
const DEVICE_INSTALLS: &[Col] = &[
    text("device"),
    text("install_type"),
    text("bus"),
    text("serial"),
    local_date("started"),
    local_date("ended"),
    text("status"),
    text("driver"),
    text("log"),
];
const SSH: &[Col] = &[
    text("entry_type"),
    text("host"),
    text("key_type"),
    text("fingerprint"),
    text("comment"),
    text("options"),
    text("encrypted"),
    text("format"),
    text("file"),
];
const DEFENDER_LOG: &[Col] = &[
    text("entry_type"),
    date("log_time"),
    text("threat_name"),
    text("file"),
    text("original_name"),
    text("image_hash"),
    text("signature_id"),
    text("threat_level"),
    text("process_id"),
    date("process_started"),
    local_date("bm_time"),
    text("taint_info"),
    text("operations"),
    text("log_file"),
];
const DEFENDER_QUARANTINE: &[Col] = &[
    date("quarantined"),
    text("threat_name"),
    number("threat_id"),
    text("resource_type"),
    text("original_path"),
    number("file_size"),
    date("file_created"),
    date("file_modified"),
    date("file_accessed"),
    text("attributes"),
    text("sha1"),
    text("quarantined_file"),
];
const DEFENDER_DETECTIONS: &[Col] = &[
    date("initial_detection"),
    text("threat_name"),
    number("threat_id"),
    text("threat_status"),
    text("resource_type"),
    text("original_path"),
    text("user"),
    text("process"),
    date("remediation_time"),
    number("file_size"),
    text("sha256"),
    text("sha1"),
    text("md5"),
    text("detection_id"),
    text("quarantine_entry"),
];
const WER_REPORTS: &[Col] = &[
    date("event_time"),
    text("event_type"),
    text("crashed_app"),
    text("app_path"),
    text("app_version"),
    text("faulting_module"),
    text("exception_code"),
    text("exception_offset"),
    text("fatal"),
    text("os_version"),
    date("upload_time"),
    text("report_id"),
    text("bucket_id"),
    number("loaded_modules"),
    list("signature"),
];
const WIFI_PROFILES: &[Col] = &[
    text("profile_name"),
    text("ssid"),
    text("connection_type"),
    text("connection_mode"),
    text("authentication"),
    text("encryption"),
    text("key_type"),
    text("key_protected"),
    text("wifi_key"),
    text("hidden"),
    text("mac_randomization"),
    text("adapter_guid"),
    text("profile_guid"),
];
const RDP_CONNECTIONS: &[Col] = &[
    text("server"),
    text("gateway_server"),
    text("username"),
    text("domain"),
    text("redirect_drives"),
    text("redirect_printers"),
    text("redirect_clipboard"),
    text("redirect_smart_cards"),
    text("drives_to_redirect"),
    text("alternate_shell"),
    text("shell_working_directory"),
    number("screen_width"),
    number("screen_height"),
];
const WMI_SUBSCRIPTIONS: &[Col] = &[
    text("entry_type"),
    text("wmi_namespace"),
    text("filter_name"),
    text("trigger"),
    text("trigger_language"),
    text("event_namespace"),
    text("consumer_name"),
    text("consumer_type"),
    text("action"),
    text("executable"),
    text("working_directory"),
    text("scripting_engine"),
    text("script_file"),
    text("creator"),
];
const CREDENTIAL_MANAGER: &[Col] = &[
    text("target"),
    text("username"),
    text("secret"),
    text("credential_type"),
    text("persistence"),
    text("comment"),
    date("credential_written"),
    text("master_key"),
];
const WINDOWS_VAULT: &[Col] = &[
    text("target"),
    text("username"),
    text("secret"),
    text("schema_name"),
    text("vault_item"),
    text("details"),
    date("credential_written"),
    text("schema"),
];
const USN_JOURNAL: &[Col] = &[
    text("name"),
    text("parent_path"),
    text("reasons"),
    date("timestamp"),
    number("usn"),
    number("file_record"),
    number("parent_record"),
    // A 128-bit id (USN V3 of ReFS): kept whole, never a record number.
    text("file_id"),
    text("parent_id"),
    text("attributes"),
    text("source"),
];
const KNOWN_DLLS: &[Col] = &[
    text("file_name"),
    text("dll_directory"),
    text("dll_directory32"),
    date("key_modified"),
    text("hive_state"),
];
const LOGON_BANNER: &[Col] = &[
    text("caption"),
    text("text"),
    date("key_modified"),
    text("hive_state"),
];
const REGISTRY_DELETED: &[Col] = &[
    text("entry_type"),
    text("registry_key"),
    text("name"),
    text("type"),
    text("value"),
    date("key_modified"),
    text("state"),
    text("hive_state"),
];
const NETWORK_SHARES: &[Col] = &[
    text("network_name"),
    text("drive_letter"),
    text("account"),
    text("connection_type"),
    text("provider"),
    date("last_modified"),
    text("hive_state"),
];
const PCA: &[Col] = &[
    text("file_name"),
    text("path"),
    date("last_execution"),
    text("run_status"),
    text("exit_code"),
    text("product"),
    text("vendor"),
    text("version"),
    text("program_id"),
    text("message"),
    text("source"),
];
const LOGFILE: &[Col] = &[
    text("operation"),
    date("timestamp"),
    date("not_before"),
    date("not_after"),
    text("name"),
    text("previous_name"),
    text("parent_path"),
    text("attributes"),
    number("size"),
    date("created"),
    date("modified"),
    date("mft_changed"),
    date("accessed"),
    number("lsn"),
    number("file_record"),
    number("file_sequence"),
    number("parent_record"),
    text("previous_parent_path"),
    number("previous_parent_record"),
];
const TIMESTOMP: &[Col] = &[
    text("name"),
    text("parent_path"),
    text("reasons"),
    date("si_created"),
    date("fn_created"),
    date("si_modified"),
    date("fn_modified"),
    date("si_mft_changed"),
    date("fn_mft_changed"),
    date("si_accessed"),
    date("fn_accessed"),
    text("state"),
    number("file_record"),
    number("parent_record"),
];
const ZONE_IDENTIFIER: &[Col] = &[
    text("file"),
    text("zone"),
    text("host"),
    text("host_url"),
    text("referrer_url"),
    text("app"),
    date("file_created"),
    date("file_modified"),
    text("other"),
];
const BROWSER_HISTORY: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("url"),
    text("title"),
    date("visit_time"),
    local_date("visit_time_local"),
    number("visits"),
    text("container"),
    text("device"),
    text("transition"),
    number("visit_duration"),
    text("from_url"),
    text("deleted"),
];
const BROWSER_DOWNLOADS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("file"),
    text("url"),
    text("referrer_url"),
    date("start_time"),
    date("end_time"),
    number("received_bytes"),
    number("total_bytes"),
    text("state"),
    text("mime_type"),
    text("opened"),
    text("deleted"),
    text("publisher"),
    text("temporary_file"),
];
const BROWSER_SEARCHES: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("engine"),
    text("term"),
    date("visit_time"),
    local_date("visit_time_local"),
    text("url"),
    text("deleted"),
];
const BROWSER_BOOKMARKS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("title"),
    text("url"),
    text("folder"),
    date("date_created"),
    date("date_modified"),
    date("date_last_used"),
];
const BROWSER_COOKIES: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("host"),
    text("name"),
    text("value"),
    text("protected"),
    text("path"),
    text("secure"),
    text("http_only"),
    date("date_created"),
    date("date_last_used"),
    date("date_expires"),
];
const BROWSER_LOCAL_STORAGE: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("origin"),
    text("key"),
    text("media"),
    text("value"),
    date("last_modified"),
];
const BROWSER_INDEXEDDB: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("origin"),
    text("database_name"),
    text("object_store"),
    text("key"),
    text("media"),
    text("value"),
    text("blob_files"),
];
const BROWSER_CACHE_STORAGE: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("origin"),
    text("cache_name"),
    text("url"),
    text("status"),
    text("content_type"),
    number("size"),
    date("response_time"),
    date("date_added"),
    text("body_file"),
];
const BROWSER_HTTP_CACHE: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("url"),
    text("status"),
    text("content_type"),
    text("content_encoding"),
    number("size"),
    date("date_added"),
    date("response_time"),
    date("last_fetched"),
    date("last_modified"),
    number("fetch_count"),
    date("date_expires"),
    text("state"),
    text("body_file"),
    text("body_sha256"),
];
const BROWSER_SYNC_DEVICES: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("device"),
    text("device_type"),
    text("manufacturer"),
    text("model"),
    text("browser_version"),
    text("user_agent"),
    date("last_updated"),
    text("device_id"),
];
const BROWSER_ADDRESSES: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("full_name"),
    text("first_name"),
    text("middle_name"),
    text("last_name"),
    text("email"),
    text("phone"),
    text("company"),
    text("street_address"),
    text("address_line1"),
    text("address_line2"),
    text("dependent_locality"),
    text("city"),
    text("postcode"),
    text("region"),
    text("country"),
    text("other_fields"),
    number("times_used"),
    date("date_last_used"),
    date("date_modified"),
    text("source"),
];
const BROWSER_PAYMENT_CARDS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("name_on_card"),
    text("network"),
    text("last_four"),
    text("card_number"),
    text("expiration"),
    text("nickname"),
    text("issuer"),
    text("protected"),
    number("times_used"),
    date("date_last_used"),
    date("date_modified"),
    text("source"),
];
const BROWSER_FORMS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("field"),
    text("value"),
    number("times_used"),
    date("date_created"),
    date("date_last_used"),
];
const BROWSER_LOGINS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("site"),
    text("action_url"),
    text("username"),
    text("password"),
    number("times_used"),
    date("date_created"),
    date("date_last_used"),
    date("date_password_changed"),
    text("blocked"),
];
const MACOS_DOCK: &[Col] = &[
    text("section"),
    number("position"),
    text("label"),
    text("bundle"),
    text("target"),
    text("tile_type"),
    date("file_modified"),
];
const MACOS_RECENT_ITEMS: &[Col] = &[
    text("list"),
    text("application"),
    number("position"),
    text("name"),
    text("target"),
    text("url"),
    text("volume"),
    text("volume_uuid"),
    date("created"),
    text("owner"),
];
const MACOS_FINDER: &[Col] = &[
    text("category"),
    number("position"),
    text("value"),
    text("volume"),
    date("date"),
];
const MACOS_APPLICATIONS: &[Col] = &[
    text("name"),
    text("bundle"),
    text("version"),
    text("build"),
    text("executable"),
    text("minimum_os"),
    text("category"),
    text("sdk"),
    text("path"),
];
const MACOS_LAUNCH_ITEMS: &[Col] = &[
    text("scope"),
    text("label"),
    text("program"),
    list("arguments"),
    text("run_at_load"),
    text("keep_alive"),
    text("interval"),
    text("user_name"),
    text("disabled"),
    text("plist"),
];
const MACOS_MESSAGES: &[Col] = &[
    date("timestamp"),
    text("direction"),
    text("service"),
    text("contact"),
    text("chat"),
    text("chat_name"),
    text("kind"),
    text("text"),
    text("subject"),
    list("attachments"),
    date("read"),
    date("delivered"),
    date("edited"),
    date("retracted"),
    number("error"),
    text("guid"),
];
const MACOS_NOTES: &[Col] = &[
    text("title"),
    text("folder"),
    date("created"),
    date("modified"),
    text("snippet"),
    text("text"),
    text("locked"),
    text("password_hint"),
    text("deleted"),
    text("pinned"),
    text("identifier"),
];
const MACOS_CONTACTS: &[Col] = &[
    text("name"),
    text("nickname"),
    text("organization"),
    text("job_title"),
    text("department"),
    text("birthday"),
    list("emails"),
    list("phones"),
    list("addresses"),
    list("urls"),
    list("messaging"),
    list("social"),
    text("note"),
    date("created"),
    date("modified"),
    text("identifier"),
];
const MACOS_CALENDAR: &[Col] = &[
    date("start"),
    date("end"),
    text("all_day"),
    text("title"),
    text("calendar"),
    text("location"),
    text("organizer"),
    list("attendees"),
    text("notes"),
    text("url"),
    text("time_zone"),
    date("created"),
    date("modified"),
    text("identifier"),
];
const MACOS_CALL_HISTORY: &[Col] = &[
    date("timestamp"),
    text("direction"),
    text("kind"),
    number("duration"),
    text("contact"),
    text("address"),
    text("address_sealed"),
    text("service"),
    text("country"),
    text("place"),
    text("unread"),
    text("guid"),
];
const IOS_VOICEMAIL: &[Col] = &[
    date("time"),
    text("sender"),
    text("callback_number"),
    text("line"),
    number("duration"),
    date("deleted"),
    text("flags"),
    text("recording_path"),
    text("transcript"),
    text("language"),
    text("guid"),
];
const MACOS_VOICEMAIL: &[Col] = &[
    date("time"),
    text("sender"),
    text("line"),
    number("duration"),
    date("deleted"),
    text("unread"),
    text("voicemail_box"),
    text("format"),
    text("guid"),
];
const MACOS_SPOTLIGHT_SHORTCUTS: &[Col] = &[
    text("typed"),
    text("name"),
    text("target"),
    date("last_used"),
];
const MACOS_LOGIN_ITEMS: &[Col] = &[
    text("name"),
    text("target"),
    text("identifier"),
    text("kind"),
    text("hidden"),
    date("created"),
    text("volume"),
    number("election"),
    number("item_type"),
];
const MACOS_KEYCHAIN: &[Col] = &[
    text("label"),
    text("account"),
    text("service"),
    text("kind"),
    text("protocol"),
    number("port"),
    text("path"),
    text("description"),
    text("comment"),
    date("created"),
    date("modified"),
    text("secret"),
];
const MACOS_REMINDERS: &[Col] = &[
    text("title"),
    text("notes"),
    text("list"),
    text("account"),
    date("due"),
    text("all_day"),
    text("completed"),
    date("completed_at"),
    date("created"),
    date("modified"),
    text("flagged"),
    number("priority"),
    number("alarms"),
    text("deleted"),
    text("time_zone"),
    text("guid"),
];
const MACOS_PHOTOS: &[Col] = &[
    date("taken"),
    date("imported"),
    date("added"),
    date("modified"),
    text("file_name"),
    text("path"),
    text("kind"),
    number("width"),
    number("height"),
    number("size"),
    number("duration"),
    text("latitude"),
    text("longitude"),
    list("places"),
    text("time_zone"),
    text("favorite"),
    text("hidden"),
    text("edited"),
    text("trashed"),
    date("trashed_on"),
    list("albums"),
    list("keywords"),
    list("people"),
    text("title"),
    text("caption"),
    number("imported_by"),
    text("imported_by_app"),
    text("uuid"),
    date("last_viewed"),
    number("view_count"),
    number("play_count"),
    number("share_count"),
    text("camera"),
    text("lens"),
    text("exposure"),
    text("burst"),
];
const MACOS_PHOTOS_ALBUMS: &[Col] = &[
    text("name"),
    text("kind"),
    date("created"),
    number("photos"),
    text("hidden"),
    text("trashed"),
    text("uuid"),
];
const MACOS_PHOTOS_PEOPLE: &[Col] = &[
    text("name"),
    number("faces"),
    text("verified"),
    text("uuid"),
];
const MACOS_TCC: &[Col] = &[
    text("service"),
    text("client"),
    text("client_type"),
    text("allowed"),
    text("reason"),
    number("prompt_count"),
    text("target"),
    date("modified"),
    text("scope"),
];
const MACOS_OS_VERSION: &[Col] = &[
    text("state"),
    text("product"),
    text("version"),
    text("build"),
    text("ios_support"),
    text("copyright"),
];
const MACOS_NETWORK_USAGE: &[Col] = &[
    text("process"),
    text("bundle"),
    date("first_seen"),
    date("last_seen"),
    number("wifi_in"),
    number("wifi_out"),
    number("wired_in"),
    number("wired_out"),
    number("cellular_in"),
    number("cellular_out"),
];
const MACOS_QUICKLOOK: &[Col] = &[
    text("path"),
    date("modified"),
    number("size"),
    text("generator"),
    number("thumbnails"),
    number("hits"),
    date("last_hit"),
];
const MACOS_SAVED_STATE: &[Col] = &[text("application"), number("windows"), list("titles")];
const MACOS_VLC: &[Col] = &[
    number("position"),
    text("target"),
    text("url"),
    number("resume_at"),
];
const MACOS_IOS_DEVICES: &[Col] = &[
    date("connected"),
    text("device_class"),
    text("product_type"),
    text("serial"),
    text("imei"),
    text("meid"),
    text("firmware"),
    text("build"),
    text("region"),
    number("use_count"),
    text("device_id"),
];
const MACOS_IOS_BACKUPS: &[Col] = &[
    date("backup_date"),
    text("device_name"),
    text("product"),
    text("product_type"),
    text("ios_version"),
    text("build"),
    text("serial"),
    text("imei"),
    text("meid"),
    text("iccid"),
    text("phone_number"),
    text("udid"),
    text("encrypted"),
    text("passcode_set"),
    date("manifest_date"),
    date("status_date"),
    text("backup_state"),
    text("itunes_version"),
    number("applications_count"),
    list("applications"),
    text("folder"),
];
const MACOS_PACKAGE_RECEIPTS: &[Col] = &[
    date("timestamp"),
    text("package"),
    text("version"),
    text("process"),
    text("prefix"),
    text("file"),
];
const MACOS_FSEVENTS: &[Col] = &[
    text("fs_path"),
    text("item"),
    list("events"),
    number("event_id"),
    number("node_id"),
    text("log"),
];
const MACOS_DS_STORE: &[Col] = &[
    text("folder"),
    text("name"),
    text("icon_position"),
    text("comment"),
    date("modified"),
    number("size"),
    number("physical_size"),
    text("original_folder"),
    text("original_name"),
    list("records"),
];
const MACOS_POWERLOG: &[Col] = &[
    date("timestamp"),
    text("source"),
    text("event"),
    text("process"),
    number("pid"),
    text("detail"),
];
const MACOS_NETWORK_SERVICES: &[Col] = &[
    text("scope"),
    text("name"),
    text("interface"),
    text("hardware"),
    text("type"),
    text("ipv4_method"),
    text("ip_addresses"),
    text("router"),
    list("dns_servers"),
    list("search_domains"),
    text("proxies"),
    text("local_host_name"),
    text("host_name"),
    text("model"),
    text("service_id"),
    local_date("configured"),
];
const MACOS_DHCP_LEASES: &[Col] = &[
    date("lease_start"),
    text("interface"),
    text("ssid"),
    text("ip_address"),
    number("lease_seconds"),
    text("router"),
    text("router_mac"),
    list("dns_servers"),
    text("domain"),
    text("dhcp_server"),
];
const MACOS_QUARANTINE: &[Col] = &[
    date("timestamp"),
    text("application"),
    text("bundle"),
    text("download_url"),
    text("origin_url"),
    text("origin_title"),
    text("sender_name"),
    text("sender_address"),
    text("origin_kind"),
    text("event_id"),
    text("deleted"),
];
const MACOS_INSTALL_HISTORY: &[Col] = &[
    date("timestamp"),
    text("name"),
    text("version"),
    text("process"),
    text("content_type"),
    list("packages"),
];
const MACOS_SHELL_HISTORY: &[Col] = &[
    date("timestamp"),
    text("shell"),
    text("command"),
    number("line"),
    text("file"),
];
const MACOS_WIFI: &[Col] = &[
    text("ssid"),
    text("security"),
    date("added"),
    date("last_connected"),
    date("joined_by_user"),
    date("joined_by_system"),
    date("updated"),
    date("last_discovered"),
    text("hotspot"),
    text("hidden"),
    text("disabled"),
    number("order"),
];
// The memory catalogue: what a memory image says (`artifacts::memory`).
const MEMORY_SYSTEM: &[Col] = &[text("item"), text("value")];
const MEMORY_ENVIRONMENT: &[Col] = &[
    number("pid"),
    text("process"),
    text("variable"),
    text("value"),
];
const MEMORY_PROCESSES: &[Col] = &[
    number("pid"),
    text("name"),
    text("command_line"),
    text("image_path"),
    text("current_directory"),
    number("ppid"),
    text("parent"),
    date("created"),
    date("exited"),
    text("address"),
    number("occurrences"),
    text("memory_zone"),
];
const MEMORY_MODULES: &[Col] = &[
    text("process"),
    number("pid"),
    text("module"),
    text("base_address"),
    number("size"),
    date("linked"),
    text("module_version"),
    text("pdb"),
    text("pdb_key"),
    text("state"),
];
const MEMORY_PROCESS_SIDS: &[Col] = &[
    number("pid"),
    text("process"),
    text("sid"),
    text("sid_name"),
    text("sid_role"),
    text("sid_attributes"),
];
const MEMORY_THREADS: &[Col] = &[
    text("process"),
    number("pid"),
    number("thread_id"),
    date("created"),
    date("exited"),
    text("start_address"),
    text("win32_start_address"),
    text("instruction"),
    text("module"),
    text("stack_pointer"),
    number("suspend_count"),
    number("priority"),
    text("teb"),
    text("stack_base"),
    number("stack_size"),
    text("suspect"),
];
const MEMORY_HANDLES: &[Col] = &[
    text("process"),
    number("pid"),
    text("handle"),
    text("handle_type"),
    text("access"),
    text("object_name"),
];
const MEMORY_NETWORK: &[Col] = &[
    text("protocol"),
    text("connection_state"),
    text("ip_version"),
    text("local_address"),
    number("local_port"),
    text("remote_address"),
    number("remote_port"),
    text("process"),
    number("pid"),
    text("address"),
    text("memory_zone"),
    number("occurrences"),
];
const MEMORY_CALLBACKS: &[Col] = &[
    text("callback_type"),
    number("slot"),
    text("routine"),
    text("module"),
    text("module_path"),
    text("suspect"),
];
const MEMORY_SSDT: &[Col] = &[
    number("service_index"),
    text("routine"),
    text("module"),
    text("suspect"),
];
const MEMORY_REGIONS: &[Col] = &[
    text("base_address"),
    number("size"),
    text("state"),
    text("region_type"),
    text("protection"),
    text("module"),
    text("suspect"),
];
const MEMORY_URLS: &[Col] = &[
    text("url"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_EMAILS: &[Col] = &[
    text("email"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_IPS: &[Col] = &[
    text("ip_address"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_PATHS: &[Col] = &[
    text("windows_path"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_SIDS: &[Col] = &[
    text("sid"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_SECRETS: &[Col] = &[
    text("secret_kind"),
    text("secret"),
    text("decoded"),
    text("password"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_MFT: &[Col] = &[
    text("name"),
    text("entry_type"),
    text("state"),
    number("size"),
    number("file_record"),
    number("file_sequence"),
    number("parent_record"),
    text("parent_folder"),
    date("si_created"),
    date("si_modified"),
    date("si_accessed"),
    date("fn_created"),
    text("address"),
    number("occurrences"),
    text("memory_zone"),
];
const MEMORY_ONIONS: &[Col] = &[
    text("onion"),
    text("onion_version"),
    text("address"),
    number("occurrences"),
    text("encoding"),
    text("memory_zone"),
];
const MEMORY_MEDIA: &[Col] = &[
    text("media_kind"),
    text("format"),
    text("dimensions"),
    number("size"),
    text("address"),
    number("file_offset"),
    number("occurrences"),
    text("memory_zone"),
];
const MEMORY_SYMBOLS: &[Col] = &[
    text("pdb"),
    text("pdb_guid"),
    number("age"),
    text("pdb_key"),
    text("address"),
    number("occurrences"),
    text("memory_zone"),
];
const MEMORY_EXECUTABLES: &[Col] = &[
    text("address"),
    text("image_type"),
    text("machine"),
    date("linked"),
    number("image_size"),
    text("entry_point"),
    text("subsystem"),
    list("sections"),
    number("occurrences"),
    text("memory_zone"),
];
const LINUX_SYSTEM: &[Col] = &[text("item"), text("value"), text("file")];
const LINUX_ACCOUNTS: &[Col] = &[
    text("username"),
    number("uid"),
    number("gid"),
    text("full_name"),
    text("home"),
    text("shell"),
    text("groups"),
    text("password_state"),
    text("password_algorithm"),
    date("password_changed"),
    date("account_expires"),
    text("password_hash"),
];
const LINUX_PACKAGES: &[Col] = &[
    text("package"),
    text("package_version"),
    text("architecture"),
    text("status"),
    number("installed_size_kb"),
    text("maintainer"),
    text("section"),
    text("description"),
    date("installed_at"),
    date("built_at"),
    text("vendor_name"),
    text("package_license"),
    text("source_package"),
];
const LINUX_PACKAGE_LOG: &[Col] = &[
    local_date("time_local"),
    date("time"),
    text("action"),
    text("package"),
    text("package_version"),
    text("old_version"),
    text("command"),
    text("requested_by"),
    list("packages"),
    text("log"),
];
const LINUX_NETWORK: &[Col] = &[
    text("connection"),
    text("type"),
    text("ssid"),
    text("security"),
    text("password"),
    date("last_activation"),
    text("mac_address"),
    text("uuid"),
    text("autoconnect"),
    text("interface"),
    text("ip_method"),
    text("derived_key"),
    text("identity"),
    text("bssid"),
    text("file"),
];
const LINUX_CRON: &[Col] = &[
    text("schedule"),
    text("user"),
    text("command"),
    text("file"),
];
const LINUX_CRYPTTAB: &[Col] = &[
    text("mapped_name"),
    text("crypt_device"),
    text("keyfile"),
    text("crypt_options"),
    text("keyfile_content"),
    text("file"),
];
const LINUX_LOGINS: &[Col] = &[
    date("time"),
    text("record"),
    text("username"),
    number("uid"),
    text("terminal"),
    text("host"),
    text("address"),
    number("pid"),
    text("log"),
];
const LINUX_AUTH: &[Col] = &[
    date("time"),
    local_date("time_local"),
    text("service"),
    text("event"),
    text("username"),
    text("source_address"),
    text("details"),
    text("host"),
    text("log"),
];
const LINUX_USB: &[Col] = &[
    date("time"),
    local_date("time_local"),
    text("event"),
    text("vendor_name"),
    text("product"),
    text("vendor_id"),
    text("product_id"),
    text("serial"),
    text("port"),
    text("details"),
    text("log"),
];
const LINUX_SHELL: &[Col] = &[text("shell"), text("command"), date("time"), number("line")];
const LINUX_RECENT: &[Col] = &[
    text("opened_path"),
    text("mime_type"),
    text("application"),
    number("count"),
    date("added"),
    date("file_modified"),
    date("visited"),
];
const LINUX_THUMBNAILS: &[Col] = &[
    text("source_path"),
    date("file_modified"),
    number("source_size"),
    text("thumbnail_kind"),
    date("generated_at"),
    text("dimensions"),
    text("mime_type"),
    text("generator"),
    text("thumbnail_file"),
];
const LINUX_DOCKER: &[Col] = &[
    text("container"),
    text("container_id"),
    text("image"),
    text("command"),
    date("created"),
    date("started_at"),
    date("finished_at"),
    text("status"),
    number("exit_code"),
    text("user"),
    text("password"),
    list("environment"),
    list("ports"),
    list("mounts"),
    text("privileged"),
    text("network_mode"),
    text("restart_policy"),
    text("hostname"),
    number("restart_count"),
    text("log_path"),
];
const LINUX_DOCKER_IMAGES: &[Col] = &[
    text("image_id"),
    list("tags"),
    date("created"),
    text("platform"),
    text("command"),
    list("environment"),
    text("author"),
    list("build_history"),
];
const LINUX_DOCKER_LOGS: &[Col] = &[
    date("time"),
    text("container"),
    text("stream"),
    text("message"),
];
const LINUX_TRASH: &[Col] = &[
    text("original_path"),
    local_date("deleted_local"),
    text("trashed_as"),
    text("on_a_removable_volume"),
];
const LINUX_TORRENTS: &[Col] = &[
    text("torrent_name"),
    text("destination"),
    date("added"),
    date("torrent_completed"),
    date("last_activity"),
    number("downloaded_bytes"),
    number("uploaded_bytes"),
    text("progress"),
    text("paused"),
    number("torrent_size"),
    number("file_count"),
    list("trackers"),
    date("torrent_created"),
    text("created_by"),
    text("comment"),
    text("info_hash"),
    text("file"),
];
const LINUX_FILE_ACTIVITY: &[Col] = &[
    date("time"),
    text("source"),
    text("event"),
    text("file_path"),
    text("current_path"),
    text("application"),
    text("mime_type"),
    text("origin_folder"),
    number("duration_s"),
];
const LINUX_CLEANERS: &[Col] = &[
    text("cleaner"),
    text("option"),
    text("state"),
    date("file_saved"),
    text("file"),
];
const LINUX_NETWORK_HISTORY: &[Col] = &[
    date("time"),
    text("record"),
    text("connection_uuid"),
    text("interface"),
    text("ip_address"),
    text("gateway"),
    text("dns_servers"),
    text("dhcp_server"),
    date("lease_expires"),
    text("lease_network"),
    text("bssid"),
    text("file"),
];
const LINUX_STARTUP: &[Col] = &[
    text("name"),
    text("type"),
    text("command"),
    text("schedule"),
    text("description"),
    text("user"),
    text("disabled"),
    text("file"),
];
const ANDROID_PACKAGES: &[Col] = &[
    text("package"),
    number("version_code"),
    text("installer"),
    date("first_installed"),
    date("last_updated"),
    date("package_file_time"),
    text("package_dir"),
    text("system"),
    number("uid"),
];
const ANDROID_WIFI: &[Col] = &[
    text("ssid"),
    text("security"),
    text("password"),
    text("hidden"),
    date("last_internet"),
    text("created"),
    number("associations"),
    text("created_by"),
    text("mac_address"),
    text("bssid"),
    text("gateway_mac"),
];
const ANDROID_BLUETOOTH: &[Col] = &[
    text("name"),
    text("address"),
    date("bt_last_seen"),
    text("type"),
    text("class"),
    text("manufacturer"),
    text("paired"),
];
const ANDROID_ACCOUNTS: &[Col] = &[
    text("name"),
    text("type"),
    text("has_password"),
    number("tokens"),
];
const ANDROID_CALENDAR: &[Col] = &[
    text("calendar_name"),
    text("title"),
    date("start"),
    date("end"),
    text("all_day"),
    text("location"),
    text("description"),
    text("organizer"),
    text("recurrence"),
    text("is_deleted"),
    text("deleted"),
];
const ANDROID_DOWNLOADS: &[Col] = &[
    text("title"),
    text("uri"),
    text("file"),
    text("mime_type"),
    number("size"),
    number("status"),
    date("download_modified"),
    text("referer"),
    text("application"),
    text("deleted"),
];
const ANDROID_MEDIA: &[Col] = &[
    text("media_path"),
    text("name"),
    text("type"),
    text("mime_type"),
    number("size"),
    date("taken"),
    date("added"),
    date("media_modified"),
    text("latitude"),
    text("longitude"),
    number("width"),
    number("height"),
    number("duration_ms"),
    text("folder"),
    text("owner"),
    text("deleted"),
];
const ANDROID_USERS: &[Col] = &[
    text("name"),
    number("user_number"),
    number("user_serial"),
    date("user_created"),
    date("user_last_login"),
    number("user_flags"),
    text("build_fingerprint"),
];
const ANDROID_PERMISSIONS: &[Col] = &[
    text("package"),
    text("permission"),
    text("granted"),
    text("permission_flags"),
];
const ANDROID_USAGE: &[Col] = &[
    text("package"),
    text("usage_interval"),
    date("interval_start"),
    date("last_active"),
    number("time_active_ms"),
    number("app_launches"),
    date("last_visible"),
    number("time_visible_ms"),
    date("last_service"),
    number("time_service_ms"),
];
const ANDROID_APP_EVENTS: &[Col] = &[
    date("event_time"),
    text("package"),
    text("class_name"),
    text("event_type"),
    text("standby_bucket"),
];
const ANDROID_SYSTEM_EVENTS: &[Col] = &[
    date("event_time"),
    text("event_tag"),
    text("process"),
    text("details"),
];
const ANDROID_LOCATION: &[Col] = &[
    date("segment_start"),
    date("segment_end"),
    text("segment_kind"),
    text("latitude"),
    text("longitude"),
    text("end_latitude"),
    text("end_longitude"),
    number("path_points"),
];
const ANDROID_BATTERY_LEVELS: &[Col] = &[
    date("time"),
    number("battery_level"),
    text("fully_charged"),
    text("power_supply"),
    number("temperature"),
    text("phone_started"),
    text("phone_stopped"),
    text("source"),
    text("dated_by"),
];
const ANDROID_CHARGE_PERIODS: &[Col] = &[
    date("start"),
    date("end"),
    number("seconds"),
    number("level_start"),
    number("level_end"),
    text("power_supply"),
    text("source"),
    number("clock_moved"),
    text("dated_by"),
];
const ANDROID_LOCATION_POINTS: &[Col] = &[date("point_time"), text("latitude"), text("longitude")];
const ANDROID_NETWORK_MEASUREMENTS: &[Col] = &[
    date("time"),
    text("source"),
    text("latitude"),
    text("longitude"),
    text("nearby"),
    text("attributes"),
];
const ANDROID_EXTRACTION_SECRETS: &[Col] = &[
    text("application"),
    text("name"),
    text("secret"),
    text("secret_data"),
    text("description"),
];
const ANDROID_PLAY_APPS: &[Col] = &[
    text("package"),
    text("title"),
    text("play_account"),
    date("first_download"),
    date("play_updated"),
    text("auto_update"),
    number("installer_state"),
];
const ANDROID_KEEP: &[Col] = &[
    text("title"),
    text("note_text"),
    date("note_created"),
    date("note_updated"),
    text("archived"),
    text("trashed"),
    text("pinned"),
    text("is_deleted"),
];
const ANDROID_PROTON_MAIL: &[Col] = &[
    text("subject"),
    date("mail_time"),
    text("direction"),
    text("sender"),
    text("recipients"),
    text("cc"),
    text("bcc"),
    text("unread"),
    text("replied"),
    text("forwarded"),
    text("attachments"),
    number("size"),
    text("body_state"),
    text("body"),
    text("message_id"),
];
const ANDROID_GALLERY_VAULT: &[Col] = &[
    text("file_name"),
    text("folder"),
    text("original_path"),
    text("mime_type"),
    number("size"),
    text("dimensions"),
    date("added"),
    date("file_modified"),
    text("in_recycle_bin"),
    text("vault_file"),
    text("uuid"),
];
const IOS_PHOTO_VAULT: &[Col] = &[
    text("vault_entry"),
    text("album"),
    text("password"),
    text("album_password"),
    text("album_type"),
    date("created"),
    date("modified_on"),
    date("trashed_on"),
    date("favorited_on"),
    date("deleted"),
    text("dimensions"),
    number("size"),
    text("file"),
    text("thumbnail"),
    text("item_key"),
    text("decoy"),
    text("device"),
    text("login_type"),
    text("coordinates"),
    text("identifier"),
    text("installation"),
    text("state"),
];
const IOS_KEEPSAFE: &[Col] = &[
    text("vault_entry"),
    text("vault_space"),
    text("album"),
    text("original_name"),
    text("password"),
    text("passcode"),
    date("added"),
    date("original_date"),
    date("created"),
    date("modified_on"),
    text("dimensions"),
    number("size"),
    text("mime_type"),
    text("type"),
    text("coordinates"),
    text("sha1"),
    text("file"),
    text("preview_file"),
    text("thumbnail"),
    text("vault_key"),
    text("decoy"),
    text("email"),
    text("identifier"),
    text("state"),
];
const ANDROID_CALCULATOR_VAULT: &[Col] = &[
    text("item"),
    text("title"),
    text("content"),
    text("path"),
    text("original_path"),
    text("item_date"),
];
const MACOS_BLUETOOTH: &[Col] = &[
    text("name"),
    text("address"),
    date("last_seen"),
    date("name_updated"),
    text("paired"),
    number("rssi"),
    number("vendor_id"),
    number("product_id"),
    text("services"),
];
const MACOS_TIME_MACHINE: &[Col] = &[
    text("event"),
    date("date"),
    text("destination"),
    text("destination_id"),
    text("filesystem"),
    text("encryption"),
    number("bytes_used"),
    number("bytes_available"),
    text("path"),
];
const MACOS_LOGIN_WINDOW: &[Col] = &[text("scope"), text("setting"), text("value"), date("date")];
const MACOS_REGIONAL: &[Col] = &[
    text("scope"),
    text("category"),
    text("setting"),
    text("value"),
];
const MACOS_SOFTWARE_UPDATE: &[Col] = &[text("setting"), text("value"), date("date")];
const MACOS_SETUP: &[Col] = &[text("scope"), text("setting"), text("value"), date("date")];
const IOS_ACCOUNTS: &[Col] = &[
    text("account_type"),
    text("description"),
    text("username"),
    text("identifier"),
    text("owning_app"),
    text("active"),
    date("created"),
];
const IOS_APPLICATIONS: &[Col] = &[
    text("bundle_id"),
    text("bundle_path"),
    text("sandbox_path"),
    text("state"),
];
const IOS_INSTALLED_APPS: &[Col] = &[
    text("source"),
    text("bundle_id"),
    text("name"),
    text("app_version"),
    text("build"),
    text("vendor"),
    text("genre"),
    text("store_id"),
    text("apple_id"),
    date("purchase_date"),
    date("release_date"),
    text("min_os"),
    text("container_kind"),
    text("container_id"),
    text("container_path"),
];
const IOS_DATA_USAGE: &[Col] = &[
    text("bundle"),
    text("process"),
    date("first_seen"),
    date("last_seen"),
    number("cellular_in"),
    number("cellular_out"),
];
const IOS_LOCATIONS: &[Col] = &[
    date("time"),
    text("source"),
    text("name"),
    text("address"),
    text("latitude"),
    text("longitude"),
    text("bundle_id"),
    text("category"),
    text("detail"),
];
const IOS_HEALTH: &[Col] = &[
    date("start"),
    date("end"),
    text("type"),
    text("value"),
    text("unit"),
    text("detail"),
    text("source"),
    text("device"),
    text("hardware"),
    text("source_version"),
    text("timezone"),
];
const IOS_BLUETOOTH: &[Col] = &[
    date("bt_last_seen"),
    date("last_connection"),
    text("name"),
    text("address"),
    text("resolved_address"),
    text("uuid"),
    text("kind"),
    text("product_id"),
];
const IOS_VOICE_MEMOS: &[Col] = &[
    date("time"),
    text("duration"),
    text("title"),
    text("recording_path"),
];
const IOS_DRAFTS: &[Col] = &[text("chat"), text("content")];
const IOS_WALLET: &[Col] = &[
    date("relevant_date"),
    date("expires"),
    text("name"),
    text("organization"),
    text("pass_style"),
    text("serial"),
    text("identifier"),
    text("barcode"),
    text("detail"),
];
const IOS_PODCASTS: &[Col] = &[
    date("added"),
    date("last_played"),
    text("kind"),
    text("title"),
    text("author"),
    text("url"),
    text("duration"),
    number("play_count"),
    text("detail"),
];
const IOS_ALARMS: &[Col] = &[
    date("next_fire"),
    text("kind"),
    text("alarm_time"),
    text("title"),
    text("enabled"),
    text("repeat_days"),
    text("sound"),
    text("detail"),
];
const IOS_SHORTCUTS: &[Col] = &[
    date("created_on"),
    date("modified_on"),
    date("last_run"),
    text("name"),
    number("actions"),
    number("runs"),
    text("device"),
    text("identifier"),
    text("source"),
];
const IOS_ICLOUD_FILES: &[Col] = &[
    date("created_on"),
    date("modified_on"),
    date("last_opened"),
    text("app"),
    text("folder"),
    text("name"),
    number("size"),
    text("deleted_from"),
];
const IOS_APP_USAGE: &[Col] = &[
    date("start"),
    date("end"),
    text("duration"),
    text("app"),
    text("account"),
];
const IOS_INTERACTIONS: &[Col] = &[
    date("start"),
    date("end"),
    text("application"),
    text("direction"),
    number("mechanism"),
    text("account"),
    text("group"),
    text("sender"),
    text("recipients"),
    text("content"),
];
const IOS_INTERACTION_CONTACTS: &[Col] = &[
    text("name"),
    text("identifier"),
    number("incoming"),
    number("outgoing"),
    date("first_interaction"),
    date("last_interaction"),
];
const IOS_KEYCHAIN: &[Col] = &[
    text("kind"),
    text("label"),
    text("account"),
    text("service"),
    text("server"),
    text("protocol"),
    number("port"),
    text("path"),
    text("access_group"),
    text("description"),
    text("comment"),
    text("protection"),
    text("synchronized"),
    date("created"),
    date("modified"),
    text("secret"),
    text("secret_data"),
    text("subject"),
    text("issuer"),
    text("serial"),
    date("not_before"),
    date("not_after"),
    text("thumbprint"),
    text("private_key"),
    text("attributes"),
];
const MACOS_LOGINS: &[Col] = &[
    text("user"),
    text("event"),
    text("line"),
    number("pid"),
    text("host"),
    date("date"),
];
const MACOS_INTERFACES: &[Col] = &[
    text("interface"),
    text("name"),
    text("type"),
    text("mac_address"),
    text("built_in"),
    text("active"),
    text("hardware_path"),
];
const MACOS_ACCOUNTS: &[Col] = &[
    text("name"),
    text("real_name"),
    text("account_type"),
    number("uid"),
    number("gid"),
    text("home"),
    text("shell"),
    text("hint"),
    text("picture"),
    text("uuid"),
    date("created"),
    date("password_set"),
    number("failed_logins"),
    date("last_failed_login"),
    text("authentication"),
];
const MACOS_KNOWLEDGEC: &[Col] = &[
    text("stream"),
    date("start"),
    date("end"),
    number("seconds"),
    date("recorded"),
    text("value"),
    text("state"),
    text("title"),
    text("url"),
    text("domain"),
    text("activity"),
    number("utc_offset"),
];
const CLOCK_CHANGES: &[Col] = &[
    text("event"),
    date("clock_before"),
    date("clock_after"),
    number("clock_shift"),
    date("doubtful_until"),
    number("clock_correction"),
    date("given_twice_until"),
    text("boot_session"),
];
const ANDROID_CLOCK_CHANGES: &[Col] = &[
    text("event"),
    date("clock_before"),
    date("clock_after"),
    number("clock_shift"),
    text("how_set"),
    date("doubtful_until"),
    number("clock_correction"),
    date("given_twice_until"),
    text("source"),
    text("dated_by"),
];
const IOS_LOCK_EVENTS: &[Col] = &[
    date("time"),
    text("event"),
    text("stream"),
    text("boot_session"),
];
const IOS_BATTERY_LEVELS: &[Col] = &[
    date("time"),
    number("battery_level"),
    text("fully_charged"),
    text("stream"),
];
const IOS_CHARGE_PERIODS: &[Col] = &[
    date("start"),
    date("end"),
    number("seconds"),
    number("level_start"),
    number("level_end"),
    text("power_supply"),
    text("adapter_codes"),
    text("stream"),
];
const IOS_UNLOCKS: &[Col] = &[
    date("start"),
    date("end"),
    number("seconds"),
    text("state"),
    date("screen_on"),
    date("locked_since"),
    number("utc_offset"),
];
const BROWSER_PROFILE: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("category"),
    text("name"),
    text("value"),
    date("date"),
];
const BROWSER_TYPED: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("typed_text"),
    text("url"),
    text("title"),
    number("times_used"),
    number("misses"),
    date("date_last_used"),
    text("file"),
];
const BROWSER_FAVICONS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("url"),
    text("icon_url"),
    date("date"),
];
const BROWSER_TOPSITES: &[Col] = &[
    text("web_browser"),
    text("profile"),
    number("rank"),
    text("title"),
    text("url"),
];
const BROWSER_EXTENSIONS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("name"),
    text("extension_id"),
    text("version"),
    text("description"),
    text("permissions"),
    text("enabled"),
    text("extension_type"),
    date("date_created"),
    date("date_modified"),
    text("source_url"),
];
const BROWSER_SESSIONS: &[Col] = &[
    text("web_browser"),
    text("profile"),
    text("url"),
    text("title"),
    date("visit_time"),
    number("session_window"),
    number("session_tab"),
    number("session_position"),
    text("session_current"),
    text("session_closed"),
    date("last_shown"),
    text("session_pinned"),
    text("session_group"),
    text("session_pruned"),
    text("form_data"),
    text("device"),
    text("transition"),
    text("file"),
];
const BAM: &[Col] = &[
    text("path"),
    date("last_execution"),
    text("sid"),
    text("source"),
    text("hive_state"),
];
const MUICACHE: &[Col] = &[
    text("path"),
    text("friendly_name"),
    text("company"),
    text("hive_state"),
];
const MRU_TYPED_PATHS: &[Col] = &[text("path"), number("position"), text("hive_state")];
const MRU_TYPED_URLS: &[Col] = &[
    text("url"),
    date("typed_at"),
    number("position"),
    text("hive_state"),
];
const MRU_SEARCHES: &[Col] = &[text("query"), number("position"), text("hive_state")];
const RDP: &[Col] = &[
    text("server"),
    text("username_hint"),
    date("last_connection"),
    number("position"),
    text("hive_state"),
];
const OFFICE_RECENT: &[Col] = &[
    text("application"),
    text("version"),
    text("entry_type"),
    text("path"),
    date("last_opened"),
    number("position"),
    text("account"),
    text("hive_state"),
];
const OFFICE_TRUSTED: &[Col] = &[
    text("application"),
    text("version"),
    text("path"),
    date("trusted_on"),
    text("trust"),
    text("hive_state"),
];
const CAPABILITY_ACCESS: &[Col] = &[
    text("capability"),
    text("application"),
    text("app_type"),
    text("scope"),
    text("permission"),
    date("last_used_start"),
    date("last_used_stop"),
    text("hive_state"),
];
const RECYCLE_BIN: &[Col] = &[
    text("original_path"),
    text("original_name"),
    number("size"),
    date("deleted"),
    text("recycled_name"),
    text("owner_sid"),
    text("format"),
];
const SHORTCUTS: &[Col] = &[
    text("name"),
    text("location"),
    text("linked_path"),
    text("arguments"),
    text("working_dir"),
    text("description"),
    number("target_size"),
    date("target_created"),
    date("target_modified"),
    date("target_accessed"),
    text("attributes"),
    text("volume_label"),
    text("volume_serial"),
    text("drive_type"),
    text("network_share"),
    text("machine_id"),
    text("mac_address"),
];
const STARTUP_ITEMS: &[Col] = &[
    text("name"),
    text("path"),
    text("arguments"),
    text("scope"),
    text("entry_type"),
];
const AMCACHE: &[Col] = &[
    text("entry_type"),
    text("name"),
    text("path"),
    text("publisher"),
    text("version"),
    text("product_name"),
    text("sha1"),
    number("size"),
    date("link_date"),
    date("install_date"),
    text("binary_type"),
    text("program_id"),
    text("details"),
    date("key_written"),
    text("hive_state"),
];
const AUTORUN: &[Col] = &[
    text("name"),
    text("command"),
    text("location"),
    text("scope"),
    text("trigger"),
    text("startup_state"),
    date("disabled_on"),
    text("hive_state"),
];
const DEFAULT_BROWSER: &[Col] = &[
    text("browser"),
    text("protocol"),
    text("scope"),
    date("last_changed"),
    text("hive_state"),
];
const FILE_ASSOCIATIONS: &[Col] = &[
    text("extension"),
    text("prog_id"),
    date("last_changed"),
    text("hive_state"),
];

const MOUNT_POINTS: &[Col] = &[
    text("description"),
    text("drive_letter"),
    text("volume_kind"),
    text("volume_name"),
    text("volume_label"),
    text("mount_key"),
    date("last_seen"),
    text("hive_state"),
];

const TB_EVENTS: &[Col] = &[
    text("title"),
    date("start"),
    date("end"),
    text("timezone"),
    text("all_day"),
    text("status"),
    text("location"),
    text("description"),
    text("categories"),
    text("organizer"),
    list("attendees"),
    list("recurrence"),
    list("alarms"),
    list("attachments"),
    text("url"),
    text("private"),
    text("calendar"),
    date("created"),
    date("modified"),
    date("exception_of"),
    text("database"),
    list("properties"),
];
const TB_TASKS: &[Col] = &[
    text("title"),
    date("start"),
    date("due"),
    date("completed"),
    text("percent"),
    text("timezone"),
    text("status"),
    text("priority"),
    text("location"),
    text("description"),
    text("categories"),
    text("organizer"),
    list("attendees"),
    list("recurrence"),
    list("alarms"),
    list("attachments"),
    text("url"),
    text("private"),
    text("calendar"),
    date("created"),
    date("modified"),
    date("exception_of"),
    text("database"),
    list("properties"),
];

/// The messages a Thunderbird folder index holds that its mailbox does not
/// (`mail::mork`): headers of IMAP messages never downloaded, deleted ones.
const TB_INDEX: &[Col] = &[
    text("subject"),
    text("from"),
    text("to"),
    text("cc"),
    date("date"),
    date("received"),
    text("message_id"),
    number("size"),
    text("state"),
    text("flag_names"),
    text("flags"),
    text("keywords"),
    text("preview"),
    text("account"),
    text("folder"),
];

/// Apple Mail's `Envelope Index`: a row a message, with when the user last opened
/// it and whether the mailbox holds it (`mail::apple_mail::index`).
const APPLE_MAIL_INDEX: &[Col] = &[
    text("subject"),
    text("from"),
    text("to"),
    text("cc"),
    date("date"),
    date("received"),
    date("last_viewed"),
    text("state"),
    text("flag_names"),
    text("snippet"),
    number("size"),
    list("attachments"),
    text("account"),
    text("folder"),
    text("mailbox"),
    number("rowid"),
];

/// The keys correspondents sent in their `Autocrypt` headers (`mail::autocrypt`).
const TB_AUTOCRYPT: &[Col] = &[
    text("address"),
    text("key_source"),
    text("fingerprint"),
    text("algorithm"),
    date("created"),
    text("prefer_encrypt"),
    date("first_seen"),
    date("last_seen"),
    number("messages"),
    list("user_ids"),
    list("key_ids"),
    text("account"),
    text("folder"),
];

const TB_DELETED: &[Col] = &[
    text("item_id"),
    date("deleted"),
    text("calendar"),
    date("exception_of"),
    text("database"),
];

/// Every artefact, in the order of the tree.
pub const CATALOG: &[Def] = &[
    def("connected_devices", true, DEVICES),
    def("application_usage", true, APPLICATION_USAGE),
    def("amcache", true, AMCACHE),
    def("autorun", true, AUTORUN),
    def("cortana", false, &[]),
    child_with("cortana.apps", "cortana", CORTANA),
    child_with("cortana.searches", "cortana", CORTANA_SEARCHES),
    child_with("cortana.voice", "cortana", CORTANA_VOICE),
    child_with("cortana.web", "cortana", CORTANA_WEB),
    def("default_browser", true, DEFAULT_BROWSER),
    def("file_associations", true, FILE_ASSOCIATIONS),
    def("bam", true, BAM),
    def("browsers", false, &[]),
    child_with("browsers.bookmarks", "browsers", BROWSER_BOOKMARKS),
    child_with("browsers.cookies", "browsers", BROWSER_COOKIES),
    child_with("browsers.downloads", "browsers", BROWSER_DOWNLOADS),
    child_with("browsers.extensions", "browsers", BROWSER_EXTENSIONS),
    child_with("browsers.forms", "browsers", BROWSER_FORMS),
    child_with("browsers.profile", "browsers", BROWSER_PROFILE),
    child_with("browsers.topsites", "browsers", BROWSER_TOPSITES),
    child_with("browsers.typed", "browsers", BROWSER_TYPED),
    child_with("browsers.favicons", "browsers", BROWSER_FAVICONS),
    child_with("browsers.history", "browsers", BROWSER_HISTORY),
    child_with("browsers.logins", "browsers", BROWSER_LOGINS),
    child_with("browsers.searches", "browsers", BROWSER_SEARCHES),
    child_with("browsers.sessions", "browsers", BROWSER_SESSIONS),
    child_with("browsers.local_storage", "browsers", BROWSER_LOCAL_STORAGE),
    child_with("browsers.indexeddb", "browsers", BROWSER_INDEXEDDB),
    child_with("browsers.cache_storage", "browsers", BROWSER_CACHE_STORAGE),
    child_with("browsers.http_cache", "browsers", BROWSER_HTTP_CACHE),
    child_with("browsers.sync_devices", "browsers", BROWSER_SYNC_DEVICES),
    child_with("browsers.addresses", "browsers", BROWSER_ADDRESSES),
    child_with("browsers.payment_cards", "browsers", BROWSER_PAYMENT_CARDS),
    def("capability_access", true, CAPABILITY_ACCESS),
    def("jump_lists", true, JUMP_LISTS),
    def("mount_points", true, MOUNT_POINTS),
    def("muicache", true, MUICACHE),
    def("office", false, &[]),
    child_with("office.recent", "office", OFFICE_RECENT),
    child_with("office.trusted", "office", OFFICE_TRUSTED),
    def("mru", false, &[]),
    child_with("mru.folder_access", "mru", FOLDER_ACCESS),
    child_with("mru.opened_saved", "mru", OPENED_SAVED),
    child_with("mru.recent", "mru", RECENT),
    child_with("mru.run_commands", "mru", RUN_COMMANDS),
    child_with("mru.searches", "mru", MRU_SEARCHES),
    child_with("mru.typed_paths", "mru", MRU_TYPED_PATHS),
    child_with("mru.typed_urls", "mru", MRU_TYPED_URLS),
    def("networking", true, NETWORKING),
    def("os_info", true, OS_INFO),
    def("device_installs", true, DEVICE_INSTALLS),
    def("powershell_history", true, POWERSHELL_HISTORY),
    def("prefetch", true, PREFETCH),
    def("rdp", true, RDP),
    def("recycle_bin", true, RECYCLE_BIN),
    def("scheduled_tasks", true, SCHEDULED_TASKS),
    def("shellbags", true, SHELLBAGS),
    def("shim_cache", true, SHIM_CACHE),
    def("shortcuts", true, SHORTCUTS),
    def("ssh", true, SSH),
    def("rdp_connections", true, RDP_CONNECTIONS),
    def("wifi_profiles", true, WIFI_PROFILES),
    def("wer_reports", true, WER_REPORTS),
    def("wmi_subscriptions", true, WMI_SUBSCRIPTIONS),
    def("credential_manager", true, CREDENTIAL_MANAGER),
    def("windows_vault", true, WINDOWS_VAULT),
    def("defender_log", true, DEFENDER_LOG),
    def("defender_quarantine", true, DEFENDER_QUARANTINE),
    def("defender_detections", true, DEFENDER_DETECTIONS),
    def("srum", false, &[]),
    child_with("srum.application_usage", "srum", SRUM_APPLICATION_USAGE),
    child_with("srum.energy_usage", "srum", SRUM_ENERGY_USAGE),
    child_with("srum.network_connections", "srum", SRUM_NETWORK_CONNECTIONS),
    child_with("srum.network_usage", "srum", SRUM_NETWORK_USAGE),
    child_with("srum.push_notifications", "srum", SRUM_PUSH_NOTIFICATIONS),
    def("startup_items", true, STARTUP_ITEMS),
    def("system_services", true, SERVICES),
    def("timezone", true, TIMEZONE),
    def("user_accounts", true, USER_ACCOUNTS),
    def("userassist", true, USERASSIST),
    def("usn_journal", true, USN_JOURNAL),
    def("timestomp", true, TIMESTOMP),
    def("logfile", true, LOGFILE),
    def("pca", true, PCA),
    def("known_dlls", true, KNOWN_DLLS),
    def("logon_banner", true, LOGON_BANNER),
    def("registry_deleted", true, REGISTRY_DELETED),
    def("network_shares", true, NETWORK_SHARES),
    def("event_logs", true, EVENT_LOGS),
    def("internet_history", true, INTERNET_HISTORY),
    def("windows_search", true, WINDOWS_SEARCH),
    def("zone_identifier", true, ZONE_IDENTIFIER),
    def("notifications", true, NOTIFICATIONS),
    // The applications Windows ships with: what their user wrote or opened.
    def("windows_apps", false, &[]),
    child_with("apps.sticky_notes", "windows_apps", APPS_STICKY_NOTES),
    child_with("apps.notepad", "windows_apps", APPS_NOTEPAD),
    child_with("apps.photos", "windows_apps", APPS_PHOTOS),
    child_with("apps.paint", "windows_apps", APPS_RECENT),
    child_with("apps.wordpad", "windows_apps", APPS_RECENT),
    child_with("apps.media_player", "windows_apps", APPS_RECENT),
    child_with("apps.regedit", "windows_apps", APPS_REGEDIT),
    def("bits_jobs", true, BITS_JOBS),
    def("windows_update", false, &[]),
    child_with(
        "windows_update.files",
        "windows_update",
        WINDOWS_UPDATE_FILES,
    ),
    child_with("windows_update.history", "windows_update", WINDOWS_UPDATE),
    def("timeline", true, TIMELINE),
    def("windows_mail", false, &[]),
    child_with("windows_mail.calendar", "windows_mail", MAIL_CALENDAR),
    child_with("windows_mail.calls", "windows_mail", MAIL_CALLS),
    child_with("windows_mail.contacts", "windows_mail", MAIL_CONTACTS),
    child_with("windows_mail.folders", "windows_mail", MAIL_FOLDERS),
    child_with("windows_mail.notes", "windows_mail", MAIL_NOTES),
    child_with("windows_mail.tasks", "windows_mail", MAIL_ITEMS),
    def("dvr", false, &[]),
    child_with(dvr::KIND, "dvr", DVR_EVENTS),
    def("qtox", false, &[]),
    child_with(qtox_log::KIND, "qtox", QTOX_LOG),
    def("thunderbird", false, &[]),
    child_with("thunderbird.calendar", "thunderbird", TB_EVENTS),
    child_with("thunderbird.tasks", "thunderbird", TB_TASKS),
    child_with("thunderbird.deleted", "thunderbird", TB_DELETED),
    child_with("thunderbird.index", "thunderbird", TB_INDEX),
    child_with("thunderbird.autocrypt", "thunderbird", TB_AUTOCRYPT),
    def("apple_mail", false, &[]),
    child_with("apple_mail.index", "apple_mail", APPLE_MAIL_INDEX),
    def("macos_system", false, &[]),
    child_with("macos.accounts", "macos_system", MACOS_ACCOUNTS),
    child_with(
        "macos.install_history",
        "macos_system",
        MACOS_INSTALL_HISTORY,
    ),
    child_with("macos.login_window", "macos_system", MACOS_LOGIN_WINDOW),
    child_with("macos.regional", "macos_system", MACOS_REGIONAL),
    child_with(
        "macos.software_update",
        "macos_system",
        MACOS_SOFTWARE_UPDATE,
    ),
    child_with("macos.setup", "macos_system", MACOS_SETUP),
    child_with("macos.logins", "macos_system", MACOS_LOGINS),
    child_with("macos.clock_changes", "macos_system", CLOCK_CHANGES),
    child_with("macos.time_machine", "macos_system", MACOS_TIME_MACHINE),
    child_with("macos.network_interfaces", "macos_system", MACOS_INTERFACES),
    def("macos_network", false, &[]),
    child_with("macos.wifi_networks", "macos_network", MACOS_WIFI),
    child_with("macos.bluetooth", "macos_network", MACOS_BLUETOOTH),
    child_with(
        "macos.network_services",
        "macos_network",
        MACOS_NETWORK_SERVICES,
    ),
    child_with("macos.dhcp_leases", "macos_network", MACOS_DHCP_LEASES),
    child_with("macos.network_usage", "macos_network", MACOS_NETWORK_USAGE),
    def("macos_activity", false, &[]),
    child_with("macos.quarantine", "macos_activity", MACOS_QUARANTINE),
    child_with("macos.shell_history", "macos_activity", MACOS_SHELL_HISTORY),
    child_with("macos.knowledgec", "macos_activity", MACOS_KNOWLEDGEC),
    child_with("macos.powerlog", "macos_activity", MACOS_POWERLOG),
    child_with("macos.dock", "macos_activity", MACOS_DOCK),
    child_with("macos.recent_items", "macos_activity", MACOS_RECENT_ITEMS),
    child_with("macos.finder", "macos_activity", MACOS_FINDER),
    child_with("macos.saved_state", "macos_activity", MACOS_SAVED_STATE),
    child_with("macos.vlc", "macos_activity", MACOS_VLC),
    child_with(
        "macos.spotlight_shortcuts",
        "macos_activity",
        MACOS_SPOTLIGHT_SHORTCUTS,
    ),
    child_with("macos.applications", "macos_system", MACOS_APPLICATIONS),
    child_with("macos.launch_items", "macos_system", MACOS_LAUNCH_ITEMS),
    child_with("macos.login_items", "macos_system", MACOS_LOGIN_ITEMS),
    child_with("macos.keychain", "macos_system", MACOS_KEYCHAIN),
    child_with("macos.tcc", "macos_system", MACOS_TCC),
    child_with("macos.os_version", "macos_system", MACOS_OS_VERSION),
    child_with("macos.ios_devices", "macos_system", MACOS_IOS_DEVICES),
    child_with("macos.ios_backups", "macos_system", MACOS_IOS_BACKUPS),
    child_with(
        "macos.package_receipts",
        "macos_system",
        MACOS_PACKAGE_RECEIPTS,
    ),
    def("macos_communication", false, &[]),
    child_with("macos.messages", "macos_communication", MACOS_MESSAGES),
    child_with("macos.notes", "macos_communication", MACOS_NOTES),
    child_with("macos.contacts", "macos_communication", MACOS_CONTACTS),
    child_with("macos.calendar", "macos_communication", MACOS_CALENDAR),
    child_with(
        "macos.call_history",
        "macos_communication",
        MACOS_CALL_HISTORY,
    ),
    child_with("macos.voicemail", "macos_communication", MACOS_VOICEMAIL),
    child_with("macos.reminders", "macos_communication", MACOS_REMINDERS),
    def("macos_photos", false, &[]),
    child_with("macos.photos", "macos_photos", MACOS_PHOTOS),
    child_with("macos.photos_albums", "macos_photos", MACOS_PHOTOS_ALBUMS),
    child_with("macos.photos_people", "macos_photos", MACOS_PHOTOS_PEOPLE),
    // The iOS catalogue: an iPhone's system, its own tree and treatment.
    def("ios_communication", false, &[]),
    child_with("ios.notes", "ios_communication", MACOS_NOTES),
    child_with("ios.contacts", "ios_communication", MACOS_CONTACTS),
    child_with("ios.calendar", "ios_communication", MACOS_CALENDAR),
    child_with("ios.call_history", "ios_communication", MACOS_CALL_HISTORY),
    child_with("ios.voicemail", "ios_communication", IOS_VOICEMAIL),
    child_with("ios.proton_mail", "ios_communication", ANDROID_PROTON_MAIL),
    child_with("ios.reminders", "ios_communication", MACOS_REMINDERS),
    def("ios_photos", false, &[]),
    child_with("ios.photos", "ios_photos", MACOS_PHOTOS),
    child_with("ios.photos_albums", "ios_photos", MACOS_PHOTOS_ALBUMS),
    child_with("ios.photos_people", "ios_photos", MACOS_PHOTOS_PEOPLE),
    child_with("ios.photo_vault", "ios_photos", IOS_PHOTO_VAULT),
    child_with("ios.keepsafe", "ios_photos", IOS_KEEPSAFE),
    def("ios_system", false, &[]),
    child_with("ios.unlocks", "ios_system", IOS_UNLOCKS),
    child_with("ios.lock_events", "ios_system", IOS_LOCK_EVENTS),
    child_with("ios.battery_levels", "ios_system", IOS_BATTERY_LEVELS),
    child_with("ios.charge_periods", "ios_system", IOS_CHARGE_PERIODS),
    child_with("ios.clock_changes", "ios_system", CLOCK_CHANGES),
    child_with("ios.knowledgec", "ios_system", MACOS_KNOWLEDGEC),
    child_with("ios.tcc", "ios_system", MACOS_TCC),
    child_with("ios.network_services", "ios_system", MACOS_NETWORK_SERVICES),
    child_with("ios.wifi_networks", "ios_system", MACOS_WIFI),
    child_with("ios.regional", "ios_system", MACOS_REGIONAL),
    child_with("ios.keychain", "ios_system", IOS_KEYCHAIN),
    child_with("ios.accounts", "ios_system", IOS_ACCOUNTS),
    child_with("ios.applications", "ios_system", IOS_APPLICATIONS),
    child_with("ios.installed_apps", "ios_system", IOS_INSTALLED_APPS),
    child_with("ios.data_usage", "ios_system", IOS_DATA_USAGE),
    child_with("ios.locations", "ios_system", IOS_LOCATIONS),
    child_with("ios.health", "ios_system", IOS_HEALTH),
    child_with("ios.bluetooth", "ios_system", IOS_BLUETOOTH),
    child_with("ios.app_usage", "ios_system", IOS_APP_USAGE),
    child_with("ios.alarms", "ios_system", IOS_ALARMS),
    child_with("ios.shortcuts", "ios_system", IOS_SHORTCUTS),
    child_with("ios.podcasts", "ios_system", IOS_PODCASTS),
    def("ios_files", false, &[]),
    child_with("ios.icloud_files", "ios_files", IOS_ICLOUD_FILES),
    child_with("ios.voice_memos", "ios_system", IOS_VOICE_MEMOS),
    child_with("ios.wallet", "ios_system", IOS_WALLET),
    child_with("ios.drafts", "ios_communication", IOS_DRAFTS),
    child_with("ios.interactions", "ios_communication", IOS_INTERACTIONS),
    child_with(
        "ios.interaction_contacts",
        "ios_communication",
        IOS_INTERACTION_CONTACTS,
    ),
    // The Linux catalogue: a Linux system and its users, its own tree and treatment.
    // The memory catalogue: a memory image (dump, minidump, LiME), its own tree and
    // treatment.
    def("memory_system", false, &[]),
    child_with("memory.system", "memory_system", MEMORY_SYSTEM),
    child_with("memory.processes", "memory_system", MEMORY_PROCESSES),
    child_with("memory.modules", "memory_system", MEMORY_MODULES),
    child_with("memory.environment", "memory_system", MEMORY_ENVIRONMENT),
    child_with("memory.threads", "memory_system", MEMORY_THREADS),
    child_with("memory.process_sids", "memory_system", MEMORY_PROCESS_SIDS),
    child_with("memory.handles", "memory_system", MEMORY_HANDLES),
    child_with("memory.network", "memory_system", MEMORY_NETWORK),
    child_with("memory.callbacks", "memory_system", MEMORY_CALLBACKS),
    child_with("memory.ssdt", "memory_system", MEMORY_SSDT),
    child_with("memory.regions", "memory_system", MEMORY_REGIONS),
    def("memory_strings", false, &[]),
    child_with("memory.urls", "memory_strings", MEMORY_URLS),
    child_with("memory.emails", "memory_strings", MEMORY_EMAILS),
    child_with("memory.ips", "memory_strings", MEMORY_IPS),
    child_with("memory.paths", "memory_strings", MEMORY_PATHS),
    child_with("memory.sids", "memory_strings", MEMORY_SIDS),
    child_with("memory.secrets", "memory_strings", MEMORY_SECRETS),
    child_with("memory.onions", "memory_strings", MEMORY_ONIONS),
    child_with("memory.mft", "memory_binaries", MEMORY_MFT),
    def("memory_media", false, &[]),
    child_with("memory.media", "memory_media", MEMORY_MEDIA),
    def("memory_binaries", false, &[]),
    child_with("memory.symbols", "memory_binaries", MEMORY_SYMBOLS),
    child_with("memory.executables", "memory_binaries", MEMORY_EXECUTABLES),
    def("linux_system", false, &[]),
    child_with("linux.system", "linux_system", LINUX_SYSTEM),
    child_with("linux.accounts", "linux_system", LINUX_ACCOUNTS),
    child_with("linux.packages", "linux_system", LINUX_PACKAGES),
    child_with("linux.package_log", "linux_system", LINUX_PACKAGE_LOG),
    child_with("linux.network", "linux_system", LINUX_NETWORK),
    child_with("linux.cron", "linux_system", LINUX_CRON),
    child_with("linux.crypttab", "linux_system", LINUX_CRYPTTAB),
    child_with("linux.ssh", "linux_activity", SSH),
    child_with("linux.startup", "linux_system", LINUX_STARTUP),
    child_with("linux.docker", "linux_system", LINUX_DOCKER),
    child_with("linux.docker_images", "linux_system", LINUX_DOCKER_IMAGES),
    child_with("linux.docker_logs", "linux_activity", LINUX_DOCKER_LOGS),
    child_with(
        "linux.network_history",
        "linux_system",
        LINUX_NETWORK_HISTORY,
    ),
    def("linux_activity", false, &[]),
    child_with("linux.logins", "linux_activity", LINUX_LOGINS),
    child_with("linux.auth", "linux_activity", LINUX_AUTH),
    child_with("linux.usb", "linux_activity", LINUX_USB),
    child_with("linux.shell_history", "linux_activity", LINUX_SHELL),
    child_with("linux.file_activity", "linux_activity", LINUX_FILE_ACTIVITY),
    child_with("linux.torrents", "linux_activity", LINUX_TORRENTS),
    child_with("linux.cleaners", "linux_system", LINUX_CLEANERS),
    def("linux_files", false, &[]),
    child_with("linux.recent_files", "linux_files", LINUX_RECENT),
    child_with("linux.trash", "linux_files", LINUX_TRASH),
    child_with("linux.thumbnails", "linux_files", LINUX_THUMBNAILS),
    // The Android catalogue: an Android phone's system, its own tree and treatment.
    def("android_system", false, &[]),
    child_with("android.packages", "android_system", ANDROID_PACKAGES),
    child_with("android.accounts", "android_system", ANDROID_ACCOUNTS),
    child_with("android.wifi_networks", "android_system", ANDROID_WIFI),
    child_with("android.bluetooth", "android_system", ANDROID_BLUETOOTH),
    child_with("android.users", "android_system", ANDROID_USERS),
    child_with("android.permissions", "android_system", ANDROID_PERMISSIONS),
    child_with(
        "android.battery_levels",
        "android_system",
        ANDROID_BATTERY_LEVELS,
    ),
    child_with(
        "android.charge_periods",
        "android_system",
        ANDROID_CHARGE_PERIODS,
    ),
    child_with(
        "android.clock_changes",
        "android_system",
        ANDROID_CLOCK_CHANGES,
    ),
    child_with(
        "android.extraction_secrets",
        "android_system",
        ANDROID_EXTRACTION_SECRETS,
    ),
    def("android_activity", false, &[]),
    child_with("android.app_usage", "android_activity", ANDROID_USAGE),
    child_with("android.app_events", "android_activity", ANDROID_APP_EVENTS),
    child_with(
        "android.system_events",
        "android_activity",
        ANDROID_SYSTEM_EVENTS,
    ),
    child_with(
        "android.location_segments",
        "android_activity",
        ANDROID_LOCATION,
    ),
    child_with(
        "android.location_points",
        "android_activity",
        ANDROID_LOCATION_POINTS,
    ),
    child_with(
        "android.network_measurements",
        "android_activity",
        ANDROID_NETWORK_MEASUREMENTS,
    ),
    def("android_google", false, &[]),
    child_with("android.play_apps", "android_google", ANDROID_PLAY_APPS),
    child_with("android.keep_notes", "android_google", ANDROID_KEEP),
    def("android_communication", false, &[]),
    child_with(
        "android.calendar",
        "android_communication",
        ANDROID_CALENDAR,
    ),
    child_with(
        "android.proton_mail",
        "android_communication",
        ANDROID_PROTON_MAIL,
    ),
    def("android_hidden", false, &[]),
    child_with(
        "android.gallery_vault",
        "android_hidden",
        ANDROID_GALLERY_VAULT,
    ),
    child_with(
        "android.calculator_vault",
        "android_hidden",
        ANDROID_CALCULATOR_VAULT,
    ),
    def("android_files", false, &[]),
    child_with("android.media_files", "android_files", ANDROID_MEDIA),
    child_with("android.downloads", "android_files", ANDROID_DOWNLOADS),
    def("macos_files", false, &[]),
    child_with("macos.fsevents", "macos_files", MACOS_FSEVENTS),
    child_with("macos.ds_store", "macos_files", MACOS_DS_STORE),
    child_with("macos.quicklook", "macos_files", MACOS_QUICKLOOK),
];

/// The artefacts that are a file system's own journal: a row for each change of
/// each file, by the hundred million (138 million FSEvents of 139 million
/// rows in one case), saying little but a path. Left out of the content index
/// and of the advanced search unless asked for.
pub const JOURNAL_KINDS: &[&str] = &["macos.fsevents"];

/// The artefact `id`, if the catalogue has it.
pub fn definition(id: &str) -> Option<&'static Def> {
    CATALOG.iter().find(|d| d.id == id)
}

/// The artefacts of Windows 10's Mail app database (`windows_mail.*`): read
/// by the **Mail** treatment (it already reads that database), shown under
/// "Mail" in the Artefacts tab, never offered by "Artefacts Windows...".
pub const MAIL_KINDS: &[&str] = &[
    "windows_mail.calendar",
    "windows_mail.calls",
    "windows_mail.contacts",
    "windows_mail.folders",
    "windows_mail.notes",
    "windows_mail.tasks",
];

/// Whether `id` is one of the Mail treatment's (see [`MAIL_KINDS`], and
/// `mail::calendar::KINDS` for Thunderbird's calendar).
pub fn is_mail_kind(id: &str) -> bool {
    id == "windows_mail"
        || id.starts_with("windows_mail.")
        || id == "thunderbird"
        || id.starts_with("thunderbird.")
        || id == "apple_mail"
        || id.starts_with("apple_mail.")
}

/// The Windows Mail artefacts of a Unistore database, every kind.
pub fn unistore_artifacts(db: &crate::ese::Database) -> Vec<NewArtifact> {
    let mut rows = unistore::read(db, &MAIL_KINDS.iter().copied().collect());
    mark_db_state(&mut rows, &ese_state(db));
    rows
}

/// What a row read from an ESE database says of the database (column
/// `db_state`, as `hive_state` for a hive): nothing when it was shut down
/// cleanly; else what the replay of its transaction logs did, or that none
/// could be replayed and it was read as the file has it.
pub(crate) fn ese_state(db: &crate::ese::Database) -> Option<String> {
    if db.clean() {
        return None;
    }
    Some(match db.replayed() {
        Some(r) => {
            let mut s = format!(
                "replayed from {} log(s): {} operation(s) applied",
                r.logs, r.applied
            );
            if !r.stale_pages.is_empty() {
                s.push_str(&format!(
                    ", {} page(s) left as on disk",
                    r.stale_pages.len()
                ));
            }
            if !r.complete {
                s.push_str(", logs incomplete");
            }
            s
        }
        None => "dirty, no usable transaction log: read as on disk".into(),
    })
}

pub(crate) fn mark_db_state(rows: &mut [NewArtifact], state: &Option<String>) {
    if let Some(s) = state {
        for r in rows {
            r.data.insert("db_state".into(), s.clone().into());
        }
    }
}

/// Whether `id` is one of the **Navigateurs web** treatment's (the `browsers`
/// group and its children): a treatment of its own, never offered by
/// "Artefacts Windows...", shown under its own node in the Artefacts tab.
pub fn is_browser_kind(id: &str) -> bool {
    id == "browsers" || id.starts_with("browsers.")
}

/// Whether `id` is one of the **Artefacts macOS** treatment's (the `macos_*`
/// groups and their `macos.*` children): a treatment of its own, shown under its
/// own node in the Artefacts tab.
pub fn is_macos_kind(id: &str) -> bool {
    id.starts_with("macos")
}

/// Whether `id` is one of the **Artefacts iOS** treatment's (the `ios_*` groups
/// and their `ios.*` children): a platform's catalogue of its own, shown under
/// its own node in the Artefacts tab.
pub fn is_ios_kind(id: &str) -> bool {
    id.starts_with("ios")
}

/// Whether `id` is one of the **Artefacts Android** treatment's (the `android_*`
/// groups and their `android.*` children).
pub fn is_android_kind(id: &str) -> bool {
    id.starts_with("android")
}

/// Whether `id` is one of the **Artefacts Linux** treatment's (the `linux_*`
/// groups and their `linux.*` children).
pub fn is_linux_kind(id: &str) -> bool {
    id.starts_with("linux")
}

/// The artefacts the **Messageries** treatment reads beside a messenger's store (qTox's log), shown under
/// that messenger, never offered by "Artefacts Windows...".
pub const MESSENGER_KINDS: &[&str] = &[qtox_log::KIND];

/// Whether `id` is one of the Messageries treatment's (see [`MESSENGER_KINDS`]).
pub fn is_messenger_kind(id: &str) -> bool {
    id == "qtox" || id.starts_with("qtox.")
}

/// Whether `id` is one of the **Enregistreur vidéo** treatment's (a recorder's log, `dvr.*`).
pub fn is_dvr_kind(id: &str) -> bool {
    id == "dvr" || id.starts_with("dvr.")
}

/// The kinds "Enregistreur vidéo" is asked for, expanded.
pub fn expand_dvr(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_dvr_kind)
}

/// Whether `id` is one of the **Artefacts mémoire** treatment's (the `memory_*`
/// groups and their `memory.*` children).
pub fn is_memory_kind(id: &str) -> bool {
    id.starts_with("memory")
}

/// The kinds "Artefacts Windows" is asked for, expanded: a group stands for
/// its children; only artefacts with a reader are kept, and neither Mail's
/// nor the browsers' nor another platform's (treatments of their own).
pub fn expand(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, |id| {
        !is_mail_kind(id)
            && !is_messenger_kind(id)
            && !is_dvr_kind(id)
            && !is_browser_kind(id)
            && !is_macos_kind(id)
            && !is_ios_kind(id)
            && !is_android_kind(id)
            && !is_linux_kind(id)
            && !is_memory_kind(id)
    })
}

/// The same for the browsers' treatment: only the `browsers` group.
pub fn expand_browsers(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_browser_kind)
}

/// The same for the macOS treatment.
pub fn expand_macos(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_macos_kind)
}

/// The same for the iOS treatment.
pub fn expand_ios(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_ios_kind)
}

/// The same for the Android treatment.
pub fn expand_android(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_android_kind)
}

/// The same for the memory treatment.
pub fn expand_memory(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_memory_kind)
}

/// The same for the Linux treatment.
pub fn expand_linux(ids: &[String]) -> Vec<&'static str> {
    expand_where(ids, is_linux_kind)
}

fn expand_where(ids: &[String], keep: fn(&str) -> bool) -> Vec<&'static str> {
    CATALOG
        .iter()
        .filter(|d| d.implemented && keep(d.id))
        .filter(|d| {
            ids.iter()
                .any(|i| i == d.id || Some(i.as_str()) == d.parent)
        })
        .map(|d| d.id)
        .collect()
}

/// A kind of file the readers know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Bits,
    Prefetch,
    JumpAutomatic,
    JumpCustom,
    Task,
    Timeline,
    Startup,
    RecycleI,
    RecycleInfo2,
    Shortcut,
    PowerShellHistory,
    SetupApi,
    Ssh,
    Rdp,
    WifiProfile,
    WerReport,
    WmiRepository,
    CredentialFile,
    VaultEntry,
    DefenderLog,
    DefenderQuarantine,
    DefenderDetection,
    Usn,
    Mft,
    LogFile,
    Pca,
    Zone,
    BrowserChromium,
    BrowserFirefox,
    BrowserSafari,
    BrowserOperaTouch,
    BrowserData(browsers::Data),
    Macos(macos::Kind),
    Ios(ios::Kind),
    Android(android::Kind),
    Linux(linux::Kind),
    Memory(memory::Kind),
    EventLog,
    Srum,
    Search,
    Cortana,
    Update,
    Notifications,
    StickyNotes,
    StickyNotesLegacy,
    NotepadTab,
    DvrLog,
    Photos,
    CortanaSearches,
    CortanaVoice,
    WebCache,
    InternetHistory,
    Hive(hives::HiveKind),
}

impl Role {
    /// The artefacts this kind of file feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Role::Prefetch => &["prefetch"],
            Role::JumpAutomatic | Role::JumpCustom => &["jump_lists"],
            Role::Task => &["scheduled_tasks"],
            Role::InternetHistory => &[
                "internet_history",
                "browsers.history",
                "browsers.http_cache",
            ],
            Role::Timeline => &["timeline"],
            Role::Startup => &["startup_items"],
            Role::RecycleI | Role::RecycleInfo2 => &["recycle_bin"],
            Role::Shortcut => &["shortcuts"],
            Role::PowerShellHistory => &["powershell_history"],
            Role::SetupApi => &["device_installs"],
            Role::Ssh => &["ssh"],
            Role::Rdp => &["rdp_connections"],
            Role::WifiProfile => &["wifi_profiles"],
            Role::WerReport => &["wer_reports"],
            Role::WmiRepository => &["wmi_subscriptions"],
            Role::CredentialFile => &["credential_manager"],
            Role::VaultEntry => &["windows_vault"],
            Role::DefenderLog => &["defender_log"],
            Role::DefenderQuarantine => &["defender_quarantine"],
            Role::DefenderDetection => &["defender_detections"],
            Role::Usn => &["usn_journal"],
            Role::Mft => &["timestomp"],
            Role::LogFile => &["logfile"],
            Role::Pca => &["pca"],
            Role::Macos(k) => k.kinds(),
            Role::Ios(k) => k.kinds(),
            Role::Android(k) => k.kinds(),
            Role::Linux(k) => k.kinds(),
            Role::Memory(k) => k.kinds(),
            Role::Zone => &["zone_identifier"],
            Role::BrowserChromium => &[
                "browsers.history",
                "browsers.downloads",
                "browsers.searches",
            ],
            Role::BrowserFirefox => &[
                "browsers.history",
                "browsers.downloads",
                "browsers.searches",
                "browsers.bookmarks",
            ],
            Role::BrowserSafari => &["browsers.history", "browsers.searches"],
            Role::BrowserOperaTouch => {
                &["browsers.history", "browsers.searches", "browsers.sessions"]
            }
            Role::BrowserData(browsers::Data::Downloads) => &["browsers.downloads"],
            Role::BrowserData(browsers::Data::Bookmarks) => &["browsers.bookmarks"],
            Role::BrowserData(browsers::Data::Cookies) => &["browsers.cookies"],
            Role::BrowserData(browsers::Data::Forms) => &[
                "browsers.forms",
                "browsers.addresses",
                "browsers.payment_cards",
            ],
            Role::BrowserData(browsers::Data::Logins) => &["browsers.logins"],
            Role::BrowserData(browsers::Data::Extensions) => &["browsers.extensions"],
            Role::BrowserData(browsers::Data::Sessions) => &["browsers.sessions"],
            Role::BrowserData(browsers::Data::Profile) => &["browsers.profile"],
            Role::BrowserData(browsers::Data::TopSites) => &["browsers.topsites"],
            Role::BrowserData(browsers::Data::LocalStorage) => &["browsers.local_storage"],
            Role::BrowserData(browsers::Data::IndexedDb) => &["browsers.indexeddb"],
            Role::BrowserData(browsers::Data::CacheStorage) => &["browsers.cache_storage"],
            Role::BrowserData(browsers::Data::HttpCache) => &["browsers.http_cache"],
            Role::BrowserData(browsers::Data::Sync) => {
                &["browsers.sync_devices", "browsers.sessions"]
            }
            Role::BrowserData(browsers::Data::Huawei) => &[
                "browsers.history",
                "browsers.searches",
                "browsers.bookmarks",
            ],
            Role::BrowserData(browsers::Data::Typed) => &["browsers.typed"],
            Role::BrowserData(browsers::Data::Favicons) => &["browsers.favicons"],
            Role::EventLog => &["event_logs"],
            Role::Srum => &[
                "srum.application_usage",
                "srum.energy_usage",
                "srum.network_connections",
                "srum.network_usage",
                "srum.push_notifications",
            ],
            Role::Search => &["windows_search"],
            Role::Cortana => &["cortana.apps"],
            Role::CortanaSearches => &["cortana.searches"],
            Role::CortanaVoice => &["cortana.voice"],
            Role::WebCache => &[
                "cortana.web",
                "browsers.history",
                "browsers.searches",
                "browsers.downloads",
                "browsers.cookies",
                "browsers.local_storage",
                "browsers.http_cache",
            ],
            Role::Notifications => &["notifications"],
            Role::StickyNotes | Role::StickyNotesLegacy => &["apps.sticky_notes"],
            Role::NotepadTab => &["apps.notepad"],
            Role::DvrLog => &[dvr::KIND],
            Role::Photos => &["apps.photos"],
            Role::Bits => &["bits_jobs"],
            Role::Update => &["windows_update.files", "windows_update.history"],
            Role::Hive(h) => h.kinds(),
        }
    }
}

/// SQL `LIKE` patterns (ASCII case-insensitive in SQLite) a file's path must
/// match one of to be worth [`classify`]ing: lets the case's file table
/// narrow 300 000 rows to a few hundred.
pub const PATH_PREFILTERS: &[&str] = &[
    "%/prefetch/%.pf",
    "%.automaticdestinations-ms",
    "%.customdestinations-ms",
    "%/system32/tasks/%",
    "%/windows/tasks/%.job",
    "%/index.dat",
    "%/activitiescache.db",
    "%/system32/config/%",
    "%/ntuser.dat",
    "%/usrclass.dat",
    "%/amcache.hve",
    "%/start menu/programs/startup/%",
    "%.lnk",
    "%/$extend/$usnjrnl/:$j",
    "/$mft",
    "/$logfile",
    "%/windows/appcompat/pca/pca%.txt",
    "%/:zone.identifier",
    "%/history",
    "%/places.sqlite",
    "%/profile.profile/places.db",
    "%/profile.profile/loginsperfield.db",
    "%/profile.profile/window-data/window-%",
    "%/profile.profile/window-data-backup/window-%",
    "%/profile.profile/tab-session-data/tab-%",
    "%/history.db",
    "%/opera_touch.sqlite",
    "%/browserstate.db",
    "%/safaritabs.db",
    "%/bookmarks.db",
    "%/downloads.plist",
    "%/topsites.plist",
    "%/cloudtabs.db",
    "%/bookmarks.plist",
    "%/lastsession.plist",
    "%/recentlyclosedtabs.plist",
    "%.binarycookies",
    "%/bookmarks",
    "%/cookies",
    "%/web data",
    "%/local storage/leveldb/current",
    "%/webappsstore.sqlite",
    "%/ls/data.sqlite",
    "%.indexeddb.leveldb/current",
    "%/storage/default/%/idb/%.sqlite",
    "%/storage/default/%/cache/caches.sqlite",
    "%/service worker/cachestorage/%_0",
    "%/cache_data/data_1",
    "%/cache/data_1",
    "%/cache_data/%_0",
    "%/cache/%_0",
    "%/cache2/entries/%",
    "%/sync data/leveldb/current",
    "%/mozilla_components_session_storage_gecko.json",
    "%/app_opera/session_db",
    "%/app_tabs/%/tab%",
    "%/localstorage/localstorage.sqlite3",
    "%/com.huawei.browser/databases/huawei_browser.db",
    "%/preferences",
    "%/secure preferences",
    "%/local state",
    "%/prefs.js",
    "%/top sites",
    "%/shortcuts",
    "%/favicons",
    "%/favicons.sqlite",
    "%/network action predictor",
    "%/login data",
    "%/extensions/%/manifest.json",
    "%/cookies.sqlite",
    "%/formhistory.sqlite",
    "%/logins.json",
    "%/extensions.json",
    "%/sessions/session_%",
    "%/sessions/tabs_%",
    "%/current session",
    "%/last session",
    "%/current tabs",
    "%/last tabs",
    "%.jsonlz4%",
    "%.baklz4",
    "%/com.apple.launchservices.quarantineeventsv2",
    "%/installhistory.plist",
    "%/.zsh_history",
    "%/.bash_history",
    "%/.sh_history",
    "%/.zsh_sessions/%.history",
    "%/.bash_sessions/%.history",
    "%/com.apple.airport.preferences.plist",
    "%/com.apple.wifi.known-networks.plist",
    "%/com.apple.bluetooth.plist",
    "%/com.apple.timemachine.plist",
    "%/com.apple.loginwindow%.plist",
    "%/networkinterfaces.plist",
    "%/var/db/dslocal/nodes/default/users/%.plist",
    "%/knowledgec.db",
    "%/com.apple.dock.plist",
    "%/com.apple.finder.plist",
    "%/com.apple.recentitems.plist",
    "%.sfl2",
    "%.sfl3",
    "%.app/contents/info.plist",
    "%/launchagents/%.plist",
    "%/launchdaemons/%.plist",
    "%/library/messages/chat.db",
    "%/notestore.sqlite",
    "%/containers/shared/appgroup/%/protonmail.sqlite",
    "%/library/ppv.ecd",
    "%/documents/rdb/%.log",
    // Language, region, time zone, keyboard, clock, updates, first setup, logins (macOS)
    // and the same settings of an iPhone.
    "%/.globalpreferences.plist",
    "%/.globalpreferences.%.plist",
    "%/com.apple.international.plist",
    "%/com.apple.preferences.datetime.plist",
    "%/com.apple.hitoolbox.plist",
    "%/com.apple.menuextra.clock.plist",
    "%/com.apple.timezone.auto.plist",
    "%/com.apple.softwareupdate.plist",
    "%/com.apple.setupassistant.plist",
    "%/var/run/utmpx",
    "%/var/log/utmpx",
    "%/users/deleted users/%.dmg",
    // An iPhone's own databases.
    "%/library/accounts/accounts3.sqlite",
    "%/library/frontboard/applicationstate.db",
    "%/_backup/info.plist",
    "%/_backup/manifest.plist",
    "%/containers/bundle/application/%/itunesmetadata.plist",
    "%/containers/bundle/application/%/%.app/info.plist",
    "%/.com.apple.mobile_container_manager.metadata.plist",
    "%/var/wireless/%/datausage.sqlite",
    "%/coreduet/people/interactionc.db",
    "%/biome/streams/%/device.%/local/%",
    "%/biome/streams/%/_dkevent.device.%/local/%",
    "%/db/diagnostics/timesync/%.timesync",
    "%/library/health/healthdb_secure.sqlite",
    "%/com.apple.mobilebluetooth.ledevices.%.db",
    "%/com.apple.mobilebluetooth.devices.plist",
    "%/documents/mtlibrary.sqlite",
    "%/com.apple.mobiletimerd.plist",
    "%/application/%/documents/time_in_app_%.db",
    "%/library/shortcuts/shortcuts.sqlite",
    "%/clouddocs/session/db/client.db",
    "%/cloudrecordings.db",
    "%/recordings/recordings.db",
    "%/library/sms/drafts/%/composition.plist",
    "%/library/passes/cards/%/pass.json",
    "%/personalizationportrait/ppsqldatabase.db",
    "%/maps/mapssync_0.0.1",
    "%/group.com.apple.weather.plist",
    "%/containers/data/application/%/documents/database.db",
    "%/containers/data/application/%/documents/ur_message.db",
    "%/_backup/keychain-backup (decrypted).json",
    "%/extra/keychaindump/backup_keychain_v2.plist",
    "%/extra/secrets/secrets.json",
    "%/databases/networkdiagnostic_database_secure",
    "%_keychain.plist",
    // A Linux system's (the Linux catalogue).
    "%/etc/os-release",
    "%/usr/lib/os-release",
    "%/etc/lsb-release",
    "%/etc/hostname",
    "%/etc/machine-id",
    "%/var/lib/dbus/machine-id",
    "%/etc/timezone",
    "%/etc/passwd",
    "%/var/lib/dpkg/status",
    "%/var/lib/rpm/packages",
    "%/var/lib/rpm/rpmdb.sqlite",
    "%/usr/lib/sysimage/rpm/packages",
    "%/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "%/var/log/dpkg.log%",
    "%/var/log/dnf.rpm.log%",
    "%/var/log/yum.log%",
    "%/var/lib/dnf/history.sqlite",
    "%/var/log/apt/history.log%",
    "%/etc/networkmanager/system-connections/%",
    "%/etc/wpa_supplicant/%.conf",
    "%/wpa_supplicant.conf",
    "%/var/lib/iwd/%",
    "%/etc/crontab",
    "%/etc/crypttab",
    "%/etc/cron.d/%",
    "%/var/spool/cron/%",
    "%/var/log/wtmp%",
    "%/var/log/btmp%",
    "%/var/log/lastlog",
    "%/var/log/auth.log%",
    "%/var/log/secure%",
    "%/var/log/kern.log%",
    "%/log/journal/%",
    "%/.fish_history",
    "%/fish_history",
    "%/recentdocuments/%.desktop",
    "%/transmission%/resume/%.resume",
    "%/transmission%/torrents/%.torrent",
    "%/zeitgeist/activity.sqlite",
    "%/kactivitymanagerd/resources/database",
    "%/bleachbit/bleachbit.ini",
    "%/var/lib/networkmanager/%",
    "%/var/lib/dhcp/%.leases",
    "%/var/lib/dhclient/%.leases",
    "%/autostart/%.desktop",
    "%/.cache/thumbnails/%.png",
    "%/.thumbnails/%.png",
    "%/var/lib/snapd/state.json",
    "%/containers/%/config.v2.json",
    "%/containers/%-json.log%",
    "%/imagedb/content/sha256/%",
    "%/etc/systemd/system/%.service",
    "%/etc/systemd/system/%.timer",
    "%/etc/systemd/system/%.wants/%",
    "%/etc/systemd/system/%.requires/%",
    "%/.config/systemd/user/%.service",
    "%/.config/systemd/user/%.timer",
    "%/.config/systemd/user/%.wants/%",
    "%/etc/rc.local",
    "%/etc/ssh/ssh_known_hosts",
    "%/recently-used.xbel%",
    "%.trashinfo",
    // A memory image's files (the memory catalogue).
    "%/physical memory.bin",
    "%/physical memory (written part).bin",
    "%/memory/0x%.bin",
    "%/dump header.txt",
    "%/dump information.txt",
    "%/modules.txt",
    "%/unloaded modules.txt",
    "%/threads.txt",
    "%/handles.txt",
    "%/memory regions.txt",
    // An Android phone's (the Android catalogue).
    // The data partition opened as a volume has it at `/system/`.
    "%/system/packages.xml",
    "%/misc/wifi/wificonfigstore.xml",
    // Android 11 and later.
    "%/misc/apexdata/com.android.wifi/wificonfigstore.xml",
    "%/misc/bluedroid/bt_config.conf",
    "%/system_ce/%/accounts_ce.db",
    "%/com.android.providers.calendar/databases/calendar.db",
    "%/com.android.providers.downloads/databases/downloads.db",
    // `com.android.providers.media`, `com.google.android.providers.media.module`.
    "%providers.media%/databases/external.db",
    "%/system/users/%.xml",
    "%/runtime-permissions.xml",
    "%/system/dropbox/%@%",
    "%/com.android.vending/databases/localappstate.db",
    "%/com.google.android.keep/databases/keep.db",
    "%/ch.protonmail.android/databases/db-mail",
    "%/.galleryvault_donotdelete_%/backup/gv_db.dat",
    "%/com.calculator.lock.hide.photo.video/databases/note_contact.db",
    "%/usagestats/%/daily/%",
    "%/usagestats/%/weekly/%",
    "%/usagestats/%/monthly/%",
    "%/usagestats/%/yearly/%",
    // Android 11 and later: the user's folder is above `usagestats`.
    "%/usagestats/daily/%",
    "%/usagestats/weekly/%",
    "%/usagestats/monthly/%",
    "%/usagestats/yearly/%",
    "%/com.google.android.gms/databases/odlh-storage.db",
    "%/system/battery-history/%",
    "%/system/batterystats%.bin",
    "%/log/batterystats/newbatterystats%",
    "%/com.sec.android.sdhms/databases/sec_batterystats_history",
    "%/com.google.android.apps.turbo/databases/turbo.db",
    "%/com.android.settings/databases/battery-usage-db-v%",
    "%/log/dubai/dubai.db",
    "%/charge_monitor/chargereport-%",
    "%/com.huawei.systemmanager/files/smart_charge/%power.db",
    "%/com.huawei.systemmanager/databases/smartpowerprovider.db",
    // An iPhone's (the iOS catalogue).
    "%/library/addressbook/addressbook.sqlitedb",
    "%/library/calendar/calendar.sqlitedb",
    "%/library/tcc/tcc.db",
    "%/media/photodata/photos.sqlite",
    "%/addressbook-v22.abcddb",
    "%/library/calendars/calendar cache",
    "%/library/calendars/calendar.sqlitedb",
    "%/callhistory.storedata",
    "%/library/voicemail/voicemail.db",
    "%/facetimemessagestore-local.sqlitedb",
    "%/com.apple.tcc/tcc.db",
    "%/coreservices/systemversion.plist",
    "%/var/db/previoussystemversion.plist",
    "%/networkd/netusage.sqlite",
    "%/networkd/db/netusage.sqlite",
    "%/com.apple.quicklook.thumbnailcache/index.sqlite",
    "%.savedstate/windows.plist",
    "%/org.videolan.vlc.plist",
    "%.photoslibrary/database/photos.db",
    "%.photoslibrary/database/photos.sqlite",
    "%/container_v1/stores/data-%.sqlite",
    "%/com.apple.ipod.plist",
    "%/mobilesync/backup/%/info.plist",
    "%/var/db/receipts/%.plist",
    "%.sfl",
    "%/com.apple.spotlight.shortcuts.v3",
    "%/backgrounditems.btm",
    "%/keychains/%.keychain-db",
    "%/keychains/%.keychain",
    "%/.fseventsd/%",
    "%/.ds_store",
    "%/systemconfiguration/preferences.plist%",
    "%/dhcpclient/leases/%",
    "%/powerlog/%.plsql",
    "%/powerlog/%.plsql.gz",
    "%/psreadline/%_history.txt",
    "%/windows/inf/setupapi.dev%.log",
    "%/.ssh/%",
    "%/programdata/ssh/%",
    "%.rdp",
    "%/wlansvc/profiles/interfaces/%.xml",
    "%/wer/%.wer",
    "%/wbem/repository/index.btr",
    "%/microsoft/credentials/%",
    "%/microsoft/vault/%.vcrd",
    "%/windows defender/%/mplog-%.log",
    "%/windows defender/quarantine/entries/%",
    "%/windows defender/scans/history/service/detectionhistory/%",
    "%/$recycle.bin/%/$i%",
    "%/recycler/%/info2",
    "%/recycled/info2",
    "%/winevt/logs/%.evtx",
    "%/system32/sru/srudb.dat",
    "%/search/data/applications/windows/windows.%",
    "%/devicesearchcache/appcache%.txt",
    "%/notifications/wpndatabase.db",
    "%/microsoft.microsoftstickynotes_%/localstate/plum.sqlite",
    "%/sticky notes/stickynotes.snt",
    "%/_dhfs/reserved area %",
    "%/microsoft.windowsnotepad_%/localstate/tabstate/%.bin",
    "%/microsoft.windows.photos_%/localstate/mediadb.v1.sqlite",
    "%/microsoft.windows.photos_%/localstate/shared.sqlite",
    "%/indexed db/indexeddb.edb",
    "%/localrecorder/%.wav",
    "%/webcache/webcachev01.dat",
    "%/softwaredistribution/datastore/datastore.edb",
    "%/microsoft/network/downloader/qmgr.db",
];

/// Whether a (lower-case) path is in the package of the Windows search box:
/// Cortana's, or the Search app that replaced it.
fn is_search_package(lower: &str) -> bool {
    lower.contains("/microsoft.windows.cortana_") || lower.contains("/microsoft.windows.search_")
}

/// What a file is for the readers, from its path in its volume.
pub fn classify(path: &str) -> Option<Role> {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    if lower.contains("/prefetch/") && name.ends_with(".pf") {
        Some(Role::Prefetch)
    } else if name.ends_with(".automaticdestinations-ms") {
        Some(Role::JumpAutomatic)
    } else if name.ends_with(".customdestinations-ms") {
        Some(Role::JumpCustom)
    } else if (lower.contains("/windows/system32/tasks/") && !name.contains('.'))
        || (lower.contains("/windows/tasks/") && name.ends_with(".job"))
    {
        Some(Role::Task)
    } else if name == "activitiescache.db" && lower.contains("/connecteddevicesplatform/") {
        Some(Role::Timeline)
    } else if lower.contains("/start menu/programs/startup/") && name != "desktop.ini" {
        Some(Role::Startup)
    } else if name.starts_with("$i") && lower.contains("/$recycle.bin/") {
        Some(Role::RecycleI)
    } else if name == "info2" && (lower.contains("/recycler/") || lower.contains("/recycled/")) {
        Some(Role::RecycleInfo2)
    } else if name.ends_with(".lnk") && shortcuts::location(&lower).is_some() {
        Some(Role::Shortcut)
    } else if name.ends_with("_history.txt") && lower.contains("/psreadline/") {
        Some(Role::PowerShellHistory)
    } else if name.starts_with("setupapi.dev")
        && name.ends_with(".log")
        && lower.contains("/windows/inf/")
    {
        Some(Role::SetupApi)
    } else if lower.ends_with("/$extend/$usnjrnl/:$j") {
        Some(Role::Usn)
    } else if lower.contains("/windows/appcompat/pca/")
        && matches!(
            name,
            "pcaapplaunchdic.txt"
                | "pcageneraldb0.txt"
                | "pcageneraldb1.txt"
                | "pcawallpaperapp.txt"
        )
    {
        Some(Role::Pca)
    } else if lower == "/$mft" {
        Some(Role::Mft)
    } else if lower == "/$logfile" {
        Some(Role::LogFile)
    } else if lower.ends_with(zone::SUFFIX) {
        Some(Role::Zone)
    } else if name == "history" && browsers::identify(path, browsers::Engine::Chromium).is_some() {
        Some(Role::BrowserChromium)
    } else if (name == "places.sqlite"
        || (name == "places.db" && lower.contains("/profile.profile/")))
        && browsers::identify(path, browsers::Engine::Firefox).is_some()
    {
        Some(Role::BrowserFirefox)
    } else if name == "opera_touch.sqlite" {
        Some(Role::BrowserOperaTouch)
    } else if name == "history.db" && browsers::identify(path, browsers::Engine::Safari).is_some() {
        Some(Role::BrowserSafari)
    } else if let Some((what, ..)) = browsers::identify_data(path) {
        Some(Role::BrowserData(what))
    } else if let Some(kind) = ios::identify(path) {
        // An iPhone's file first: the macOS rules would take its name.
        Some(Role::Ios(kind))
    } else if let Some(kind) = android::identify(path) {
        Some(Role::Android(kind))
    } else if let Some(kind) = memory::identify(path) {
        Some(Role::Memory(kind))
    } else if let Some(kind) = linux::identify(path) {
        // Before macOS's: the shell histories have the same names.
        Some(Role::Linux(kind))
    } else if let Some(kind) = macos::identify(path) {
        Some(Role::Macos(kind))
    } else if lower.contains("/.ssh/") || lower.contains("/programdata/ssh/") {
        Some(Role::Ssh)
    } else if name.ends_with(".rdp") {
        Some(Role::Rdp)
    } else if wlan::is_profile(&lower) {
        Some(Role::WifiProfile)
    } else if vault::is_entry(&lower) {
        Some(Role::VaultEntry)
    } else if credentials::is_file(&lower) {
        Some(Role::CredentialFile)
    } else if wmi::is_index(&lower) {
        Some(Role::WmiRepository)
    } else if wer::is_report(&lower) {
        Some(Role::WerReport)
    } else if defender::is_log(&lower) {
        Some(Role::DefenderLog)
    } else if defender::is_quarantine_entry(&lower) {
        Some(Role::DefenderQuarantine)
    } else if defender::is_detection(&lower) {
        Some(Role::DefenderDetection)
    } else if (name.ends_with(".evtx") && lower.contains("/winevt/logs/"))
        || (name.ends_with(".evt") && lower.contains("/system32/config/"))
    {
        Some(Role::EventLog)
    } else if name == "index.dat"
        // The top-level-domain cache of IE 8 (`ietld:` records): not activity.
        && !lower.contains("/ietldcache/")
        && (lower.contains("/documents and settings/")
            || lower.contains("/users/")
            || lower.contains("/systemprofile/"))
    {
        Some(Role::InternetHistory)
    } else if name == "srudb.dat" && lower.contains("/system32/sru/") {
        Some(Role::Srum)
    } else if (name == "windows.edb" || name == "windows.db")
        && lower.contains("/search/data/applications/windows/")
    {
        Some(Role::Search)
    } else if name.starts_with("appcache")
        && name.ends_with(".txt")
        && lower.contains("/localstate/devicesearchcache/")
    {
        Some(Role::Cortana)
    } else if name == "webcachev01.dat" && lower.contains("/microsoft/windows/webcache/") {
        Some(Role::WebCache)
    } else if name == "indexeddb.edb" && is_search_package(&lower) {
        Some(Role::CortanaSearches)
    } else if name.ends_with(".wav")
        && lower.contains("/localstate/localrecorder/")
        && is_search_package(&lower)
    {
        Some(Role::CortanaVoice)
    } else if name == "wpndatabase.db" && lower.contains("/notifications/") {
        Some(Role::Notifications)
    } else if windows_apps::is_sticky_notes(&lower) {
        Some(Role::StickyNotes)
    } else if windows_apps::is_sticky_notes_legacy(&lower) {
        Some(Role::StickyNotesLegacy)
    } else if windows_apps::is_notepad_tab(&lower) {
        Some(Role::NotepadTab)
    } else if dvr::is_reserved_area(&lower) {
        Some(Role::DvrLog)
    } else if windows_apps::is_photos(&lower) {
        Some(Role::Photos)
    } else if name == "datastore.edb" && lower.contains("/softwaredistribution/datastore/") {
        Some(Role::Update)
    } else if name == "qmgr.db" && lower.contains("/microsoft/network/downloader/") {
        Some(Role::Bits)
    } else {
        hives::classify(&lower).map(Role::Hive)
    }
}

/// The user a profile path belongs to: `/Users/<name>/...` (Windows, macOS),
/// `/home/<name>/...` (Linux).
pub fn user_of(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let mut parts = norm.split('/').filter(|p| !p.is_empty());
    let mut prev_users = false;
    for p in parts.by_ref() {
        if prev_users {
            return Some(p.to_string());
        }
        prev_users = p.eq_ignore_ascii_case("Users")
            || p.eq_ignore_ascii_case("Documents and Settings")
            || p == "home";
    }
    None
}

/// The SQLite database a reader is given, read with its journal (`<file>-wal`
/// beside it).
pub(crate) fn open_sqlite(input: &Input) -> Result<crate::sqlite::Database, String> {
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let wal = (input.sibling)(&format!("{file}-wal"));
    crate::sqlite::Database::open(input.source.clone(), wal).map_err(|e| e.to_string())
}

/// The whole file, decompressed when it is gzip (`1f 8b`), at most `max` bytes
/// either way; `None` when it is bigger or unreadable.
fn whole_file(input: &Input, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let len = input.source.len();
    if len > max {
        return None;
    }
    let raw = input.source.read_range(0..len).ok()?;
    if !raw.starts_with(&[0x1f, 0x8b]) {
        return Some(raw);
    }
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(raw.as_slice())
        .take(max)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

/// A row of the `kind` artefact, its fields to fill ([`put`]).
fn row(kind: &str) -> NewArtifact {
    NewArtifact {
        kind: kind.into(),
        ..Default::default()
    }
}

/// `text`, cut at `max` characters and saying so.
fn held(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}… ({} characters)", &text[..at], text.chars().count()),
        None => text.to_string(),
    }
}

/// A 16-byte GUID as Windows lays it out (the first three fields little-endian),
/// lower case.
fn guid(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// `value` in the column `key`, when there is one and it is not empty.
fn put(row: &mut NewArtifact, key: &str, value: Option<String>) {
    if let Some(v) = value.filter(|v| !v.is_empty()) {
        row.data.insert(key.into(), v.into());
    }
}

/// A number in the column `key`, when there is one.
fn put_number(row: &mut NewArtifact, key: &str, value: Option<i64>) {
    if let Some(v) = value {
        row.data.insert(key.into(), v.into());
    }
}

/// What a reader is given.
pub struct Input<'a> {
    /// The file's path in its volume.
    pub path: &'a str,
    pub source: Arc<dyn DataSource>,
    /// A file beside it (`<name>-wal`), by name, or anywhere in the volume, by its path (from
    /// `/`). A path that ends with `/`: the names of what that folder holds, a line each.
    pub sibling: &'a dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
}

/// Reads one file into rows, for the `wanted` kinds only (a file can feed
/// several artefacts: the user may have asked for some). Origin fields are
/// left for the caller, who knows the file's row.
pub fn read(
    role: Role,
    input: &Input,
    wanted: &HashSet<&str>,
    events: &EventFilter,
) -> Result<Vec<NewArtifact>, String> {
    let mut all = Vec::new();
    let rest = read_parts(role, input, wanted, events, &mut |rows| all.extend(rows))?;
    all.extend(rest);
    Ok(all)
}

/// [`read`], for a file whose rows may be many (an event log): some are
/// handed on through `part` as they're read, the rest returned.
pub fn read_parts(
    role: Role,
    input: &Input,
    wanted: &HashSet<&str>,
    events: &EventFilter,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    if !role.kinds().iter().any(|k| wanted.contains(k)) {
        return Ok(Vec::new());
    }
    // An Android phone's rows belong to its user by number (0, a work
    // profile's 10...), never to a home folder above the extraction.
    let user = match role {
        Role::Android(_) => android::user_of(input.path),
        Role::Linux(_) => linux::user_of(input.path),
        Role::Memory(_) => None,
        _ => user_of(input.path),
    };
    // A browser of iOS, its app container named by a UUID: its name from the
    // container's metadata, for the rows the generic readers name after the
    // engine (`Chromium`, `Firefox`, `WebKit (applications)`).
    let ios_browser = match role {
        Role::BrowserChromium
        | Role::BrowserFirefox
        | Role::BrowserSafari
        | Role::BrowserData(_) => browsers::safari::ios_app_browser(input),
        _ => None,
    };
    let with_user = |mut rows: Vec<NewArtifact>| {
        // A file can feed several artefacts: a run replaces the ones asked for only, it would add the
        // others again each time.
        rows.retain(|r| wanted.contains(r.kind.as_str()));
        for r in &mut rows {
            // A file of several users' (an extraction's secrets) says whose each row is.
            r.user = r.user.take().or_else(|| user.clone());
            if let Some(b) = ios_browser {
                if r.kind.starts_with("browsers.") {
                    r.data.insert("web_browser".into(), b.into());
                    // The container's UUID is no profile of the browser.
                    let uuid = r
                        .data
                        .get("profile")
                        .and_then(|v| v.as_str())
                        .is_some_and(|p| {
                            p.len() == 36 && p.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
                        });
                    if uuid {
                        r.data.insert("profile".into(), "Default".into());
                    }
                }
            }
        }
        rows
    };
    let rows = match role {
        Role::Prefetch => prefetch_rows(input)?,
        Role::JumpAutomatic => jumplist::automatic(input)?,
        Role::JumpCustom => jumplist::custom(input)?,
        Role::Task => tasks::read(input)?,
        Role::InternetHistory => {
            // The Windows artefact's rows, and the same as "Navigateurs web"'s.
            let mut rows = msie::read(input)?;
            let browser = msie::browser_rows(&rows);
            rows.extend(browser);
            rows
        }
        Role::Timeline => timeline::read(input)?,
        Role::Startup => startup::read(input)?,
        Role::RecycleI => recycle::read_i(input)?,
        Role::RecycleInfo2 => recycle::read_info2(input)?,
        Role::Shortcut => shortcuts::read(input)?,
        Role::PowerShellHistory => powershell::read(input)?,
        Role::SetupApi => setupapi::read(input)?,
        Role::Ssh => ssh::read(input)?,
        Role::Rdp => rdp::read(input)?,
        Role::WifiProfile => wlan::read(input)?,
        Role::WerReport => wer::read(input)?,
        Role::WmiRepository => wmi::read(input)?,
        Role::CredentialFile => credentials::read(input)?,
        Role::VaultEntry => vault::read(input)?,
        Role::DefenderLog => return defender::read(input, part),
        Role::DefenderQuarantine => defender::quarantine(input)?,
        Role::DefenderDetection => defender::detection(input)?,
        Role::Usn => return usn::read(input, part),
        Role::Mft => return mft::read(input, part),
        Role::LogFile => return logfile::read(input, part),
        Role::Pca => pca::read(input)?,
        Role::Zone => zone::read(input)?,
        Role::BrowserChromium => {
            return browsers::chromium(input, wanted, &mut |rows| part(with_user(rows)))
                .map(with_user)
        }
        Role::BrowserSafari => {
            return browsers::safari_history(input, wanted, &mut |rows| part(with_user(rows)))
                .map(with_user)
        }
        Role::BrowserOperaTouch => {
            return browsers::opera_touch(input, wanted, &mut |rows| part(with_user(rows)))
                .map(with_user)
        }
        Role::BrowserData(_) => browsers::data(input)?,
        Role::Macos(kind) => macos::read(kind, input)?,
        Role::Ios(kind) => ios::read_parts(kind, input, &mut |rows| part(with_user(rows)))?,
        Role::Android(kind) => android::read_parts(kind, input, &mut |rows| part(with_user(rows)))?,
        Role::Linux(kind) => linux::read_parts(kind, input, wanted)?,
        Role::Memory(kind) => {
            memory::read_parts(kind, input, wanted, &|| false, &mut |_| {}, &mut |_| {})?
        }
        Role::BrowserFirefox => {
            return browsers::firefox(input, wanted, &mut |rows| part(with_user(rows)))
                .map(with_user)
        }
        Role::EventLog => eventlog::read(input, events, &mut |rows| part(with_user(rows)))?,
        Role::Srum => srum::read(input, wanted)?,
        Role::Cortana => cortana::read(input)?,
        Role::Notifications => notifications::read(input)?,
        Role::StickyNotes => windows_apps::sticky_notes(input)?,
        Role::StickyNotesLegacy => windows_apps::sticky_notes_legacy(input)?,
        Role::NotepadTab => windows_apps::notepad(input)?,
        Role::DvrLog => dvr::read(input)?,
        Role::Photos => windows_apps::photos(input)?,
        Role::CortanaSearches => cortana::searches(input)?,
        Role::CortanaVoice => cortana::voice(input)?,
        Role::WebCache => {
            let mut rows = if wanted.contains("cortana.web") {
                cortana::web(input)?
            } else {
                Vec::new()
            };
            let browser = [
                "browsers.history",
                "browsers.searches",
                "browsers.downloads",
                "browsers.cookies",
                "browsers.local_storage",
                "browsers.http_cache",
            ];
            if browser.iter().any(|k| wanted.contains(k)) {
                rows.extend(browsers::webcache(input, wanted, &mut |rows| {
                    part(with_user(rows))
                })?);
            }
            rows
        }
        Role::Update => windows_update::read(input, wanted)?,
        Role::Bits => bits::read(input)?,
        Role::Search => windows_search::read(input, &mut |rows| part(with_user(rows)))?,
        Role::Hive(h) => hives::read(h, input, wanted)?,
    };
    Ok(with_user(rows))
}

fn prefetch_rows(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let raw = input
        .source
        .read_range(0..input.source.len().min(32 << 20))
        .map_err(|e| e.to_string())?;
    let Some(p) = crate::viewer::prefetch::read(&raw) else {
        // Zero-filled or damaged in the evidence itself: nothing to say.
        return Ok(Vec::new());
    };
    let mut row = NewArtifact {
        kind: "prefetch".into(),
        occurred: p.last_runs.first().cloned(),
        title: Some(p.executable.clone()),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("executable".into(), p.executable.clone().into());
    if let Some(path) = p.executable_path() {
        d.insert("path".into(), path.into());
    }
    d.insert("run_count".into(), p.run_count.into());
    if let Some(t) = p.last_runs.first() {
        d.insert("last_run".into(), t.clone().into());
    }
    if p.last_runs.len() > 1 {
        d.insert("previous_runs".into(), p.last_runs[1..].to_vec().into());
    }
    d.insert("hash".into(), format!("{:08X}", p.hash).into());
    d.insert("version".into(), format!("{} ({})", p.version, p.os).into());
    d.insert(
        "volumes".into(),
        p.volumes
            .iter()
            .map(|v| {
                format!(
                    "{} ({})",
                    v.path,
                    crate::viewer::prefetch::serial_text(v.serial)
                )
            })
            .collect::<Vec<_>>()
            .into(),
    );
    d.insert("files_loaded".into(), p.files.len().into());
    d.insert("loaded_files".into(), p.files.into());
    Ok(vec![row])
}

#[cfg(test)]
mod tests;
