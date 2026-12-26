//! What each date of the case is on the Timeline: the category it counts in,
//! or why it is not an event. Every date column of the artefact catalogue is
//! in one of the lists below: a test fails for a new one that is not.

use crate::artifacts::{self, ColKind};

/// Goes up with the lists below: an index built with others is out of date.
pub const VERSION: i64 = 8;

/// The one category an event counts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    /// Files and what the file systems' journals say of them.
    Files,
    /// The machine: starts, sessions, networks, settings, security.
    System,
    Mail,
    Messaging,
    /// Calls, voicemail, calendars, reminders.
    Calls,
    Web,
    /// Programs run and what they keep.
    Apps,
    Usb,
    Location,
    Other,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::Files,
        Category::System,
        Category::Mail,
        Category::Messaging,
        Category::Calls,
        Category::Web,
        Category::Apps,
        Category::Usb,
        Category::Location,
        Category::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Files => "files",
            Category::System => "system",
            Category::Mail => "mail",
            Category::Messaging => "messaging",
            Category::Calls => "calls",
            Category::Web => "web",
            Category::Apps => "apps",
            Category::Usb => "usb",
            Category::Location => "location",
            Category::Other => "other",
        }
    }
}

/// Why a date column gives no event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Excluded {
    /// To come or valid until: nothing happened then.
    Due,
    /// Names an occurrence of a repeated appointment.
    Repeat,
    /// The bounds of a time that has its own column.
    Bound,
    /// A file's dates written down by an artefact: the file has its own.
    Copied,
    /// Done elsewhere: compiled, published, changed on a server.
    Elsewhere,
    /// A measure taken all day long: nothing happened then.
    Reading,
}

/// The kinds and their columns, by category.
const EVENTS: &[(Category, &[(&str, &str)])] = &[
    (
        Category::Files,
        &[
            ("recycle_bin", "deleted"),
            ("usn_journal", "timestamp"),
            ("timestomp", "si_mft_changed"),
            ("logfile", "timestamp"),
            (
                "memory.mft",
                "si_created si_modified si_accessed fn_created",
            ),
            ("linux.trash", "deleted_local"),
            ("linux.file_activity", "time"),
        ],
    ),
    (
        Category::System,
        &[
            ("os_info", "install_date last_shutdown"),
            (
                "user_accounts",
                "last_login password_set last_failed_login profile_loaded",
            ),
            ("autorun", "disabled_on"),
            ("default_browser", "last_changed"),
            ("file_associations", "last_changed"),
            ("capability_access", "last_used_start last_used_stop"),
            (
                "networking",
                "lease_obtained first_connected last_connected",
            ),
            ("known_dlls", "key_modified"),
            ("logon_banner", "key_modified"),
            ("registry_deleted", "key_modified"),
            ("network_shares", "last_modified"),
            ("system_services", "last_written"),
            ("timezone", "changed"),
            ("rdp", "last_connection"),
            (
                "scheduled_tasks",
                "created_utc registered last_run last_success",
            ),
            ("credential_manager", "credential_written"),
            ("windows_vault", "credential_written"),
            ("defender_log", "log_time process_started bm_time"),
            ("defender_quarantine", "quarantined"),
            ("defender_detections", "initial_detection remediation_time"),
            ("srum.energy_usage", "time event_timestamp"),
            ("srum.network_connections", "time connect_start_time"),
            ("srum.network_usage", "time"),
            ("event_logs", "time"),
            ("dvr.events", "time logged"),
            ("wer_reports", "event_time upload_time"),
            ("windows_search", "gathered date_taken"),
            ("bits_jobs", "created modified"),
            ("windows_update.history", "date"),
            ("macos.accounts", "created password_set last_failed_login"),
            ("macos.install_history", "timestamp"),
            ("macos.login_window", "date"),
            ("macos.software_update", "date"),
            ("macos.setup", "date"),
            ("macos.logins", "date"),
            ("macos.clock_changes", "clock_before clock_after"),
            ("macos.time_machine", "date"),
            (
                "macos.wifi_networks",
                "added last_connected joined_by_user joined_by_system updated last_discovered",
            ),
            ("macos.bluetooth", "last_seen name_updated"),
            ("macos.network_services", "configured"),
            ("macos.dhcp_leases", "lease_start"),
            ("macos.network_usage", "first_seen last_seen"),
            ("macos.shell_history", "timestamp"),
            ("macos.powerlog", "timestamp"),
            ("macos.login_items", "created"),
            ("macos.keychain", "created modified"),
            ("macos.tcc", "modified"),
            ("macos.quicklook", "last_hit"),
            ("macos.ios_backups", "backup_date manifest_date status_date"),
            ("macos.package_receipts", "timestamp"),
            ("ios.unlocks", "start end"),
            ("ios.lock_events", "time"),
            ("ios.charge_periods", "start end"),
            ("android.charge_periods", "start end"),
            ("ios.clock_changes", "clock_before clock_after"),
            ("android.clock_changes", "clock_before clock_after"),
            ("ios.tcc", "modified"),
            ("ios.network_services", "configured"),
            (
                "ios.wifi_networks",
                "added last_connected joined_by_user joined_by_system updated last_discovered",
            ),
            ("ios.keychain", "created modified"),
            ("ios.accounts", "created"),
            ("ios.data_usage", "first_seen last_seen"),
            ("ios.bluetooth", "bt_last_seen last_connection"),
            ("memory.threads", "created exited"),
            ("linux.accounts", "password_changed"),
            ("linux.packages", "installed_at"),
            ("linux.package_log", "time"),
            ("linux.network", "last_activation"),
            ("linux.network_history", "time"),
            ("linux.logins", "time"),
            ("linux.auth", "time"),
            ("linux.shell_history", "time"),
            ("linux.thumbnails", "generated_at"),
            ("linux.docker", "created started_at finished_at"),
            ("linux.docker_images", "created"),
            ("linux.docker_logs", "time"),
            ("android.packages", "first_installed last_updated"),
            ("android.wifi_networks", "last_internet"),
            ("android.bluetooth", "bt_last_seen"),
            ("android.users", "user_created user_last_login"),
            ("android.system_events", "event_time"),
        ],
    ),
    (
        Category::Mail,
        &[
            ("thunderbird.index", "date received"),
            ("thunderbird.autocrypt", "created first_seen last_seen"),
            ("apple_mail.index", "date received last_viewed"),
            ("ios.proton_mail", "mail_time"),
            ("android.proton_mail", "mail_time"),
        ],
    ),
    (
        Category::Messaging,
        &[
            (
                "macos.messages",
                "timestamp read delivered edited retracted",
            ),
            ("ios.interactions", "start end"),
            (
                "ios.interaction_contacts",
                "first_interaction last_interaction",
            ),
        ],
    ),
    (
        Category::Calls,
        &[
            ("windows_mail.calendar", "start end"),
            ("windows_mail.calls", "start end"),
            ("thunderbird.calendar", "start end created modified"),
            ("thunderbird.tasks", "start completed created modified"),
            ("thunderbird.deleted", "deleted"),
            ("macos.calendar", "start end created modified"),
            ("macos.call_history", "timestamp"),
            ("macos.voicemail", "time deleted"),
            ("macos.reminders", "completed_at created modified"),
            ("ios.calendar", "start end created modified"),
            ("ios.call_history", "timestamp"),
            ("ios.voicemail", "time deleted"),
            ("ios.reminders", "completed_at created modified"),
            ("android.calendar", "start end"),
        ],
    ),
    (
        Category::Web,
        &[
            ("cortana.web", "accessed"),
            (
                "browsers.bookmarks",
                "date_created date_modified date_last_used",
            ),
            ("browsers.cookies", "date_created date_last_used"),
            ("browsers.downloads", "start_time end_time"),
            ("browsers.extensions", "date_created date_modified"),
            ("browsers.forms", "date_created date_last_used"),
            ("browsers.profile", "date"),
            ("browsers.typed", "date_last_used"),
            ("browsers.favicons", "date"),
            ("browsers.history", "visit_time"),
            (
                "browsers.logins",
                "date_created date_last_used date_password_changed",
            ),
            ("browsers.searches", "visit_time"),
            ("browsers.sessions", "visit_time last_shown"),
            ("browsers.local_storage", "last_modified"),
            ("browsers.cache_storage", "response_time date_added"),
            (
                "browsers.http_cache",
                "date_added response_time last_fetched",
            ),
            ("browsers.sync_devices", "last_updated"),
            ("browsers.addresses", "date_last_used date_modified"),
            ("browsers.payment_cards", "date_last_used date_modified"),
            ("mru.typed_urls", "typed_at"),
            ("internet_history", "last_visit"),
            ("macos.quarantine", "timestamp"),
        ],
    ),
    (
        Category::Apps,
        &[
            ("application_usage", "install_date key_written"),
            ("amcache", "install_date key_written"),
            ("bam", "last_execution"),
            ("prefetch", "last_run previous_runs"),
            ("userassist", "last_run"),
            ("pca", "last_execution"),
            ("shim_cache", "last_update"),
            ("srum.application_usage", "time"),
            ("srum.push_notifications", "time"),
            ("cortana.apps", "last_used"),
            ("cortana.searches", "last_updated last_launch"),
            ("cortana.voice", "search_time"),
            ("jump_lists", "last_modified"),
            ("shellbags", "last_written"),
            ("office.recent", "last_opened"),
            ("office.trusted", "trusted_on"),
            ("notifications", "arrival"),
            ("apps.sticky_notes", "created modified_on deleted"),
            ("apps.notepad", "saved_on"),
            ("apps.photos", "taken created modified_on ingested"),
            ("timeline", "start end last_modified"),
            ("macos.knowledgec", "start end recorded"),
            ("macos.recent_items", "created"),
            ("macos.finder", "date"),
            ("macos.spotlight_shortcuts", "last_used"),
            ("macos.notes", "created modified"),
            (
                "macos.photos",
                "taken imported added modified trashed_on last_viewed",
            ),
            ("macos.photos_albums", "created"),
            ("ios.notes", "created modified"),
            (
                "ios.photos",
                "taken imported added modified trashed_on last_viewed",
            ),
            ("ios.photos_albums", "created"),
            (
                "ios.photo_vault",
                "created modified_on trashed_on favorited_on deleted",
            ),
            ("ios.keepsafe", "added original_date created modified_on"),
            ("ios.installed_apps", "purchase_date"),
            ("ios.app_usage", "start end"),
            ("ios.knowledgec", "start end recorded"),
            ("ios.shortcuts", "created_on modified_on last_run"),
            ("ios.podcasts", "added last_played"),
            ("ios.icloud_files", "created_on modified_on last_opened"),
            ("ios.voice_memos", "time"),
            ("memory.processes", "created exited"),
            ("linux.torrents", "added torrent_completed last_activity"),
            ("linux.recent_files", "added visited"),
            (
                "android.app_usage",
                "interval_start last_active last_visible last_service",
            ),
            ("android.app_events", "event_time"),
            ("android.play_apps", "first_download play_updated"),
            ("android.keep_notes", "note_created note_updated"),
            ("android.gallery_vault", "added"),
            ("android.media_files", "taken added"),
            ("android.downloads", "download_modified"),
        ],
    ),
    (
        Category::Usb,
        &[
            (
                "connected_devices",
                "first_connected last_connected last_removed",
            ),
            ("device_installs", "started ended"),
            ("mount_points", "last_seen"),
            ("linux.usb", "time"),
            ("macos.ios_devices", "connected"),
        ],
    ),
    (
        Category::Location,
        &[
            ("ios.locations", "time"),
            ("android.location_segments", "segment_start segment_end"),
            ("android.location_points", "point_time"),
            ("android.network_measurements", "time"),
        ],
    ),
    (
        Category::Other,
        &[
            ("macos.contacts", "created modified"),
            ("ios.contacts", "created modified"),
            ("ios.health", "start end"),
        ],
    ),
];

/// A local time beside the same one in UTC: used only when the UTC is absent.
const TWINS: &[(&str, &str, &str)] = &[
    ("browsers.history", "visit_time", "visit_time_local"),
    ("browsers.searches", "visit_time", "visit_time_local"),
    ("internet_history", "last_visit", "last_visit_local"),
    ("scheduled_tasks", "created_utc", "created"),
    ("scheduled_tasks", "last_run", "last_run_local"),
    ("apps.photos", "taken", "taken_local"),
    ("linux.package_log", "time", "time_local"),
    ("linux.auth", "time", "time_local"),
    ("linux.usb", "time", "time_local"),
];

pub const EXCLUDED: &[(Excluded, &str, &str)] = &[
    (Excluded::Due, "browsers.cookies", "date_expires"),
    (Excluded::Due, "browsers.http_cache", "date_expires"),
    (Excluded::Due, "networking", "lease_terminates"),
    (Excluded::Due, "user_accounts", "account_expires"),
    (Excluded::Due, "notifications", "expiry"),
    (Excluded::Due, "bits_jobs", "expires"),
    (Excluded::Due, "windows_update.files", "expires"),
    (Excluded::Due, "timeline", "expires"),
    (Excluded::Due, "thunderbird.tasks", "due"),
    (Excluded::Due, "macos.reminders", "due"),
    (Excluded::Due, "ios.reminders", "due"),
    (Excluded::Due, "ios.keychain", "not_before not_after"),
    (Excluded::Due, "ios.alarms", "next_fire"),
    (Excluded::Due, "ios.wallet", "relevant_date expires"),
    (Excluded::Due, "linux.accounts", "account_expires"),
    (Excluded::Due, "linux.network_history", "lease_expires"),
    (Excluded::Repeat, "thunderbird.calendar", "exception_of"),
    (Excluded::Repeat, "thunderbird.tasks", "exception_of"),
    (Excluded::Repeat, "thunderbird.deleted", "exception_of"),
    // Another row of the store's starts then (`ios.knowledgec`).
    (Excluded::Bound, "ios.unlocks", "screen_on locked_since"),
    (
        Excluded::Bound,
        "ios.clock_changes",
        "doubtful_until given_twice_until",
    ),
    (
        Excluded::Bound,
        "macos.clock_changes",
        "doubtful_until given_twice_until",
    ),
    (
        Excluded::Bound,
        "android.clock_changes",
        "doubtful_until given_twice_until",
    ),
    (Excluded::Bound, "logfile", "not_before not_after"),
    (
        Excluded::Copied,
        "logfile",
        "created modified mft_changed accessed",
    ),
    (
        Excluded::Copied,
        "jump_lists",
        "target_created target_modified target_accessed",
    ),
    (Excluded::Copied, "mru.opened_saved", "modified"),
    (Excluded::Copied, "shellbags", "created modified accessed"),
    (Excluded::Copied, "shim_cache", "last_modified"),
    (
        Excluded::Copied,
        "shortcuts",
        "target_created target_modified target_accessed",
    ),
    (
        Excluded::Copied,
        "defender_quarantine",
        "file_created file_modified file_accessed",
    ),
    (
        Excluded::Copied,
        "timestomp",
        "si_created fn_created si_modified fn_modified fn_mft_changed si_accessed fn_accessed",
    ),
    (
        Excluded::Copied,
        "windows_search",
        "modified created accessed",
    ),
    (
        Excluded::Copied,
        "zone_identifier",
        "file_created file_modified",
    ),
    (Excluded::Copied, "windows_update.files", "modified"),
    (Excluded::Copied, "macos.dock", "file_modified"),
    (Excluded::Copied, "macos.ds_store", "modified"),
    (Excluded::Copied, "macos.quicklook", "modified"),
    (Excluded::Copied, "linux.cleaners", "file_saved"),
    (Excluded::Copied, "linux.recent_files", "file_modified"),
    (Excluded::Copied, "linux.thumbnails", "file_modified"),
    (Excluded::Copied, "android.packages", "package_file_time"),
    (Excluded::Copied, "android.gallery_vault", "file_modified"),
    (Excluded::Copied, "android.media_files", "media_modified"),
    (Excluded::Elsewhere, "amcache", "link_date"),
    (Excluded::Elsewhere, "memory.modules", "linked"),
    (Excluded::Elsewhere, "memory.executables", "linked"),
    (Excluded::Elsewhere, "linux.packages", "built_at"),
    (Excluded::Elsewhere, "linux.torrents", "torrent_created"),
    (Excluded::Elsewhere, "ios.installed_apps", "release_date"),
    (Excluded::Elsewhere, "browsers.http_cache", "last_modified"),
    (Excluded::Elsewhere, "internet_history", "last_modified"),
    (Excluded::Reading, "ios.battery_levels", "time"),
    (Excluded::Reading, "android.battery_levels", "time"),
];

/// A date column of an artefact that gives events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    pub column: &'static str,
    /// The writer's clock, not UTC.
    pub local: bool,
    /// A list of dates: an event each.
    pub list: bool,
    /// The same date in local time, read when `column` is empty.
    pub twin: Option<&'static str>,
}

fn events_of(kind: &str) -> Option<(Category, &'static str, &'static str)> {
    EVENTS.iter().find_map(|(category, kinds)| {
        kinds
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(k, columns)| (*category, *k, *columns))
    })
}

pub fn has_events(kind: &str) -> bool {
    events_of(kind).is_some()
}

/// The date columns of `kind` that give events.
pub fn columns(kind: &str) -> Vec<Column> {
    let (Some((_, kind, columns)), Some(def)) = (events_of(kind), artifacts::definition(kind))
    else {
        return Vec::new();
    };
    columns
        .split(' ')
        .filter_map(|column| {
            let col = def.columns.iter().find(|c| c.id == column)?;
            Some(Column {
                column: col.id,
                local: col.local,
                list: col.kind == ColKind::List,
                twin: TWINS
                    .iter()
                    .find(|(k, utc, _)| *k == kind && *utc == column)
                    .map(|(_, _, local)| *local),
            })
        })
        .collect()
}

/// `prefetch.last_run` -> `("prefetch", "last_run")`.
pub fn split(event_type: &str) -> (&str, &str) {
    event_type.rsplit_once('.').unwrap_or((event_type, ""))
}

/// The category of an event type; [`Category::Other`] for one this version
/// doesn't know.
pub fn category(event_type: &str) -> Category {
    match event_type {
        "file.created" | "file.modified" | "file.accessed" => Category::Files,
        "mail.date" => Category::Mail,
        "messenger.sent" => Category::Messaging,
        "messenger.call" => Category::Calls,
        _ => events_of(split(event_type).0).map_or(Category::Other, |(c, _, _)| c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// A new artefact cannot be forgotten: its dates are events or say why not.
    #[test]
    fn every_date_column_is_an_event_or_says_why_not() {
        let mut placed: Vec<(&str, &str)> = Vec::new();
        for (_, kinds) in EVENTS {
            for (kind, columns) in *kinds {
                placed.extend(columns.split(' ').map(|c| (*kind, c)));
            }
        }
        placed.extend(TWINS.iter().map(|(kind, _, local)| (*kind, *local)));
        for (_, kind, columns) in EXCLUDED {
            placed.extend(columns.split(' ').map(|c| (*kind, c)));
        }
        let known: HashSet<(&str, &str)> = placed.iter().copied().collect();
        assert_eq!(known.len(), placed.len(), "a column is listed twice");

        let mut dates: HashSet<(&str, &str)> = HashSet::new();
        for def in artifacts::CATALOG {
            for col in def.columns.iter().filter(|c| c.kind == ColKind::Date) {
                dates.insert((def.id, col.id));
            }
        }
        dates.insert(("prefetch", "previous_runs"));
        let mut missing: Vec<_> = dates.difference(&known).collect();
        missing.sort();
        assert!(
            missing.is_empty(),
            "neither event nor excluded: {missing:?}"
        );
        let mut unknown: Vec<_> = known.difference(&dates).collect();
        unknown.sort();
        assert!(unknown.is_empty(), "not in the catalogue: {unknown:?}");
    }

    #[test]
    fn columns_say_their_clock_and_their_twin() {
        let c = columns("browsers.history");
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].column, c[0].twin),
            ("visit_time", Some("visit_time_local"))
        );
        assert!(columns("prefetch").iter().any(|c| c.list));
        assert!(columns("device_installs").iter().all(|c| c.local));
        assert!(columns("ios.alarms").is_empty());
        assert_eq!(category("ios.locations.time"), Category::Location);
        assert_eq!(category("file.created"), Category::Files);
    }
}
