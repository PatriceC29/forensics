//! The iOS catalogue ("Artefacts iOS"): what the system of an iPhone or an iPad
//! keeps of its own. The frameworks are those of macOS (Notes, Photos, Calendar,
//! Contacts...), so their readers are the macOS ones -- the tables an iPhone has
//! where a Mac has Core Data ones are read there (`ios_contacts`,
//! `ios_calendar`) -- but the files are told by their iPhone paths, and the
//! rows are the iOS catalogue's own (`ios.*`): a platform has its own tree, its
//! own treatment, and its own mistakes to answer for. Linux and Android will
//! each be one, the same way.

use super::macos;
use super::{Input, NewArtifact};

/// A file of an iPhone's system the readers know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Notes,
    Contacts,
    Calendar,
    CallHistory,
    Voicemail,
    Reminders,
    Photos,
    Tcc,
    KnownNetworks,
    NetworkServices,
    Regional,
    Accounts,
    Applications,
    InstalledApps,
    DataUsage,
    Interactions,
    Keychain,
    Locations,
    Health,
    Bluetooth,
    VoiceMemos,
    Drafts,
    Wallet,
    Podcasts,
    Clock,
    Shortcuts,
    ICloudDrive,
    AppUsage,
    ProtonMail,
    PhotoVault,
    KeepSafe,
    KnowledgeC,
    LockEvents,
    Battery,
    ClockChanges,
}

impl Kind {
    /// The artefacts the file feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Kind::Notes => &["ios.notes"],
            Kind::Contacts => &["ios.contacts"],
            Kind::Calendar => &["ios.calendar"],
            Kind::CallHistory => &["ios.call_history"],
            Kind::Voicemail => &["ios.voicemail"],
            Kind::Reminders => &["ios.reminders"],
            Kind::Photos => &["ios.photos", "ios.photos_albums", "ios.photos_people"],
            Kind::Tcc => &["ios.tcc"],
            Kind::KnownNetworks => &["ios.wifi_networks"],
            Kind::NetworkServices => &["ios.network_services"],
            Kind::Regional => &["ios.regional"],
            Kind::Accounts => &["ios.accounts"],
            Kind::Applications => &["ios.applications"],
            Kind::InstalledApps => &["ios.installed_apps"],
            Kind::DataUsage => &["ios.data_usage"],
            Kind::Interactions => &["ios.interactions", "ios.interaction_contacts"],
            Kind::Keychain => &["ios.keychain"],
            Kind::Locations => &["ios.locations"],
            Kind::Health => &["ios.health"],
            Kind::Bluetooth => &["ios.bluetooth"],
            Kind::VoiceMemos => &["ios.voice_memos"],
            Kind::Drafts => &["ios.drafts"],
            Kind::Wallet => &["ios.wallet"],
            Kind::Podcasts => &["ios.podcasts"],
            Kind::Clock => &["ios.alarms"],
            Kind::Shortcuts => &["ios.shortcuts"],
            Kind::ICloudDrive => &["ios.icloud_files"],
            Kind::AppUsage => &["ios.app_usage"],
            Kind::ProtonMail => &["ios.proton_mail"],
            Kind::PhotoVault => &["ios.photo_vault"],
            Kind::KeepSafe => &["ios.keepsafe"],
            Kind::KnowledgeC => &[
                "ios.unlocks",
                "ios.knowledgec",
                "ios.battery_levels",
                "ios.charge_periods",
            ],
            Kind::LockEvents => &["ios.lock_events"],
            Kind::Battery => &["ios.battery_levels", "ios.charge_periods"],
            // The same file on a Mac: the reader tells whose it is.
            Kind::ClockChanges => &["ios.clock_changes", "macos.clock_changes"],
        }
    }

    /// The macOS reader of the same framework (the phone's own files have none).
    fn reader(self) -> macos::Kind {
        match self {
            Kind::Notes => macos::Kind::Notes,
            Kind::Contacts => macos::Kind::Contacts,
            Kind::Calendar => macos::Kind::Calendar,
            Kind::CallHistory => macos::Kind::CallHistory,
            Kind::Reminders => macos::Kind::Reminders,
            Kind::Photos => macos::Kind::Photos,
            Kind::Tcc => macos::Kind::Tcc,
            Kind::KnownNetworks => macos::Kind::KnownNetworks,
            Kind::NetworkServices => macos::Kind::NetworkServices,
            Kind::Regional => macos::Kind::Regional,
            Kind::Accounts
            | Kind::Applications
            | Kind::InstalledApps
            | Kind::DataUsage
            | Kind::Interactions
            | Kind::Keychain
            | Kind::Locations
            | Kind::Health
            | Kind::Bluetooth
            | Kind::VoiceMemos
            | Kind::Voicemail
            | Kind::Drafts
            | Kind::Wallet
            | Kind::Podcasts
            | Kind::Clock
            | Kind::Shortcuts
            | Kind::ICloudDrive
            | Kind::AppUsage
            | Kind::ProtonMail
            | Kind::PhotoVault
            | Kind::KeepSafe
            | Kind::KnowledgeC
            | Kind::LockEvents
            | Kind::Battery
            | Kind::ClockChanges => {
                unreachable!("read by the phone's own readers")
            }
        }
    }
}

/// Whether a (lower-case, `/`-separated) path is in an iPhone's system: its
/// user's home (`/private/var/mobile/`), its preferences or its wireless library.
fn on_a_phone(lower: &str) -> bool {
    in_var(lower) || cellebrite_var(lower).is_some_and(|rest| in_var(&format!("/var/{rest}")))
}

/// What follows `/filesystem<n>/` in a Cellebrite extraction that mounted the data partition on its own
/// (`filesystem2/` is `/private/var`: `filesystem2/mobile/Library/...`).
fn cellebrite_var(lower: &str) -> Option<&str> {
    let at = lower.find("/filesystem")? + "/filesystem".len();
    let rest = &lower[at..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0)
        .then(|| rest[digits..].strip_prefix('/'))
        .flatten()
}

/// Whether a path has the places of `/private/var` that the catalogue reads.
fn in_var(lower: &str) -> bool {
    lower.contains("/var/mobile/")
        || lower.contains("/var/wireless/")
        || lower.contains("/var/preferences/")
        // The system's shared containers (Bluetooth...).
        || lower.contains("/var/containers/shared/systemgroup/")
        // The applications' bundles (their App Store metadata and `Info.plist`).
        || lower.contains("/var/containers/bundle/")
}

/// Whether a lower-case path is an application bundle's `Info.plist`:
/// `…/containers/bundle/application/<uuid>/<name>.app/info.plist` and no deeper.
fn is_bundle_info(lower: &str) -> bool {
    let Some(at) = lower.find("/containers/bundle/application/") else {
        return false;
    };
    let rest = &lower[at + "/containers/bundle/application/".len()..];
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 3 && parts[1].ends_with(".app") && parts[2] == "info.plist"
}

/// Which iOS file `path` is, if any (the content is checked by the reader).
pub fn identify(path: &str) -> Option<Kind> {
    let lower = path.to_lowercase().replace('\\', "/");
    // An encrypted backup's keychain, written out by its volume (`ios_backup`).
    if lower.ends_with("/_backup/keychain-backup (decrypted).json") {
        return Some(Kind::Keychain);
    }
    // An extraction's keychain, written by its tool beside the files (Cellebrite: `extra/` next to
    // `filesystem<n>/`), opened by the reader.
    if lower.ends_with("/extra/keychaindump/backup_keychain_v2.plist") {
        return Some(Kind::Keychain);
    }
    // GrayKey's, decrypted, beside the ZIP of the files (`filesystem::graykey` lists it in the volume).
    if lower
        .rsplit('/')
        .next()
        .is_some_and(crate::filesystem::graykey::is_keychain)
    {
        return Some(Kind::Keychain);
    }
    // The applications an iPhone backup lists (the volume lists `Info.plist` and `Manifest.plist` under
    // `/_Backup`): a backup holds no application bundle.
    if lower.ends_with("/_backup/info.plist") || lower.ends_with("/_backup/manifest.plist") {
        return Some(Kind::InstalledApps);
    }
    // Proton Mail's store, in its app group (a full extraction may mount the data partition without
    // `/var`: its own name and place tell it).
    if super::ios_proton::is_store(&lower) {
        return Some(Kind::ProtonMail);
    }
    // Private Photo Vault's store, in its data container (the same way).
    if super::ios_photo_vault::is_store(&lower) {
        return Some(Kind::PhotoVault);
    }
    // KeepSafe's metadata log (RocksDB), in its data container; the reader confirms the content.
    if super::ios_keepsafe::is_log(&lower) {
        return Some(Kind::KeepSafe);
    }
    // The system's event streams (the reader leaves a Mac's aside).
    if macos::biome::is_lock_stream(&lower) {
        return Some(Kind::LockEvents);
    }
    if macos::battery::is_battery_stream(&lower) {
        return Some(Kind::Battery);
    }
    if macos::timesync::is_timesync(&lower) {
        return Some(Kind::ClockChanges);
    }
    if !on_a_phone(&lower) {
        return None;
    }
    let name = lower.rsplit('/').next().unwrap_or("");
    let in_dir = |d: &str| lower.contains(d);
    Some(match name {
        "notestore.sqlite" => Kind::Notes,
        "addressbook.sqlitedb" if in_dir("/library/addressbook/") => Kind::Contacts,
        "calendar.sqlitedb" if in_dir("/library/calendar/") => Kind::Calendar,
        "callhistory.storedata" => Kind::CallHistory,
        "voicemail.db" if in_dir("/library/voicemail/") => Kind::Voicemail,
        "photos.sqlite" if in_dir("/media/photodata/") => Kind::Photos,
        "tcc.db" if in_dir("/library/tcc/") => Kind::Tcc,
        "com.apple.wifi.known-networks.plist" => Kind::KnownNetworks,
        "preferences.plist" if in_dir("/systemconfiguration/") => Kind::NetworkServices,
        ".globalpreferences.plist" | "com.apple.preferences.datetime.plist"
            if in_dir("/library/preferences/") =>
        {
            Kind::Regional
        }
        // The backup's own copy of the accounts is the same file.
        "accounts3.sqlite" if in_dir("/library/accounts/") && !in_dir("/verifiedbackup/") => {
            Kind::Accounts
        }
        "applicationstate.db" if in_dir("/library/frontboard/") => Kind::Applications,
        "itunesmetadata.plist" if in_dir("/containers/bundle/application/") => Kind::InstalledApps,
        // Each container says whose it is.
        ".com.apple.mobile_container_manager.metadata.plist" if in_dir("/containers/") => {
            Kind::InstalledApps
        }
        // The bundle's own `Info.plist`: `Bundle/Application/<uuid>/<name>.app/Info.plist`, not a framework's.
        "info.plist" if is_bundle_info(&lower) => Kind::InstalledApps,
        "datausage.sqlite" if in_dir("/var/wireless/") => Kind::DataUsage,
        "knowledgec.db" => Kind::KnowledgeC,
        "interactionc.db" if in_dir("/coreduet/people/") => Kind::Interactions,
        n if n.starts_with("com.apple.mobilebluetooth.")
            && (n.ends_with(".db") || n == "com.apple.mobilebluetooth.devices.plist") =>
        {
            Kind::Bluetooth
        }
        // A full extraction names the containers by a UUID, a backup by the
        // bundle: the names these files have are told apart on their own.
        "cloudrecordings.db" => Kind::VoiceMemos,
        "recordings.db"
            if in_dir("/group.com.apple.voicememos") || in_dir("/media/recordings/") =>
        {
            Kind::VoiceMemos
        }
        n if n.starts_with("time_in_app_") && n.ends_with(".db") && in_dir("/application/") => {
            Kind::AppUsage
        }
        "mtlibrary.sqlite" if in_dir("/documents/") => Kind::Podcasts,
        "com.apple.mobiletimerd.plist" => Kind::Clock,
        "shortcuts.sqlite" if in_dir("/library/shortcuts/") => Kind::Shortcuts,
        "client.db" if in_dir("/clouddocs/session/db/") => Kind::ICloudDrive,
        "composition.plist" if in_dir("/library/sms/drafts/") => Kind::Drafts,
        "pass.json" if in_dir("/library/passes/cards/") => Kind::Wallet,
        "healthdb_secure.sqlite" if in_dir("/library/health/") => Kind::Health,
        "ppsqldatabase.db" if in_dir("/personalizationportrait/") => Kind::Locations,
        "mapssync_0.0.1" if in_dir("/maps/") => Kind::Locations,
        "group.com.apple.weather.plist" => Kind::Locations,
        // Uber's (`com.ubercab.UberClient`, or its UUID in a full extraction):
        // `database.db` is a common name, its reader gives nothing without
        // Uber's `hits` and `place` tables.
        "database.db" | "ur_message.db"
            if in_dir("/containers/data/application/")
                && lower.ends_with(&format!("/documents/{name}")) =>
        {
            Kind::Locations
        }
        n if n.starts_with("data-")
            && n.ends_with(".sqlite")
            && in_dir("/container_v1/stores/") =>
        {
            Kind::Reminders
        }
        _ => return None,
    })
}

/// [`read`], with the rows of a store that can be huge (the Health one) handed
/// to `part` as they are made; the last ones are returned.
pub fn read_parts(
    kind: Kind,
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    match kind {
        Kind::Health => macos::health::health_parts(input, part),
        _ => read(kind, input),
    }
}

/// The rows of one file, as the iOS catalogue's.
pub fn read(kind: Kind, input: &Input) -> Result<Vec<NewArtifact>, String> {
    use macos::phone;
    match kind {
        Kind::Accounts => return phone::accounts(input),
        Kind::Applications => return phone::applications(input),
        Kind::InstalledApps => return phone::installed_apps(input),
        Kind::DataUsage => return phone::data_usage(input),
        Kind::Keychain => return phone::keychain(input),
        Kind::Health => return macos::health::health(input),
        Kind::Bluetooth => {
            return if input.path.to_lowercase().ends_with(".plist") {
                macos::extras::bluetooth_classic(input)
            } else {
                macos::extras::bluetooth_le(input)
            };
        }
        Kind::VoiceMemos => return macos::extras::voice_memos(input),
        Kind::Voicemail => return macos::extras::ios_voicemail(input),
        Kind::Drafts => return macos::extras::draft(input),
        Kind::Wallet => return macos::extras::wallet(input),
        Kind::Podcasts => return macos::extras::podcasts(input),
        Kind::Clock => return macos::extras::clock(input),
        Kind::Shortcuts => return macos::extras::shortcuts(input),
        Kind::ICloudDrive => return macos::extras::icloud_drive(input),
        Kind::AppUsage => return macos::extras::meta_time_in_app(input),
        Kind::ProtonMail => return super::ios_proton::read(input),
        Kind::PhotoVault => return super::ios_photo_vault::read(input),
        Kind::KeepSafe => return super::ios_keepsafe::read(input),
        Kind::KnowledgeC => return macos::knowledgec::read_phone(input),
        Kind::LockEvents => return macos::biome::locks(input),
        Kind::Battery => return macos::battery::read(input),
        Kind::ClockChanges => return macos::timesync::read(input),
        Kind::Locations => {
            let name = input.path.to_lowercase();
            return if name.ends_with("ppsqldatabase.db") {
                macos::places::portrait(input)
            } else if name.ends_with("mapssync_0.0.1") {
                macos::places::maps_history(input)
            } else if name.ends_with("/ur_message.db") {
                macos::places::uber_positions(input)
            } else if name.ends_with("/database.db") {
                macos::places::uber_places(input)
            } else {
                macos::places::weather(input)
            };
        }
        Kind::Interactions => {
            let mut rows = phone::interactions(input)?;
            rows.extend(phone::interaction_contacts(input)?);
            return Ok(rows);
        }
        _ => {}
    }
    let mut rows = macos::read(kind.reader(), input)?;
    for r in &mut rows {
        if let Some(rest) = r.kind.strip_prefix("macos.") {
            r.kind = format!("ios.{rest}");
        }
    }
    Ok(rows)
}
