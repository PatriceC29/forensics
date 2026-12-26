//! macOS artefacts: what the system and its users' files say of the machine
//! and of what was done on it. A treatment of its own ("Artefacts macOS…"),
//! like the browsers': the files are found by their path (`identify`), read
//! by one function each, and the rows go to the same `windows_artifact` table.
//!
//! Most of them are property lists (XML or binary, read with the `plist`
//! crate: never a platform decoder) or SQLite databases (the project's own
//! reader, with the `-wal`). Dates: Apple's own epoch (2001-01-01) in
//! databases, real dates in property lists; all in UTC.

use std::collections::BTreeMap;

use plist::Value as Plist;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::job::{first, room};
use crate::sqlite::rows::{each_values, table_named};
use crate::sqlite::{table_columns, Database, Value};

mod accounts;
pub(crate) mod battery;
pub(crate) mod biome;
mod communication;
mod devices;
pub(crate) mod extras;
mod files;
pub(crate) mod health;
pub(crate) mod knowledgec;
mod logins;
mod network;
pub(crate) mod phone;
mod photos;
pub(crate) mod places;
mod powerlog;
mod quarantine;
mod security;
mod settings;
mod shell;
mod system;
pub(crate) mod timesync;
mod usage;

/// A property list read at most this big.
const MAX_PLIST: u64 = 64 << 20;
/// Rows read per table at most.
const MAX_ROWS: usize = 2_000_000;

/// What a file is, by its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `com.apple.LaunchServices.QuarantineEventsV2` (SQLite).
    Quarantine,
    /// `/Library/Receipts/InstallHistory.plist`.
    InstallHistory,
    /// `.zsh_history`, `.bash_history`, the sessions' `.history` files.
    ShellHistory,
    /// `com.apple.airport.preferences.plist`, `com.apple.wifi.known-networks.plist`.
    KnownNetworks,
    /// `com.apple.Bluetooth.plist`.
    Bluetooth,
    /// `com.apple.TimeMachine.plist`.
    TimeMachine,
    /// `com.apple.loginwindow.plist`, the system's and each user's.
    LoginWindow,
    /// `NetworkInterfaces.plist`.
    NetworkInterfaces,
    /// A user of the machine: `/private/var/db/dslocal/nodes/Default/users/<name>.plist`.
    Account,
    /// `knowledgeC.db`.
    KnowledgeC,
    /// `com.apple.dock.plist`.
    Dock,
    /// A shared list (`*.sfl2`, `*.sfl3`) or `com.apple.recentitems.plist`.
    SharedList,
    /// `com.apple.finder.plist`.
    Finder,
    /// The `Info.plist` of an application of `/Applications`.
    Application,
    /// A property list of a `LaunchAgents` or `LaunchDaemons` folder.
    LaunchItem,
    /// `chat.db` of Messages.
    Messages,
    /// `NoteStore.sqlite` of Notes.
    Notes,
    /// `AddressBook-v22.abcddb` of Contacts.
    Contacts,
    /// `Calendar Cache`, `Calendar.sqlitedb`.
    Calendar,
    /// A page file of `/.fseventsd/`.
    FsEvents,
    /// `CallHistory.storedata`.
    CallHistory,
    /// `FaceTimeMessageStore-local.sqlitedb`: the voicemail a Mac shows.
    Voicemail,
    /// `com.apple.spotlight.Shortcuts.v3`.
    SpotlightShortcuts,
    /// `backgrounditems.btm`.
    LoginItems,
    /// `Data-*.sqlite` of Reminders.
    Reminders,
    /// `com.apple.iPod.plist`.
    IosDevices,
    /// `Info.plist` of a `MobileSync/Backup/<UDID>/` folder.
    IosBackup,
    /// A package receipt of `/private/var/db/receipts/`.
    Receipt,
    /// A Photos library's database: `photos.db` or `Photos.sqlite`.
    Photos,
    /// `TCC.db`.
    Tcc,
    /// `SystemVersion.plist`, `PreviousSystemVersion.plist`.
    OsVersion,
    /// `netusage.sqlite`.
    NetUsage,
    /// A Quick Look thumbnail cache's `index.sqlite`.
    QuickLook,
    /// `windows.plist` of a `*.savedState`.
    SavedState,
    /// `org.videolan.vlc.plist`.
    Vlc,
    /// A keychain: `login.keychain-db`, `login.keychain`, `System.keychain`.
    Keychain,
    /// A Finder `.DS_Store`.
    DsStore,
    /// `CurrentPowerlog.PLSQL` and its archives.
    PowerLog,
    /// `SystemConfiguration/preferences.plist`.
    NetworkServices,
    /// A DHCP lease of `/private/var/db/dhcpclient/leases/`.
    DhcpLease,
    /// Language, region, time zone, keyboard, clock.
    Regional,
    /// `com.apple.SoftwareUpdate.plist`.
    SoftwareUpdate,
    /// `com.apple.SetupAssistant.plist`.
    Setup,
    /// `/private/var/run/utmpx`: logins, logouts, boots.
    Logins,
}

impl Kind {
    /// The artefact the file feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Kind::Quarantine => &["macos.quarantine"],
            Kind::InstallHistory => &["macos.install_history"],
            Kind::ShellHistory => &["macos.shell_history"],
            Kind::KnownNetworks => &["macos.wifi_networks"],
            Kind::Bluetooth => &["macos.bluetooth"],
            Kind::TimeMachine => &["macos.time_machine"],
            Kind::LoginWindow => &["macos.login_window"],
            Kind::NetworkInterfaces => &["macos.network_interfaces"],
            Kind::Account => &["macos.accounts"],
            Kind::KnowledgeC => &["macos.knowledgec"],
            Kind::Dock => &["macos.dock"],
            Kind::SharedList => &["macos.recent_items"],
            Kind::Finder => &["macos.finder"],
            Kind::Application => &["macos.applications"],
            Kind::LaunchItem => &["macos.launch_items"],
            Kind::Messages => &["macos.messages"],
            Kind::Notes => &["macos.notes"],
            Kind::Contacts => &["macos.contacts"],
            Kind::Calendar => &["macos.calendar"],
            Kind::CallHistory => &["macos.call_history"],
            Kind::Voicemail => &["macos.voicemail"],
            Kind::SpotlightShortcuts => &["macos.spotlight_shortcuts"],
            Kind::LoginItems => &["macos.login_items"],
            Kind::Keychain => &["macos.keychain"],
            Kind::Reminders => &["macos.reminders"],
            Kind::Tcc => &["macos.tcc"],
            Kind::OsVersion => &["macos.os_version"],
            Kind::NetUsage => &["macos.network_usage"],
            Kind::QuickLook => &["macos.quicklook"],
            Kind::SavedState => &["macos.saved_state"],
            Kind::Vlc => &["macos.vlc"],
            Kind::Photos => &["macos.photos", "macos.photos_albums", "macos.photos_people"],
            Kind::IosDevices => &["macos.ios_devices"],
            Kind::IosBackup => &["macos.ios_backups"],
            Kind::Receipt => &["macos.package_receipts"],
            Kind::FsEvents => &["macos.fsevents"],
            Kind::DsStore => &["macos.ds_store"],
            Kind::PowerLog => &["macos.powerlog"],
            Kind::NetworkServices => &["macos.network_services"],
            Kind::DhcpLease => &["macos.dhcp_leases"],
            Kind::Regional => &["macos.regional"],
            Kind::SoftwareUpdate => &["macos.software_update"],
            Kind::Setup => &["macos.setup"],
            Kind::Logins => &["macos.logins"],
        }
    }
}

/// Which macOS file `path` is, if any (the content is checked by the reader).
pub fn identify(path: &str) -> Option<Kind> {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    let in_dir = |d: &str| lower.contains(d);
    Some(match name {
        "com.apple.launchservices.quarantineeventsv2" => Kind::Quarantine,
        "installhistory.plist" if in_dir("/receipts/") => Kind::InstallHistory,
        ".zsh_history" | ".bash_history" | ".sh_history" => Kind::ShellHistory,
        n if n.ends_with(".history")
            && (in_dir("/.zsh_sessions/") || in_dir("/.bash_sessions/")) =>
        {
            Kind::ShellHistory
        }
        "com.apple.airport.preferences.plist" | "com.apple.wifi.known-networks.plist" => {
            Kind::KnownNetworks
        }
        "com.apple.bluetooth.plist" if in_dir("/library/preferences/") => Kind::Bluetooth,
        "com.apple.timemachine.plist" if in_dir("/library/preferences/") => Kind::TimeMachine,
        n if n.starts_with("com.apple.loginwindow") && n.ends_with(".plist") => Kind::LoginWindow,
        "networkinterfaces.plist" if in_dir("/systemconfiguration/") => Kind::NetworkInterfaces,
        n if n.ends_with(".plist") && in_dir("/var/db/dslocal/nodes/default/users/") => {
            Kind::Account
        }
        // A deleted account's home, kept as a disk image by the system.
        n if n.ends_with(".dmg") && in_dir("/users/deleted users/") => Kind::Account,
        "utmpx" if in_dir("/var/run/") || in_dir("/var/log/") => Kind::Logins,
        "knowledgec.db" => Kind::KnowledgeC,
        "com.apple.dock.plist" if in_dir("/library/preferences/") => Kind::Dock,
        "com.apple.finder.plist" if in_dir("/library/preferences/") => Kind::Finder,
        "com.apple.recentitems.plist" => Kind::SharedList,
        n if n.ends_with(".sfl") || n.ends_with(".sfl2") || n.ends_with(".sfl3") => {
            Kind::SharedList
        }
        "info.plist" if in_dir("/mobilesync/backup/") => Kind::IosBackup,
        "com.apple.ipod.plist" => Kind::IosDevices,
        n if n.starts_with("data-")
            && n.ends_with(".sqlite")
            && in_dir("/container_v1/stores/") =>
        {
            Kind::Reminders
        }
        n if n.ends_with(".plist") && in_dir("/var/db/receipts/") => Kind::Receipt,
        "info.plist" if usage::is_application_info(&lower) => Kind::Application,
        "chat.db" if in_dir("/library/messages/") => Kind::Messages,
        "notestore.sqlite" => Kind::Notes,
        "addressbook-v22.abcddb" => Kind::Contacts,
        "calendar cache" | "calendar.sqlitedb" if in_dir("/library/calendars/") => Kind::Calendar,
        "callhistory.storedata" => Kind::CallHistory,
        "facetimemessagestore-local.sqlitedb" => Kind::Voicemail,
        "tcc.db" if in_dir("/com.apple.tcc/") => Kind::Tcc,
        "systemversion.plist" if in_dir("/system/library/coreservices/") && !in_dir("/sdks/") => {
            Kind::OsVersion
        }
        "previoussystemversion.plist" if in_dir("/var/db/") => Kind::OsVersion,
        "netusage.sqlite" if in_dir("/networkd/") => Kind::NetUsage,
        "index.sqlite" if in_dir("/com.apple.quicklook.thumbnailcache/") => Kind::QuickLook,
        "windows.plist" if in_dir(".savedstate/") => Kind::SavedState,
        "org.videolan.vlc.plist" => Kind::Vlc,
        "photos.db" | "photos.sqlite" if in_dir(".photoslibrary/database/") => Kind::Photos,
        "com.apple.spotlight.shortcuts.v3" => Kind::SpotlightShortcuts,
        "backgrounditems.btm" => Kind::LoginItems,
        n if (n.ends_with(".keychain-db") || n.ends_with(".keychain")) && in_dir("/keychains/") => {
            Kind::Keychain
        }
        ".ds_store" => Kind::DsStore,
        "preferences.plist" | "preferences.plist.old" if in_dir("/systemconfiguration/") => {
            Kind::NetworkServices
        }
        _ if in_dir("/dhcpclient/leases/") => Kind::DhcpLease,
        // The settings of language, region, time zone, keyboard and clock.
        ".globalpreferences.plist" if in_dir("/library/preferences/") => Kind::Regional,
        n if n.starts_with(".globalpreferences.")
            && n.ends_with(".plist")
            && in_dir("/library/preferences/byhost/") =>
        {
            Kind::Regional
        }
        "com.apple.international.plist" if in_dir("/library/preferences/") => Kind::Regional,
        "com.apple.hitoolbox.plist" | "com.apple.menuextra.clock.plist"
            if in_dir("/library/preferences/") =>
        {
            Kind::Regional
        }
        "com.apple.timezone.auto.plist" if in_dir("/library/preferences/") => Kind::Regional,
        "com.apple.softwareupdate.plist" if in_dir("/library/preferences/") => Kind::SoftwareUpdate,
        "com.apple.setupassistant.plist" if in_dir("/library/preferences/") => Kind::Setup,
        n if (n.ends_with(".plsql") || n.ends_with(".plsql.gz")) && in_dir("/powerlog/") => {
            Kind::PowerLog
        }
        n if in_dir("/.fseventsd/")
            && n.len() == 16
            && n.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Kind::FsEvents
        }
        _ if usage::is_launch_item(&lower) => Kind::LaunchItem,
        _ => return None,
    })
}

/// `usage::alias_target`, for the tests of `artifacts`.
#[cfg(test)]
pub(super) fn alias_for_test(
    data: &[u8],
) -> Option<(Option<String>, Option<String>, Option<String>)> {
    usage::alias_target(data)
}

/// `security::keychain_with`, for the tests of `artifacts`.
#[cfg(test)]
pub(super) fn keychain_for_test(passwords: &[String], bytes: Vec<u8>) -> Vec<NewArtifact> {
    let input = Input {
        path: "/Users/a/Library/Keychains/login.keychain-db",
        source: std::sync::Arc::new(crate::datasource::memory::BytesSource::new(bytes)),
        sibling: &|_| None,
    };
    security::keychain_with(&input, passwords).unwrap_or_default()
}

/// The rows of one file.
pub fn read(kind: Kind, input: &Input) -> Result<Vec<NewArtifact>, String> {
    match kind {
        Kind::Quarantine => quarantine::read(input),
        Kind::InstallHistory => system::install_history(input),
        Kind::ShellHistory => shell::read(input),
        Kind::KnownNetworks => network::known_networks(input),
        Kind::Bluetooth => network::bluetooth(input),
        Kind::TimeMachine => system::time_machine(input),
        Kind::LoginWindow => system::login_window(input),
        Kind::NetworkInterfaces => network::interfaces(input),
        Kind::Account => accounts::read(input),
        Kind::KnowledgeC => knowledgec::read(input),
        Kind::Dock => usage::dock(input),
        Kind::SharedList => usage::shared_list(input),
        Kind::Finder => usage::finder(input),
        Kind::Application => usage::application(input),
        Kind::LaunchItem => usage::launch_item(input),
        Kind::Messages => communication::messages(input),
        Kind::Notes => communication::notes(input),
        Kind::Contacts => communication::contacts(input),
        Kind::Calendar => communication::calendar(input),
        Kind::CallHistory => communication::call_history(input),
        Kind::Voicemail => extras::mac_voicemail(input),
        Kind::SpotlightShortcuts => usage::spotlight_shortcuts(input),
        Kind::LoginItems => usage::login_items(input),
        Kind::Keychain => security::keychain(input),
        Kind::Reminders => communication::reminders(input),
        Kind::Tcc => system::tcc(input),
        Kind::OsVersion => system::os_version(input),
        Kind::Regional => settings::regional(input),
        Kind::SoftwareUpdate => settings::software_update(input),
        Kind::Setup => settings::setup(input),
        Kind::Logins => logins::read(input),
        Kind::NetUsage => network::net_usage(input),
        Kind::QuickLook => files::quicklook(input),
        Kind::SavedState => usage::saved_state(input),
        Kind::Vlc => usage::vlc(input),
        Kind::Photos => photos::photos(input),
        Kind::IosDevices => devices::ios_devices(input),
        Kind::IosBackup => devices::ios_backup(input),
        Kind::Receipt => system::receipt(input),
        Kind::FsEvents => files::fsevents(input),
        Kind::DsStore => files::ds_store(input),
        Kind::PowerLog => powerlog::read(input),
        Kind::NetworkServices => network::network_services(input),
        Kind::DhcpLease => network::dhcp_lease(input),
    }
}

// --- shared helpers ------------------------------------------------------------

use super::{put, put_number, row, whole_file};

/// `YYYY-MM-DD HH:MM:SS` of Unix seconds; none for the epoch and negatives.
fn unix_text(secs: i64) -> Option<String> {
    crate::dates::text_after_1970(secs)
}

/// Whether the device is a Mac, from one of the files under `folder` of its `/var/db`
/// (`/biome/streams/`): beside it are the machine's accounts, which no phone has.
fn is_a_mac(input: &Input, folder: &str) -> bool {
    let path = input.path.replace('\\', "/");
    let at = path.to_ascii_lowercase().find(folder);
    at.and_then(|at| path.get(..at)).is_some_and(|db| {
        (input.sibling)(&format!("{db}/dslocal/nodes/Default/users/root.plist")).is_some()
    })
}

/// Apple's time (seconds since 2001-01-01, fractions kept out).
fn cocoa(seconds: f64) -> Option<String> {
    if !(seconds.is_finite() && seconds > 0.0) {
        return None;
    }
    unix_text(crate::util::apple_to_unix(seconds)?)
}

/// The property list a source is (XML or binary).
fn plist_of(source: &dyn crate::datasource::DataSource) -> Option<Plist> {
    if source.len() > MAX_PLIST {
        return None;
    }
    let bytes = source.read_range(0..source.len()).ok()?;
    crate::util::plist_value(bytes).ok()
}

/// A property list's date.
fn plist_date(v: Option<&Plist>) -> Option<String> {
    let t = std::time::SystemTime::from(v?.as_date()?);
    unix_text(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64)
}

/// The property list a file is (XML or binary).
fn parse_plist(input: &Input) -> Option<Plist> {
    plist_of(input.source.as_ref())
}

/// A value shown as text: a string, a number, a boolean; a list of them joined.
fn show(v: Option<&Plist>) -> Option<String> {
    Some(match v? {
        Plist::String(s) => s.clone(),
        Plist::Integer(i) => i.to_string(),
        Plist::Real(r) => r.to_string(),
        Plist::Boolean(b) => if *b { "yes" } else { "no" }.to_string(),
        Plist::Date(_) => plist_date(v)?,
        Plist::Array(a) => a
            .iter()
            .filter_map(|x| show(Some(x)))
            .collect::<Vec<_>>()
            .join(", "),
        _ => return None,
    })
    .filter(|s| !s.is_empty())
}

/// A MAC address from its six bytes (`02:00:00:00:00:07`).
fn mac(bytes: &[u8]) -> Option<String> {
    (bytes.len() == 6).then(|| {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

/// A table of a database as rows by column name (lower case); a column that
/// aliases the rowid (`Z_PK`) takes the row's id.
fn table_rows(
    db: &Database,
    name: &str,
    rowid_column: Option<&str>,
) -> Vec<BTreeMap<String, Value>> {
    let Some(table) = table_named(db, name) else {
        return Vec::new();
    };
    let shape = RowShape::new(&table.sql, rowid_column);
    let mut out = Vec::new();
    each_values(db, &table, MAX_ROWS, &mut |rowid, values| {
        out.push(shape.row(rowid, values));
    });
    out
}

/// The rows of a table that were deleted and are still in the file (free
/// blocks, unallocated space, free pages), shaped like [`table_rows`]', each
/// with where it was found (`free block`, `unallocated`, `free page`). What
/// cannot be carved gives none.
fn deleted_table_rows(
    db: &Database,
    name: &str,
    rowid_column: Option<&str>,
) -> Vec<(BTreeMap<String, Value>, &'static str)> {
    let Ok(Some(table)) = db.table(name) else {
        return Vec::new();
    };
    let shape = RowShape::new(&table.sql, rowid_column);
    db.recover(&table)
        .unwrap_or_default()
        .into_iter()
        .take(MAX_ROWS)
        .map(|gone| {
            let origin = match gone.origin {
                "freeblock" => "free block",
                other => other,
            };
            (shape.row(gone.rowid, gone.values), origin)
        })
        .collect()
}

/// The columns of a table (lower case) and the one that stands for the rowid.
struct RowShape {
    cols: Vec<String>,
    key: Option<String>,
    key_column: Option<usize>,
}

impl RowShape {
    fn new(sql: &str, rowid_column: Option<&str>) -> Self {
        let cols: Vec<String> = table_columns(sql)
            .into_iter()
            .map(|c| c.to_lowercase())
            .collect();
        let key = rowid_column.map(str::to_lowercase);
        // The column that aliases the rowid, if the key is one; else the key is
        // the row's implicit id (`rowid`), added under that name.
        let key_column = key.as_ref().and_then(|k| cols.iter().position(|c| c == k));
        Self {
            cols,
            key,
            key_column,
        }
    }

    fn row(&self, rowid: Option<i64>, values: Vec<Value>) -> BTreeMap<String, Value> {
        let mut r = BTreeMap::new();
        if let (Some(k), None, Some(id)) = (&self.key, self.key_column, rowid) {
            r.insert(k.clone(), Value::Int(id));
        }
        for (i, (c, v)) in self.cols.iter().zip(values).enumerate() {
            let v = match (v, rowid) {
                (Value::Null, Some(id)) if self.key_column == Some(i) => Value::Int(id),
                // An empty value is no entry: the readers see it as missing either
                // way, and most columns of a Core Data table are empty.
                (Value::Null, _) => continue,
                (v, _) => v,
            };
            r.insert(c.clone(), v);
        }
        r
    }
}

/// The rows of `table`, each as the values of `cols` (lower case) in that
/// order -- `Null` for a column the table lacks. `key` is the column that
/// aliases the rowid (stored as NULL), and `rowid` names the row's own id.
/// Only the columns asked for are kept: no map of names per row.
fn scan_columns(
    db: &Database,
    table: &str,
    key: &str,
    cols: &[&str],
    f: &mut dyn FnMut(Vec<Value>),
) {
    let Some(t) = table_named(db, table) else {
        return;
    };
    let names: Vec<String> = table_columns(&t.sql)
        .into_iter()
        .map(|c| c.to_lowercase())
        .collect();
    let at: Vec<Option<usize>> = cols
        .iter()
        .map(|c| names.iter().position(|n| n == c))
        .collect();
    each_values(db, &t, usize::MAX, &mut |rowid, mut values| {
        let picked = cols
            .iter()
            .zip(&at)
            .map(|(c, i)| {
                let v = i
                    .filter(|i| *i < values.len())
                    .map(|i| std::mem::replace(&mut values[i], Value::Null))
                    .unwrap_or(Value::Null);
                match (v, rowid) {
                    (Value::Null, Some(id)) if *c == key || (*c == "rowid" && i.is_none()) => {
                        Value::Int(id)
                    }
                    (v, _) => v,
                }
            })
            .collect();
        f(picked);
    });
}

fn open_db(input: &Input) -> Result<Database, String> {
    super::open_sqlite(input)
}

/// `"yes"` for a flag set to 1, nothing otherwise.
fn yes(v: Option<i64>) -> Option<String> {
    (v == Some(1)).then(|| "yes".into())
}

/// A property list's number as an integer (a real is cut; an unsigned beyond
/// `i64` keeps its bits).
fn plist_int(v: Option<&Plist>) -> Option<i64> {
    match v? {
        Plist::Integer(i) => i.as_signed().or_else(|| i.as_unsigned().map(|u| u as i64)),
        Plist::Real(r) => Some(*r as i64),
        _ => None,
    }
}

fn text_of(r: &BTreeMap<String, Value>, col: &str) -> Option<String> {
    match r.get(col)? {
        Value::Text(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn int_of(r: &BTreeMap<String, Value>, col: &str) -> Option<i64> {
    r.get(col)?.as_int()
}

fn real_of(r: &BTreeMap<String, Value>, col: &str) -> Option<f64> {
    r.get(col)?.as_f64()
}
