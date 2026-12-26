//! The Android catalogue: what an Android phone's system keeps outside its
//! applications' own stores (those are the messengers' and the phone's). A
//! file is told by the paths of Android's data partition (`/data/system/`,
//! `/data/misc/`, a provider's `databases/`), so another platform's rules
//! never take its name.
//!
//! Formats read here are those of Android 10 to 13; from Android 12 the system's
//! XML files are a binary XML (`ABX`, see [`crate::abx`]).

use std::collections::BTreeMap;

use super::{open_sqlite, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::sqlite::rows::{deleted_rows, each_row, int, real, table_rows_up_to, text, Row};
use crate::viewer::xml;

/// Bytes of an XML file read at most.
const MAX_XML: u64 = 64 << 20;
/// Rows of a table read at most (never the readers' smaller default: the
/// newest rows would be lost without a word).
const MAX_ROWS: usize = 2_000_000;
/// Rows handed on at a time for a file that has many (the media index).
const ROWS_PER_PART: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Packages,
    WifiNetworks,
    Bluetooth,
    Accounts,
    Calendar,
    Downloads,
    Media,
    Users,
    Permissions,
    SystemEvents,
    PlayStore,
    Keep,
    ProtonMail,
    GalleryVault,
    CalculatorVault,
    UsageStats,
    Location,
    Battery,
    Secrets,
    NetworkDiagnostics,
}

impl Kind {
    /// The artefacts the file feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Kind::Packages => &["android.packages"],
            Kind::WifiNetworks => &["android.wifi_networks"],
            Kind::Bluetooth => &["android.bluetooth"],
            Kind::Accounts => &["android.accounts"],
            Kind::Calendar => &["android.calendar"],
            Kind::Downloads => &["android.downloads"],
            Kind::Media => &["android.media_files"],
            Kind::Users => &["android.users"],
            Kind::Permissions => &["android.permissions"],
            Kind::SystemEvents => &["android.system_events"],
            Kind::PlayStore => &["android.play_apps"],
            Kind::Keep => &["android.keep_notes"],
            Kind::ProtonMail => &["android.proton_mail"],
            Kind::GalleryVault => &["android.gallery_vault"],
            Kind::CalculatorVault => &["android.calculator_vault"],
            Kind::UsageStats => &["android.app_usage", "android.app_events"],
            Kind::Location => &["android.location_segments", "android.location_points"],
            Kind::Battery => &[
                "android.battery_levels",
                "android.charge_periods",
                "android.clock_changes",
            ],
            Kind::Secrets => &["android.extraction_secrets"],
            Kind::NetworkDiagnostics => &["android.network_measurements"],
        }
    }
}

/// Which Android file `path` is, if any (the content is checked by the reader).
pub fn identify(path: &str) -> Option<Kind> {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    let in_dir = |d: &str| lower.contains(d);
    Some(match name {
        // `/data/system/`, or `/system/` of the data partition opened alone.
        "packages.xml" if in_dir("/system/packages.xml") => Kind::Packages,
        // Android 11 moved it into the Wi-Fi module's data.
        "wificonfigstore.xml"
            if in_dir("/misc/wifi/") || in_dir("/misc/apexdata/com.android.wifi/") =>
        {
            Kind::WifiNetworks
        }
        "bt_config.conf" if in_dir("/misc/bluedroid/") => Kind::Bluetooth,
        "accounts_ce.db" if in_dir("/system_ce/") => Kind::Accounts,
        "calendar.db" if in_dir("/com.android.providers.calendar/databases/") => Kind::Calendar,
        "downloads.db" if in_dir("/com.android.providers.downloads/databases/") => Kind::Downloads,
        "external.db" if in_dir("providers.media") && in_dir("/databases/") => Kind::Media,
        "runtime-permissions.xml"
            if in_dir("/system/users/") || in_dir("/com.android.permission/") =>
        {
            Kind::Permissions
        }
        "localappstate.db" if in_dir("/com.android.vending/databases/") => Kind::PlayStore,
        "keep.db" if in_dir("/com.google.android.keep/databases/") => Kind::Keep,
        "db-mail" if in_dir("/ch.protonmail.android/databases/") => Kind::ProtonMail,
        // GalleryVault's own database, kept disguised beside its hidden files.
        "gv_db.dat" if in_dir("/.galleryvault_donotdelete_") && in_dir("/backup/") => {
            Kind::GalleryVault
        }
        "note_contact.db" if in_dir("/com.calculator.lock.hide.photo.video/databases/") => {
            Kind::CalculatorVault
        }
        "odlh-storage.db" if in_dir("/com.google.android.gms/databases/") => Kind::Location,
        "secrets.json" if in_dir("/extra/secrets/") => Kind::Secrets,
        "networkdiagnostic_database_secure"
            if in_dir("/com.samsung.android.networkdiagnostic/databases/") =>
        {
            Kind::NetworkDiagnostics
        }
        _ if is_user_file(&lower, name) => Kind::Users,
        _ if is_dropbox_entry(&lower, name) => Kind::SystemEvents,
        _ if is_usage_file(&lower, name) => Kind::UsageStats,
        _ if battery::is_battery_file(&lower) => Kind::Battery,
        _ => return None,
    })
}

/// `system/users/<n>.xml`: one file per Android user.
fn is_user_file(lower: &str, name: &str) -> bool {
    name.strip_suffix(".xml")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && lower.ends_with(&format!("/system/users/{name}"))
}

/// `system/dropbox/<tag>@<ms>.<ext>`: an event the system logged.
fn is_dropbox_entry(lower: &str, name: &str) -> bool {
    lower.contains("/system/dropbox/")
        && name.rsplit_once('@').is_some_and(|(tag, rest)| {
            !tag.is_empty() && rest.starts_with(|c: char| c.is_ascii_digit())
        })
}

/// `usagestats/<n>/<daily|weekly|monthly|yearly>/<begin>` (Android 9 and 10), or
/// `usagestats/<daily|...>/<begin>` in the user's `system_ce/<n>/` (later).
fn is_usage_file(lower: &str, name: &str) -> bool {
    let mut up = lower.rsplit('/');
    let (_, interval, above, beyond) = (up.next(), up.next(), up.next(), up.next());
    let numbered =
        |s: Option<&str>| s.is_some_and(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit()));
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_digit())
        && matches!(interval, Some("daily" | "weekly" | "monthly" | "yearly"))
        && ((numbered(above) && beyond == Some("usagestats")) || above == Some("usagestats"))
}

/// The Android user a file belongs to (`system_ce/<n>/`, `user/<n>/`,
/// `media/<n>/`...): 0, a second user's or a work profile's number; none for
/// the device's own files (`system/packages.xml`, Wi-Fi).
pub fn user_of(path: &str) -> Option<String> {
    let lower = path.to_lowercase().replace('\\', "/");
    const PER_USER: [&str; 9] = [
        "/usagestats/",
        "/system/users/",
        "/system_ce/",
        "/system_de/",
        "/misc_ce/",
        "/misc_de/",
        "/user_de/",
        "/user/",
        "/media/",
    ];
    // The folder nearest the file tells (one above the extraction never
    // does); `data/data/` is user 0's applications.
    let numbered = PER_USER.iter().filter_map(|folder| {
        let at = lower.rfind(folder)?;
        let (n, _) = lower[at + folder.len()..].split_once('/')?;
        Some((at, n.parse::<u32>().ok()?))
    });
    let user_0 = lower.rfind("/data/data/").map(|at| (at, 0));
    numbered
        .chain(user_0)
        .max_by_key(|(at, _)| *at)
        .map(|(_, n)| n.to_string())
}

/// The rows of one file, all at once.
#[cfg(test)]
pub fn read(kind: Kind, input: &Input) -> Result<Vec<NewArtifact>, String> {
    let mut all = Vec::new();
    let rest = read_parts(kind, input, &mut |rows| all.extend(rows))?;
    all.extend(rest);
    Ok(all)
}

/// [`read`], a file with many rows (the media index) handing them on through
/// `part` as they are read, the rest returned.
pub fn read_parts(
    kind: Kind,
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    match kind {
        Kind::Packages => packages(input),
        Kind::WifiNetworks => wifi_networks(input),
        Kind::Bluetooth => bluetooth(input),
        Kind::Accounts => accounts(input),
        Kind::Calendar => calendar(input),
        Kind::Downloads => downloads(input),
        Kind::Media => media(input, part),
        Kind::Users => users(input),
        Kind::Permissions => permissions(input),
        Kind::SystemEvents => system_events(input),
        Kind::PlayStore => play_apps(input),
        Kind::Keep => keep_notes(input),
        Kind::ProtonMail => proton_mail(input),
        Kind::GalleryVault => gallery_vault(input),
        Kind::CalculatorVault => calculator_vault(input),
        Kind::UsageStats => usage::usage_stats(input, part),
        Kind::Location => usage::location_segments(input, part),
        Kind::Battery => battery::read(input),
        Kind::Secrets => secrets::secrets(input),
        Kind::NetworkDiagnostics => secrets::network(input),
    }
}

use super::{put, put_number, row, whole_file};
use crate::util::{unix_millis_text as millis, unix_seconds_text as seconds};

/// The XML file of `input` parsed; Android 12 and later write a binary XML
/// (`ABX`), read through [`crate::abx`].
fn xml_root(input: &Input) -> Option<xml::El> {
    let bytes = whole_file(input, MAX_XML)?;
    if crate::abx::is_abx(&bytes) {
        return xml::parse(&crate::abx::to_xml(&bytes)?).ok();
    }
    xml::parse(&bytes).ok()
}

fn yes(b: bool) -> Option<String> {
    b.then(|| "yes".into())
}

// --- installed applications -----------------------------------------------------

/// `packages.xml`: one `<package>` per installed application. `it` (first
/// install), `ut` (last update) and `ft` (the package file's time) are
/// milliseconds in hexadecimal.
fn packages(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(root) = xml_root(input) else {
        return Ok(Vec::new());
    };
    let hex = |p: &xml::El, a: &str| i64::from_str_radix(p.attr(a)?, 16).ok().and_then(millis);
    let mut rows = Vec::new();
    for p in root.children_named("package") {
        let Some(name) = p.attr("name") else {
            continue;
        };
        let mut a = row("android.packages");
        let installed = hex(p, "it");
        let updated = hex(p, "ut");
        a.occurred = updated.clone().or_else(|| installed.clone());
        a.title = Some(name.to_string());
        put(&mut a, "package", Some(name.to_string()));
        put_number(
            &mut a,
            "version_code",
            p.attr("version").and_then(|v| v.parse().ok()),
        );
        put(&mut a, "installer", p.attr("installer").map(String::from));
        put(&mut a, "first_installed", installed);
        put(&mut a, "last_updated", updated);
        put(&mut a, "package_file_time", hex(p, "ft"));
        put(&mut a, "package_dir", p.attr("codePath").map(String::from));
        // FLAG_SYSTEM is the first public flag.
        let flags: i64 = p
            .attr("publicFlags")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        put(&mut a, "system", yes(flags & 1 != 0));
        put_number(&mut a, "uid", p.attr("userId").and_then(|v| v.parse().ok()));
        rows.push(a);
    }
    Ok(rows)
}

// --- Wi-Fi ---------------------------------------------------------------------

/// `WifiConfigStore.xml`: the networks the phone joined, with the pass phrase
/// it keeps in the clear.
fn wifi_networks(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(root) = xml_root(input) else {
        return Ok(Vec::new());
    };
    let mut configs = Vec::new();
    root.find_all("WifiConfiguration", &mut configs);
    let mut rows = Vec::new();
    for c in configs {
        // Every value of the configuration by name: a string's text, or the
        // `value` of an int, a long or a boolean.
        let values: BTreeMap<&str, String> = c
            .elements()
            .filter_map(|e| {
                let key = e.attr("name")?;
                let v = if e.name == "string" {
                    e.text()
                } else {
                    e.attr("value")?.to_string()
                };
                Some((key, v))
            })
            .collect();
        let get = |k: &str| values.get(k).filter(|v| !v.is_empty()).cloned();
        // Android wraps a name in one pair of quotes (a hex name has none); a
        // quote of the name itself stays.
        let unquote = |s: String| match s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            Some(inner) => inner.to_string(),
            None => s,
        };
        let Some(ssid) = get("SSID").map(unquote) else {
            continue;
        };
        let mut a = row("android.wifi_networks");
        let last = get("LAST_HAS_INTERNET_TS")
            .and_then(|v| v.parse().ok())
            .and_then(millis);
        a.occurred = last.clone();
        a.title = Some(ssid.clone());
        put(&mut a, "ssid", Some(ssid.clone()));
        // `"name"WPA_PSK`: the security follows the quoted name.
        put(
            &mut a,
            "security",
            get("ConfigKey")
                .and_then(|k| k.rsplit_once('"').map(|(_, s)| s.to_string()).or(Some(k))),
        );
        // A pass phrase is stored in quotes (`"secret phrase"`), a raw key as
        // 64 hex digits without: the phrase is the password, without them.
        put(&mut a, "password", get("PreSharedKey").map(unquote));
        put(
            &mut a,
            "hidden",
            yes(get("HiddenSSID").as_deref() == Some("true")),
        );
        put(&mut a, "last_internet", last);
        put(&mut a, "created", get("CreationTime"));
        put_number(
            &mut a,
            "associations",
            get("NumAssociation").and_then(|v| v.parse().ok()),
        );
        put(&mut a, "created_by", get("CreatorName"));
        put(&mut a, "mac_address", get("RandomizedMacAddress"));
        put(&mut a, "bssid", get("BSSID"));
        // The router's address: it places the phone where the network is.
        put(&mut a, "gateway_mac", get("DefaultGwMacAddress"));
        rows.push(a);
    }
    Ok(rows)
}

// --- Bluetooth -----------------------------------------------------------------

/// `bt_config.conf`: an INI file, one `[address]` section per device seen.
fn bluetooth(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(bytes) = whole_file(input, MAX_XML) else {
        return Ok(Vec::new());
    };
    let text_all = String::from_utf8_lossy(&bytes);
    let mut sections: Vec<(String, BTreeMap<String, String>)> = Vec::new();
    for line in text_all.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.to_string(), BTreeMap::new()));
        } else if let (Some((_, values)), Some((k, v))) =
            (sections.last_mut(), line.split_once('='))
        {
            values.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let mut rows = Vec::new();
    for (address, values) in sections {
        // A device's section is named by its address; the others are the file's.
        if address.matches(':').count() != 5 {
            continue;
        }
        let mut a = row("android.bluetooth");
        let seen = values
            .get("Timestamp")
            .and_then(|v| v.parse().ok())
            .and_then(seconds);
        a.occurred = seen.clone();
        a.title = values.get("Name").cloned();
        put(&mut a, "name", values.get("Name").cloned());
        put(&mut a, "address", Some(address));
        put(&mut a, "bt_last_seen", seen);
        // 1 classic, 2 low energy, 3 both.
        put(
            &mut a,
            "type",
            values.get("DevType").map(|t| match t.as_str() {
                "1" => "classic".to_string(),
                "2" => "low energy".to_string(),
                "3" => "classic and low energy".to_string(),
                other => other.to_string(),
            }),
        );
        put(&mut a, "class", values.get("DevClass").cloned());
        put(&mut a, "manufacturer", values.get("Manufacturer").cloned());
        put(
            &mut a,
            "paired",
            yes(values.contains_key("LinkKey") || values.contains_key("LE_KEY_PENC")),
        );
        rows.push(a);
    }
    Ok(rows)
}

// --- accounts ------------------------------------------------------------------

/// `accounts_ce.db`: the accounts the phone is signed in to.
fn accounts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    // Counted as they are read: the tokens themselves are never held.
    let mut tokens: BTreeMap<i64, i64> = BTreeMap::new();
    each_row(&db, "authtokens", Some("_id"), MAX_ROWS, &mut |r| {
        if let Some(account) = int(&r, "accounts_id") {
            *tokens.entry(account).or_default() += 1;
        }
    });
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "accounts", Some("_id"), MAX_ROWS) {
        let (Some(id), Some(name)) = (int(&r, "_id"), text(&r, "name")) else {
            continue;
        };
        let mut a = row("android.accounts");
        a.title = Some(name.clone());
        put(&mut a, "name", Some(name));
        put(&mut a, "type", text(&r, "type"));
        put(
            &mut a,
            "has_password",
            yes(text(&r, "password").is_some_and(|p| !p.is_empty())),
        );
        put_number(&mut a, "tokens", tokens.get(&id).copied());
        rows.push(a);
    }
    Ok(rows)
}

// --- calendar ------------------------------------------------------------------

/// `calendar.db` of the calendar provider: the events, with the calendar each
/// belongs to.
fn calendar(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let calendars: BTreeMap<i64, String> =
        table_rows_up_to(&db, "Calendars", Some("_id"), MAX_ROWS)
            .iter()
            .filter_map(|r| {
                let name = text(r, "calendar_displayName").or_else(|| text(r, "name"))?;
                let account = text(r, "account_name");
                Some((
                    int(r, "_id")?,
                    match account {
                        Some(a) if a != name => format!("{name} ({a})"),
                        _ => name,
                    },
                ))
            })
            .collect();
    let build = |r: &Row| {
        let mut a = row("android.calendar");
        let start = int(r, "dtstart").and_then(millis);
        a.occurred = start.clone();
        a.title = text(r, "title");
        put(
            &mut a,
            "calendar_name",
            int(r, "calendar_id").and_then(|c| calendars.get(&c).cloned()),
        );
        put(&mut a, "title", text(r, "title"));
        put(&mut a, "start", start);
        put(&mut a, "end", int(r, "dtend").and_then(millis));
        put(&mut a, "all_day", yes(int(r, "allDay") == Some(1)));
        put(&mut a, "location", text(r, "eventLocation"));
        put(&mut a, "description", text(r, "description"));
        put(&mut a, "organizer", text(r, "organizer"));
        put(&mut a, "recurrence", text(r, "rrule"));
        put(&mut a, "is_deleted", yes(int(r, "deleted") == Some(1)));
        a
    };
    let mut rows: Vec<NewArtifact> = table_rows_up_to(&db, "Events", Some("_id"), MAX_ROWS)
        .iter()
        .map(build)
        .collect();
    // What was removed from the file and is still in it (not the events the
    // provider only flagged `deleted`: those are rows, and say so).
    for (r, origin) in deleted_rows(&db, "Events", Some("_id"), MAX_ROWS) {
        let mut a = build(&r);
        put(&mut a, "deleted", Some(origin.to_string()));
        rows.push(a);
    }
    Ok(rows)
}

// --- downloads and media -------------------------------------------------------

/// `downloads.db` of the download manager.
fn downloads(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let build = |r: &Row| {
        let mut a = row("android.downloads");
        let when = int(r, "lastmod").and_then(millis);
        a.occurred = when.clone();
        a.title = text(r, "title").or_else(|| text(r, "uri"));
        put(&mut a, "title", text(r, "title"));
        put(&mut a, "uri", text(r, "uri"));
        put(&mut a, "file", text(r, "_data"));
        put(&mut a, "mime_type", text(r, "mimetype"));
        put_number(&mut a, "size", int(r, "total_bytes"));
        put_number(&mut a, "status", int(r, "status"));
        put(&mut a, "download_modified", when);
        put(&mut a, "referer", text(r, "referer"));
        put(&mut a, "application", text(r, "notificationpackage"));
        a
    };
    let mut rows: Vec<NewArtifact> = table_rows_up_to(&db, "downloads", Some("_id"), MAX_ROWS)
        .iter()
        .map(build)
        .collect();
    // What was deleted and is still in the file, after the rows that are there.
    for (r, origin) in deleted_rows(&db, "downloads", Some("_id"), MAX_ROWS) {
        let mut a = build(&r);
        put(&mut a, "deleted", Some(origin.to_string()));
        rows.push(a);
    }
    Ok(rows)
}

/// `external.db` of the media provider: every file the phone indexed on its
/// storage, with when it was taken and where. Folders are left out.
fn media(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let build = |r: &Row| -> Option<NewArtifact> {
        // A folder is `format` 12289.
        if int(r, "format") == Some(12289) {
            return None;
        }
        let path = text(r, "_data")?;
        let mut a = row("android.media_files");
        let taken = int(r, "datetaken").and_then(millis);
        let added = int(r, "date_added").and_then(seconds);
        let modified = int(r, "date_modified").and_then(seconds);
        a.occurred = taken
            .clone()
            .or_else(|| added.clone())
            .or_else(|| modified.clone());
        a.title = text(r, "_display_name").or_else(|| path.rsplit('/').next().map(String::from));
        put(&mut a, "media_path", Some(path));
        put(&mut a, "name", text(r, "_display_name"));
        put(&mut a, "type", media_type(r));
        put(&mut a, "mime_type", text(r, "mime_type"));
        put_number(&mut a, "size", int(r, "_size"));
        put(&mut a, "taken", taken);
        put(&mut a, "added", added);
        put(&mut a, "media_modified", modified);
        put(&mut a, "latitude", coordinate(r, "latitude"));
        put(&mut a, "longitude", coordinate(r, "longitude"));
        put_number(&mut a, "width", int(r, "width").filter(|w| *w > 0));
        put_number(&mut a, "height", int(r, "height").filter(|h| *h > 0));
        put_number(&mut a, "duration_ms", int(r, "duration").filter(|d| *d > 0));
        put(&mut a, "folder", text(r, "bucket_display_name"));
        put(&mut a, "owner", text(r, "owner_package_name"));
        Some(a)
    };
    let mut rows = Vec::new();
    each_row(&db, "files", Some("_id"), MAX_ROWS, &mut |file| {
        rows.extend(build(&file));
        if rows.len() >= ROWS_PER_PART {
            part(std::mem::take(&mut rows));
        }
    });
    // The entries deleted from the index and still in the file: the files the
    // phone once held.
    for (r, origin) in deleted_rows(&db, "files", Some("_id"), MAX_ROWS) {
        if let Some(mut a) = build(&r) {
            put(&mut a, "deleted", Some(origin.to_string()));
            rows.push(a);
        }
    }
    Ok(rows)
}

fn media_type(r: &Row) -> Option<String> {
    Some(
        match int(r, "media_type")? {
            1 => "image",
            2 => "audio",
            3 => "video",
            4 => "playlist",
            _ => return None,
        }
        .to_string(),
    )
}

/// A coordinate, none for zero (an unset one).
fn coordinate(r: &Row, col: &str) -> Option<String> {
    real(r, col)
        .filter(|v| *v != 0.0 && v.is_finite())
        .map(|v| format!("{v:.6}"))
}

// --- users, permissions, system events ------------------------------------------

/// `system/users/<n>.xml`: an Android user (the owner, a second user, a work
/// profile) with when it was created and last signed in.
fn users(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(root) = xml_root(input) else {
        return Ok(Vec::new());
    };
    if root.name != "user" {
        return Ok(Vec::new());
    }
    let number = |a: &str| root.attr(a).and_then(|v| v.parse::<i64>().ok());
    // 0 is an unset time (the owner is created with the device).
    let time = |a: &str| number(a).filter(|v| *v > 0).and_then(millis);
    let mut a = row("android.users");
    let last = time("lastLoggedIn");
    a.occurred = last.clone().or_else(|| time("created"));
    let name = root
        .child("name")
        .map(|n| n.text())
        .filter(|n| !n.is_empty());
    a.title = name.clone().or_else(|| root.attr("id").map(String::from));
    put(&mut a, "name", name);
    put_number(&mut a, "user_number", number("id"));
    put_number(&mut a, "user_serial", number("serialNumber"));
    put(&mut a, "user_created", time("created"));
    put(&mut a, "user_last_login", last);
    put_number(&mut a, "user_flags", number("flags"));
    put(
        &mut a,
        "build_fingerprint",
        root.attr("lastLoggedInFingerprint").map(String::from),
    );
    Ok(vec![a])
}

/// `runtime-permissions.xml`: what each application was granted or denied of the
/// permissions the user decides on (camera, location, contacts...).
fn permissions(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(root) = xml_root(input) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    // An application, or the group of applications sharing a user id.
    for owner in root
        .elements()
        .filter(|e| matches!(e.name.as_str(), "pkg" | "package" | "shared-user"))
    {
        let Some(package) = owner.attr("name") else {
            continue;
        };
        // `item` before Android 11, `permission` since.
        for item in owner
            .elements()
            .filter(|e| e.name == "item" || e.name == "permission")
        {
            let Some(permission) = item.attr("name") else {
                continue;
            };
            if rows.len() >= MAX_ROWS {
                return Ok(rows);
            }
            let mut a = row("android.permissions");
            // A package holds each permission once: the pair is its identity in
            // the file, so tagging one does not tag every app with that permission.
            a.origin_locator = Some(format!("{package} {permission}"));
            a.title = Some(permission.to_string());
            put(&mut a, "package", Some(package.to_string()));
            put(&mut a, "permission", Some(permission.to_string()));
            // Android's own parser: a missing `granted` attribute means granted,
            // and the value is read case-insensitively (`Boolean.parseBoolean`).
            let granted = match item.attr("granted") {
                None => true,
                Some(v) => v.eq_ignore_ascii_case("true"),
            };
            put(
                &mut a,
                "granted",
                Some(if granted { "yes" } else { "no" }.into()),
            );
            // Hexadecimal, as stored.
            put(
                &mut a,
                "permission_flags",
                item.attr("flags").map(String::from),
            );
            rows.push(a);
        }
    }
    Ok(rows)
}

/// Characters of a system event's text kept.
const MAX_EVENT_TEXT: usize = 4_000;

/// `system/dropbox/<tag>@<ms>.txt`: the system's log of boots, crashes and
/// other events, the tag and the time in the file's name.
fn system_events(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let name = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let Some((tag, rest)) = name.rsplit_once('@') else {
        return Ok(Vec::new());
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let when = digits.parse::<i64>().ok().and_then(millis);
    // A `.dat` entry (a protobuf tombstone) is binary: it has no text to show.
    let body = (!name.contains(".dat"))
        .then(|| whole_file(input, 1 << 20))
        .flatten()
        .map(|b| String::from_utf8_lossy(&b).into_owned());
    let process = body.as_deref().and_then(|b| {
        b.lines()
            .find_map(|l| l.strip_prefix("Process: "))
            .map(|p| p.trim().to_string())
    });
    let mut a = row("android.system_events");
    a.occurred = when.clone();
    a.title = Some(tag.to_string());
    put(&mut a, "event_tag", Some(tag.to_string()));
    put(&mut a, "event_time", when);
    put(&mut a, "process", process);
    put(
        &mut a,
        "details",
        body.map(|b| b.trim().chars().take(MAX_EVENT_TEXT).collect::<String>())
            .filter(|b| !b.is_empty()),
    );
    Ok(vec![a])
}

// --- Google Play Store and Keep ---------------------------------------------------

/// `localappstate.db` of the Play Store: the applications it knows of on the
/// phone, with when each was first downloaded and for which account.
fn play_apps(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "appstate", None, MAX_ROWS) {
        let Some(package) = text(&r, "package_name") else {
            continue;
        };
        let mut a = row("android.play_apps");
        // 0 is an unset time.
        let time = |col: &str| int(&r, col).filter(|v| *v > 0).and_then(millis);
        let first = time("first_download_ms");
        let updated = time("last_update_timestamp_ms");
        a.occurred = updated.clone().or_else(|| first.clone());
        a.title = text(&r, "title").or_else(|| Some(package.clone()));
        put(&mut a, "package", Some(package));
        put(&mut a, "title", text(&r, "title"));
        put(&mut a, "play_account", text(&r, "account"));
        put(&mut a, "first_download", first);
        put(&mut a, "play_updated", updated);
        put(
            &mut a,
            "auto_update",
            yes(int(&r, "auto_update") == Some(1)),
        );
        put_number(&mut a, "installer_state", int(&r, "installer_state"));
        rows.push(a);
    }
    Ok(rows)
}

/// Characters of a note kept.
const MAX_NOTE_TEXT: usize = 64_000;

/// `keep.db` of Google Keep: the notes and lists. A note's text is in the
/// search index (which also keeps the text of notes since deleted, listed with
/// `is_deleted`); a list's items are joined one per line (a ticked one marked
/// `[x]`) when the list table has them.
fn keep_notes(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let mut items: BTreeMap<i64, Vec<(i64, String)>> = BTreeMap::new();
    each_row(&db, "list_item", Some("_id"), MAX_ROWS, &mut |r| {
        if int(&r, "is_deleted") == Some(1) {
            return;
        }
        let (Some(parent), Some(line)) = (int(&r, "list_parent_id"), text(&r, "text")) else {
            return;
        };
        let line = if int(&r, "is_checked") == Some(1) {
            format!("[x] {line}")
        } else {
            line
        };
        items
            .entry(parent)
            .or_default()
            .push((int(&r, "order_in_parent").unwrap_or(0), line));
    });
    // The index's rows are keyed by the note's id (FTS4's `docid`).
    let mut indexed: BTreeMap<i64, String> = BTreeMap::new();
    each_row(
        &db,
        "text_search_note_content_content",
        Some("docid"),
        MAX_ROWS,
        &mut |r| {
            if let (Some(id), Some(t)) = (int(&r, "docid"), text(&r, "c0text")) {
                indexed.insert(id, t.chars().take(MAX_NOTE_TEXT).collect());
            }
        },
    );
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "tree_entity", Some("_id"), MAX_ROWS) {
        let Some(id) = int(&r, "_id") else {
            continue;
        };
        let title = text(&r, "title");
        let mut lines = items.remove(&id).unwrap_or_default();
        lines.sort_by_key(|(order, _)| *order);
        let listed: String = lines
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n")
            .chars()
            .take(MAX_NOTE_TEXT)
            .collect();
        let body = if listed.is_empty() {
            indexed.remove(&id).unwrap_or_default()
        } else {
            indexed.remove(&id);
            listed
        };
        if title.is_none() && body.is_empty() {
            continue;
        }
        let mut a = row("android.keep_notes");
        let created = int(&r, "time_created").filter(|v| *v > 0).and_then(millis);
        let updated = int(&r, "time_last_updated")
            .filter(|v| *v > 0)
            .and_then(millis);
        a.occurred = updated.clone().or_else(|| created.clone());
        a.title = title
            .clone()
            .or_else(|| body.lines().next().map(String::from));
        put(&mut a, "title", title);
        put(&mut a, "note_text", (!body.is_empty()).then_some(body));
        put(&mut a, "note_created", created);
        put(&mut a, "note_updated", updated);
        put(&mut a, "archived", yes(int(&r, "is_archived") == Some(1)));
        put(&mut a, "trashed", yes(int(&r, "is_trashed") == Some(1)));
        put(&mut a, "pinned", yes(int(&r, "is_pinned") == Some(1)));
        put(&mut a, "is_deleted", yes(int(&r, "is_deleted") == Some(1)));
        rows.push(a);
    }
    // What the index still holds of notes that are no longer in the table.
    for (_, body) in indexed {
        let first = body
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(String::from);
        if first.is_none() {
            continue;
        }
        let mut a = row("android.keep_notes");
        a.title = first;
        put(&mut a, "note_text", Some(body));
        put(&mut a, "is_deleted", Some("yes".into()));
        rows.push(a);
    }
    Ok(rows)
}

/// Proton Mail's message flags that tell the direction (Proton's open clients: `RECEIVED = 1`, `SENT = 2`).
const PROTON_RECEIVED: i64 = 1;
const PROTON_SENT: i64 = 2;
/// Characters of a message's body kept when it is not encrypted.
const MAX_MAIL_BODY: usize = 64_000;

/// `db-mail` of Proton Mail (a Room database): every message the application knows of -- the subject,
/// who, when, what it holds -- and **its body, which the application keeps as an OpenPGP message**:
/// opened with the account's keys, which are protected by the mailbox password (the application's own
/// copy of it is sealed by the phone's Keystore). A body that is not OpenPGP is kept as it is.
fn proton_mail(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    // The accounts' own addresses: a message from one of them is a sent one when the flags do not say.
    let mut own: std::collections::HashSet<String> = std::collections::HashSet::new();
    each_row(&db, "AddressEntity", None, MAX_ROWS, &mut |r| {
        if let Some(e) = text(&r, "email") {
            own.insert(e.to_lowercase());
        }
    });
    let mut bodies: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
    each_row(&db, "MessageBodyEntity", None, MAX_ROWS, &mut |r| {
        if let Some(id) = text(&r, "messageId") {
            bodies.insert(
                id,
                (text(&r, "body"), text(&r, "mimeType").unwrap_or_default()),
            );
        }
    });
    let mut attachments: BTreeMap<String, Vec<String>> = BTreeMap::new();
    each_row(&db, "MessageAttachmentEntity", None, MAX_ROWS, &mut |r| {
        if let (Some(m), Some(n)) = (text(&r, "messageId"), text(&r, "name")) {
            let size = int(&r, "size")
                .map(|s| format!(" ({s} bytes)"))
                .unwrap_or_default();
            attachments.entry(m).or_default().push(format!("{n}{size}"));
        }
    });
    // A list of people: `[{"address":…,"name":…}]`, shown as `name <address>`.
    let people = |json: Option<String>| -> Option<String> {
        let v: serde_json::Value = serde_json::from_str(&json?).ok()?;
        let list: Vec<String> = v
            .as_array()?
            .iter()
            .filter_map(|p| {
                let a = p.get("address")?.as_str()?;
                let n = p
                    .get("name")
                    .and_then(|n| n.as_str())
                    .filter(|n| !n.is_empty() && *n != a);
                Some(match n {
                    Some(n) => format!("{n} <{a}>"),
                    None => a.to_string(),
                })
            })
            .collect();
        (!list.is_empty()).then(|| list.join(", "))
    };
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "MessageEntity", None, MAX_ROWS) {
        let id = text(&r, "messageId");
        let mut a = row("android.proton_mail");
        let when = int(&r, "time").filter(|t| *t > 0).and_then(seconds);
        a.occurred = when.clone();
        let subject = text(&r, "subject");
        a.title = subject.clone();
        let sender = text(&r, "sender_address");
        let flags = int(&r, "flags").unwrap_or(0);
        let direction = if flags & PROTON_SENT != 0
            || sender
                .as_ref()
                .is_some_and(|s| own.contains(&s.to_lowercase()))
        {
            "sent"
        } else if flags & PROTON_RECEIVED != 0 {
            "received"
        } else {
            "unknown"
        };
        put(&mut a, "subject", subject);
        put(&mut a, "mail_time", when);
        put(&mut a, "direction", Some(direction.into()));
        let from = match (text(&r, "sender_name").filter(|n| !n.is_empty()), sender) {
            (Some(n), Some(s)) if n != s => Some(format!("{n} <{s}>")),
            (_, s) => s,
        };
        put(&mut a, "sender", from);
        put(&mut a, "recipients", people(text(&r, "toList")));
        put(&mut a, "cc", people(text(&r, "ccList")));
        put(&mut a, "bcc", people(text(&r, "bccList")));
        put(&mut a, "unread", yes(int(&r, "unread") == Some(1)));
        put(
            &mut a,
            "replied",
            yes(int(&r, "isReplied") == Some(1) || int(&r, "isRepliedAll") == Some(1)),
        );
        put(&mut a, "forwarded", yes(int(&r, "isForwarded") == Some(1)));
        put(&mut a, "size", int(&r, "size").map(|s| s.to_string()));
        if let Some(id) = &id {
            put(
                &mut a,
                "attachments",
                attachments.get(id).map(|v| v.join("; ")),
            );
            if let Some((body, mime)) = bodies.get(id) {
                match body.as_deref() {
                    Some(b) if b.trim_start().starts_with("-----BEGIN PGP MESSAGE-----") => {
                        put(
                            &mut a,
                            "body_state",
                            Some("OpenPGP message, not opened".into()),
                        );
                    }
                    Some(b) if !b.is_empty() => {
                        put(&mut a, "body_state", Some(format!("as kept ({mime})")));
                        put(
                            &mut a,
                            "body",
                            Some(b.chars().take(MAX_MAIL_BODY).collect()),
                        );
                    }
                    _ => put(&mut a, "body_state", Some("none kept".into())),
                }
            }
        }
        put(&mut a, "message_id", id);
        rows.push(a);
    }
    Ok(rows)
}

/// GalleryVault's database, `backup/gv_db.dat`: **a disguised file** (a picture's stub, the real bytes
/// scrambled after it -- [`crate::filesystem::embedded::gallery_vault`]) whose plain form is an SQLite
/// database: every file the application hides (its real name, its folder, the path it came from, its size,
/// when it was added), what the user deleted (`recycle_bin_v1`). The hidden files themselves are
/// `files/<xx>/<uuid>`, opened as containers of one element.
fn gallery_vault(input: &Input) -> Result<Vec<NewArtifact>, String> {
    use crate::filesystem::embedded::gallery_vault::{read_tail, Plain};
    let tail = read_tail(input.source.as_ref()).ok_or("not a GalleryVault file")?;
    let plain: std::sync::Arc<dyn crate::datasource::DataSource> =
        std::sync::Arc::new(Plain::new(input.source.clone(), tail, "galleryvault.db"));
    let db = crate::sqlite::Database::open(plain, None).map_err(|e| e.to_string())?;
    let folders: BTreeMap<i64, String> = table_rows_up_to(&db, "folder_v1", Some("_id"), MAX_ROWS)
        .into_iter()
        .filter_map(|r| Some((int(&r, "_id")?, text(&r, "name")?)))
        .collect();
    let mut binned: BTreeMap<i64, String> = BTreeMap::new();
    each_row(&db, "recycle_bin_v1", Some("_id"), MAX_ROWS, &mut |r| {
        if let Some(f) = int(&r, "file_id") {
            binned.insert(f, text(&r, "delete_time").unwrap_or_default());
        }
    });
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "file_v1", Some("_id"), MAX_ROWS) {
        let Some(name) = text(&r, "name") else {
            continue;
        };
        let id = int(&r, "_id").unwrap_or(0);
        let uuid = text(&r, "uuid");
        let mut a = row("android.gallery_vault");
        let added = int(&r, "added_time_utc")
            .filter(|v| *v > 0)
            .and_then(millis);
        a.occurred = added.clone();
        a.title = Some(name.clone());
        put(&mut a, "file_name", Some(name));
        put(
            &mut a,
            "folder",
            int(&r, "folder_id").and_then(|f| folders.get(&f).cloned()),
        );
        put(&mut a, "original_path", text(&r, "original_path"));
        put(&mut a, "mime_type", text(&r, "mime_type"));
        put(&mut a, "size", int(&r, "file_size").map(|s| s.to_string()));
        let (w, h) = (int(&r, "image_width"), int(&r, "image_height"));
        put(
            &mut a,
            "dimensions",
            match (w, h) {
                (Some(w), Some(h)) if w > 0 && h > 0 => Some(format!("{w} x {h}")),
                _ => None,
            },
        );
        put(&mut a, "added", added);
        put(
            &mut a,
            "file_modified",
            int(&r, "file_last_modified_time_utc")
                .filter(|v| *v > 0)
                .and_then(millis),
        );
        put(&mut a, "in_recycle_bin", yes(binned.contains_key(&id)));
        put(
            &mut a,
            "vault_file",
            uuid.as_deref()
                .filter(|u| u.len() >= 2 && u.is_ascii() && !u.contains(['/', '\\']))
                .map(|u| format!("files/{}/{u}", &u[..2])),
        );
        put(&mut a, "uuid", uuid);
        rows.push(a);
    }
    Ok(rows)
}

/// `note_contact.db` of Calculator Lock (`com.calculator.lock.hide.photo.video`, "Sgallery"): a calculator
/// that hides things behind a passcode -- plain SQLite: its notes, contacts, the files it hides
/// (`Hide`: the name it keeps them under and the path they came from; they are in `Pictures/
/// .Calculator_Lock/`, **unchanged**), its browser's history.
fn calculator_vault(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let mut rows = Vec::new();
    let mut add = |item: &str,
                   title: Option<String>,
                   content: Option<String>,
                   path: Option<String>,
                   original: Option<String>,
                   date: Option<String>| {
        if title.is_none() && content.is_none() && path.is_none() {
            return;
        }
        let mut a = row("android.calculator_vault");
        a.title = title.clone().or_else(|| path.clone());
        put(&mut a, "item", Some(item.into()));
        put(&mut a, "title", title);
        put(&mut a, "content", content);
        put(&mut a, "path", path);
        put(&mut a, "original_path", original);
        put(&mut a, "item_date", date);
        rows.push(a);
    };
    each_row(&db, "Note", Some("note_id"), MAX_ROWS, &mut |r| {
        add(
            "note",
            text(&r, "note_title"),
            text(&r, "note_data").map(|t| t.chars().take(MAX_NOTE_TEXT).collect()),
            None,
            None,
            // Written day first (`04-02-2024`), in the phone's own time.
            text(&r, "note_date"),
        );
    });
    each_row(&db, "Contact", Some("contact_id"), MAX_ROWS, &mut |r| {
        add(
            "contact",
            text(&r, "contact_name"),
            text(&r, "contact_number"),
            None,
            None,
            None,
        );
    });
    each_row(&db, "Hide", None, MAX_ROWS, &mut |r| {
        add(
            "hidden file",
            text(&r, "hide_name"),
            None,
            text(&r, "hide_name"),
            text(&r, "hide_path"),
            None,
        );
    });
    each_row(&db, "File", Some("file_id"), MAX_ROWS, &mut |r| {
        add(
            "file",
            text(&r, "file_title"),
            None,
            text(&r, "file_path"),
            text(&r, "file_org_path"),
            text(&r, "file_date"),
        );
    });
    each_row(&db, "History", Some("history_id"), MAX_ROWS, &mut |r| {
        add(
            "web history",
            text(&r, "history_name"),
            text(&r, "history_url"),
            None,
            None,
            text(&r, "history_date"),
        );
    });
    Ok(rows)
}

mod battery;
mod secrets;
mod usage;

#[cfg(test)]
mod tests;
