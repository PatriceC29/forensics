//! Web browsers: what each profile remembers of the pages visited, the files
//! downloaded and the searches made -- the same three artefacts whatever the
//! engine, with the same columns.
//!
//! - **Chromium** (Chrome, Edge, Brave, Opera, Vivaldi...): `History`, an
//!   SQLite file in the profile's folder -- `urls` (address, title),
//!   `visits` (one row per visit: time, transition, duration, the visit it
//!   came from), `downloads` and `downloads_url_chains`. Times are
//!   microseconds since 1601 (UTC).
//! - **Firefox** (and its derivatives, Tor Browser): `places.sqlite`, with
//!   its write-ahead log (recent visits often sit only there) --
//!   `moz_places`, `moz_historyvisits` (microseconds since 1970, UTC) and,
//!   for downloads, `moz_annos` (`downloads/destinationFileURI`,
//!   `downloads/metaData`).
//!
//! - **Opera Touch** (iOS; `browsers/opera.rs`): the Core Data store `Opera_Touch.sqlite`.
//! - **Safari** (macOS, iOS; `browsers/safari.rs`): `History.db` (SQLite, times
//!   in seconds since 2001, UTC), the property lists `Downloads.plist`,
//!   `Bookmarks.plist`, `LastSession.plist` and `RecentlyClosedTabs.plist`, and
//!   `Cookies.binarycookies` (not encrypted).
//!
//! A visit is one row (not a page); the searches are the visits to a search
//! engine's results page, the words read from its address. What was
//! deleted and is still in the file (free pages, free blocks) is carved and
//! marked in the `deleted` column.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value as Json;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::job::room;
use crate::sqlite::{Database, Object, Value};

mod addresses;
pub(crate) mod http_cache;
pub(crate) mod local_storage;
mod opera;
mod profile;
pub(crate) mod safari;
pub(crate) mod site_data;
mod sync;

/// Rows handed on at a time, and rows of a table read at most.
const BATCH: usize = 5_000;
const MAX_ROWS: usize = 5_000_000;
/// Visits remembered to name the page a visit came from (beyond: no name).
const MAX_REMEMBERED: usize = 4_000_000;

/// The engine a profile belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Chromium,
    Firefox,
    Safari,
    OperaTouch,
}

/// `(browser, profile)` of a `History` or `places.sqlite` path, from its
/// original-case path. The layout is not Windows': the same profile folders
/// (`Default`, `Profile 1`, `<id>.default-release`) are on macOS, Linux,
/// Android and iOS, in a folder or an archive added on its own, in a phone
/// extraction -- so a path that tells nothing (`/History` at the root of a
/// folder that *is* the profile) is still a candidate, named `Chromium` with
/// the folder it is in, and the reader decides from the content (a file that
/// is not a browser's database gives nothing). Only a mail client's
/// `places.sqlite` is told by its path.
pub fn identify(path: &str, engine: Engine) -> Option<(String, String)> {
    match engine {
        Engine::Chromium => chromium_identity(path, 1),
        Engine::Firefox => firefox_identity(path),
        Engine::Safari => safari::identity(path),
        Engine::OperaTouch => opera::identity(path),
    }
}

/// `(browser, profile)` of a Chromium file whose profile folder is `up`
/// levels above it (`History`: 1; `Network\Cookies`: 2).
fn chromium_identity(path: &str, up: usize) -> Option<(String, String)> {
    let norm = path.replace('\\', "/");
    let lower = norm.to_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    // The profile's folder, or the volume's root when the file is at the top
    // of a folder added as a volume.
    let profile = parts
        .len()
        .checked_sub(up + 1)
        .map_or("(root)", |i| parts[i]);
    const KNOWN: &[(&str, &str)] = &[
        // Copilot of Windows: its own Chromium profile (`Microsoft\Copilot\User Data`) or its package's
        // WebView2 (`Packages\Microsoft.Copilot_<id>\...\EBWebView`).
        ("microsoft/copilot/", "Copilot"),
        ("/microsoft.copilot_", "Copilot"),
        ("microsoft/edge", "Edge"),
        ("microsoft-edge", "Edge"),
        ("microsoft edge", "Edge"),
        ("com.microsoft.emmx", "Edge (Android)"),
        ("com.google.chrome.ios", "Chrome (iOS)"),
        ("com.google.googlemobile", "Google app (iOS)"),
        ("com.android.chrome", "Chrome (Android)"),
        ("com.chrome.", "Chrome (Android)"),
        ("com.brave.browser", "Brave (Android)"),
        ("com.sec.android.app.sbrowser", "Samsung Internet"),
        ("com.huawei.browser", "Huawei Browser"),
        ("brave-browser", "Brave"),
        ("com.opera.", "Opera (Android)"),
        ("com.google.chrome", "Chrome"),
        ("google chrome", "Chrome"),
        ("bravesoftware", "Brave"),
        ("opera software", "Opera"),
        ("vivaldi", "Vivaldi"),
        ("ccleaner browser", "CCleaner Browser"),
        ("yandexbrowser", "Yandex Browser"),
        ("bromium", "Bromium"),
        ("google/chrome", "Chrome"),
        ("google-chrome", "Chrome"),
        ("chromium", "Chromium"),
        ("ebwebview", "Edge WebView2"),
        ("acrocef", "Adobe Acrobat (CEF)"),
        ("skype", "Skype"),
    ];
    let browser = KNOWN
        .iter()
        .find(|(part, _)| lower.contains(part))
        .map(|(_, name)| name.to_string())
        // The folder above `User Data`, else the one above the profile.
        .or_else(|| {
            let at = parts
                .iter()
                .position(|p| p.eq_ignore_ascii_case("user data"))?;
            parts.get(at.checked_sub(1)?).map(|s| s.to_string())
        })
        .unwrap_or_else(|| "Chromium".into());
    Some((browser, profile.to_string()))
}

/// `Session_13344473600000000`, `Tabs_...`, and the older `Current Session`,
/// `Last Session`, `Current Tabs`, `Last Tabs` (lower case).
fn is_chromium_session(name: &str) -> bool {
    matches!(
        name,
        "current session" | "last session" | "current tabs" | "last tabs"
    ) || name
        .strip_prefix("session_")
        .or_else(|| name.strip_prefix("tabs_"))
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn firefox_identity(path: &str) -> Option<(String, String)> {
    let norm = path.replace('\\', "/");
    let lower = norm.to_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let mut parent = parts.len().checked_sub(2).map_or("(root)", |i| parts[i]);
    // The session backups (and Firefox for iOS's windows and tabs) sit one folder
    // below the profile.
    if [
        "sessionstore-backups",
        "window-data",
        "window-data-backup",
        "tab-session-data",
    ]
    .iter()
    .any(|f| parent.eq_ignore_ascii_case(f))
    {
        parent = parts.len().checked_sub(3).map_or("(root)", |i| parts[i]);
    }
    // `<profile>/cache2/entries/<file>`.
    if parent.eq_ignore_ascii_case("entries") && lower.contains("/cache2/entries/") {
        parent = parts.len().checked_sub(4).map_or("(root)", |i| parts[i]);
    }
    // `<profile>/storage/default/<origin>/{ls,idb,cache}/<file>`.
    if ["ls", "idb", "cache"]
        .iter()
        .any(|f| parent.eq_ignore_ascii_case(f))
        && lower.contains("/storage/default/")
    {
        parent = parts.len().checked_sub(6).map_or("(root)", |i| parts[i]);
    }
    if lower.contains("/thunderbird/") || lower.contains("/messagerie/") {
        return None;
    }
    // Firefox for Android keeps its history and tabs in the app's `files/`
    // (application-services), beside `files/mozilla/<profile>/`.
    if parent.eq_ignore_ascii_case("files") && lower.contains("/org.mozilla.") {
        parent = "default";
    }
    let browser = [
        // Firefox for iOS: `<app group>/profile.profile/places.db`.
        ("org.mozilla.ios", "Firefox (iOS)"),
        // Firefox for Android (Fenix), its beta and nightly, Focus.
        ("org.mozilla.firefox_beta", "Firefox Beta (Android)"),
        ("org.mozilla.fenix", "Firefox Nightly (Android)"),
        ("org.mozilla.focus", "Firefox Focus (Android)"),
        ("org.mozilla.firefox", "Firefox (Android)"),
        ("org.torproject.torbrowser", "Tor Browser (Android)"),
        ("tor browser", "Tor Browser"),
        ("torbrowser", "Tor Browser"),
        ("waterfox", "Waterfox"),
        ("librewolf", "LibreWolf"),
    ]
    .iter()
    .find(|(part, _)| lower.contains(part))
    .map_or("Firefox", |(_, name)| name);
    Some((browser.to_string(), parent.to_string()))
}

/// What a profile's other files hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data {
    Bookmarks,
    Cookies,
    Forms,
    Logins,
    Extensions,
    Sessions,
    /// Safari's `Downloads.plist` (the other engines keep theirs in the history).
    Downloads,
    /// What the profile says of itself: `Preferences`, `Secure Preferences`,
    /// `Local State` (Chromium), `prefs.js` (Firefox).
    Profile,
    /// The most visited sites (Chromium's `Top Sites`).
    TopSites,
    /// What was typed in the address bar (Chromium's `Shortcuts` and
    /// `Network Action Predictor`).
    Typed,
    /// The pages a browser fetched an icon for (`Favicons`, `favicons.sqlite`).
    Favicons,
    /// What sites kept (`localStorage`): Chromium's `Local Storage/leveldb`
    /// (by its `CURRENT`), Firefox's `webappsstore.sqlite` and `ls/data.sqlite`.
    LocalStorage,
    /// A site's IndexedDB: Chromium's `IndexedDB/<origin>.indexeddb.leveldb`
    /// (by its `CURRENT`), Firefox's `storage/default/<origin>/idb/*.sqlite`.
    IndexedDb,
    /// The responses a site's service worker put aside: Chromium's
    /// `Service Worker/CacheStorage` entries, Firefox's `cache/caches.sqlite`.
    CacheStorage,
    /// What the browser kept of the pages it fetched: Chromium's
    /// `Cache_Data` (`data_1` of the block files, or one `<16 hex>_0` a
    /// response), Firefox's `cache2/entries`.
    HttpCache,
    /// A Chromium profile's sync store (`Sync Data/LevelDB`, by its `CURRENT`):
    /// the account's devices, their open tabs.
    Sync,
    /// Huawei Browser's own database (`huawei_browser.db`): its visits,
    /// searches and bookmarks (its web view's are Chromium's).
    Huawei,
}

impl Data {
    /// The artefact the file feeds.
    pub fn kind(self) -> &'static str {
        match self {
            Data::Bookmarks => "browsers.bookmarks",
            Data::Cookies => "browsers.cookies",
            Data::Forms => "browsers.forms",
            Data::Logins => "browsers.logins",
            Data::Extensions => "browsers.extensions",
            Data::Sessions => "browsers.sessions",
            Data::Downloads => "browsers.downloads",
            Data::Profile => "browsers.profile",
            Data::TopSites => "browsers.topsites",
            Data::Typed => "browsers.typed",
            Data::Favicons => "browsers.favicons",
            Data::LocalStorage => "browsers.local_storage",
            Data::IndexedDb => "browsers.indexeddb",
            Data::CacheStorage => "browsers.cache_storage",
            Data::HttpCache => "browsers.http_cache",
            Data::Sync => "browsers.sync_devices",
            Data::Huawei => "browsers.history",
        }
    }
}

/// SQL `LIKE` patterns of the files of a browser that carry embedded elements
/// (the files a site kept, the bodies of its caches): what "Navigateurs web"
/// includes itself when asked ([`carries_elements`] says which of them are).
pub const ELEMENT_PREFILTERS: &[&str] = &[
    "%/local storage/leveldb/%.ldb",
    "%/local storage/leveldb/%.log",
    "%/webappsstore.sqlite",
    "%/ls/data.sqlite",
    "%/domstore/%.xml",
    "%/service worker/cachestorage/%_0",
    "%/cache/morgue/%.final",
    "%/cache_data/%_0",
    "%/cache/%_0",
    "%/cache2/entries/%",
];

/// Whether the file at `path` is a browser's that may carry embedded elements:
/// a file of a site's local storage, a response of its Cache Storage, a body of
/// the HTTP cache (`filesystem::embedded`'s readers decide on the bytes).
pub fn carries_elements(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let Some(&name) = parts.last() else {
        return false;
    };
    let parent = parts.len().checked_sub(2).map_or("", |i| parts[i]);
    let grand = parts.len().checked_sub(3).map_or("", |i| parts[i]);
    let leveldb_file = name.len() == 10
        && (name.ends_with(".ldb") || name.ends_with(".log"))
        && name[..6].bytes().all(|c| c.is_ascii_digit());
    (leveldb_file
        && parent == "leveldb"
        && grand == "local storage"
        && !norm.contains("/storage/ext/"))
        || name == "webappsstore.sqlite"
        || (name == "data.sqlite" && parent == "ls")
        || (name.ends_with(".xml") && norm.contains("/domstore/"))
        || (name.ends_with(".final") && norm.contains("/cache/morgue/"))
        || is_cache_storage_entry(name, &parts)
        || (is_simple_entry(name) && matches!(parent, "cache_data" | "cache"))
        || (name.len() == 40
            && name.bytes().all(|c| c.is_ascii_hexdigit())
            && parent == "entries"
            && grand == "cache2")
}

/// A tab of Chrome for Android: `tab<digits>` in `app_tabs/<n>/` or
/// `app_tabs/custom_tabs/`.
fn is_android_tab(name: &str, parts: &[&str]) -> bool {
    name.strip_prefix("tab")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        && parts.len() >= 3
        && parts[parts.len() - 3].eq_ignore_ascii_case("app_tabs")
}

/// A "simple cache" entry's name: `<16 hex>_0`.
fn is_simple_entry(name: &str) -> bool {
    name.len() == 18 && name.ends_with("_0") && name[..16].bytes().all(|c| c.is_ascii_hexdigit())
}

/// A Cache Storage entry of Chromium: `<16 hex>_0` in
/// `Service Worker/CacheStorage/<origin hash>/<cache>/`.
pub fn is_cache_storage_entry(name: &str, parts: &[&str]) -> bool {
    is_simple_entry(name)
        && parts.len() >= 5
        && parts[parts.len() - 4].eq_ignore_ascii_case("cachestorage")
        && parts[parts.len() - 5].eq_ignore_ascii_case("service worker")
}

/// `(what, engine, browser, profile)` of one of a profile's data files -- the
/// bookmarks, cookies, form entries, saved logins and extensions of Chromium
/// (`Bookmarks`, `Network\Cookies`, `Web Data`, `Login Data`,
/// `Extensions\<id>\<version>\manifest.json`) and of Firefox
/// (`cookies.sqlite`, `formhistory.sqlite`, `logins.json`, `extensions.json`;
/// its bookmarks are in `places.sqlite`).
pub fn identify_data(path: &str) -> Option<(Data, Engine, String, String)> {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.last()?.to_lowercase();
    let parent = parts.len().checked_sub(2).map(|i| parts[i].to_lowercase());
    let chromium = |data, up| {
        let (browser, profile) = chromium_identity(path, up)?;
        Some((data, Engine::Chromium, browser, profile))
    };
    let firefox = |data| {
        let (browser, profile) = firefox_identity(path)?;
        Some((data, Engine::Firefox, browser, profile))
    };
    let safari = |data| {
        let (browser, profile) = safari::identity_data(path)?;
        Some((data, Engine::Safari, browser, profile))
    };
    match name.as_str() {
        // Safari's, told by their content (a name alone is a candidate).
        "downloads.plist" => safari(Data::Downloads),
        "topsites.plist" => safari(Data::TopSites),
        "cloudtabs.db" => safari(Data::Sessions),
        "bookmarks.plist" => safari(Data::Bookmarks),
        "lastsession.plist" | "recentlyclosedtabs.plist" => safari(Data::Sessions),
        // iOS Safari keeps its tabs and bookmarks in SQLite.
        "browserstate.db" | "safaritabs.db" => safari(Data::Sessions),
        "bookmarks.db" => safari(Data::Bookmarks),
        n if n.ends_with(".binarycookies") => safari(Data::Cookies),
        "bookmarks" => chromium(Data::Bookmarks, 1),
        "login data" => chromium(Data::Logins, 1),
        "preferences" | "secure preferences" | "local state" => chromium(Data::Profile, 1),
        "top sites" => chromium(Data::TopSites, 1),
        "shortcuts" | "network action predictor" => chromium(Data::Typed, 1),
        "favicons" => chromium(Data::Favicons, 1),
        "favicons.sqlite" => firefox(Data::Favicons),
        // `<profile>/Local Storage/leveldb/CURRENT` (not an extension's own,
        // `Storage/ext/<id>/def/Local Storage`).
        "current"
            if parent.as_deref() == Some("leveldb")
                && parts.len() >= 3
                && parts[parts.len() - 3].eq_ignore_ascii_case("local storage")
                && !norm.to_lowercase().contains("/storage/ext/") =>
        {
            chromium(Data::LocalStorage, 3)
        }
        // `<profile>/Sync Data/LevelDB/CURRENT`.
        "current"
            if parent.as_deref() == Some("leveldb")
                && parts.len() >= 3
                && parts[parts.len() - 3].eq_ignore_ascii_case("sync data") =>
        {
            chromium(Data::Sync, 3)
        }
        // `<profile>/IndexedDB/<origin>.indexeddb.leveldb/CURRENT`.
        "current"
            if parent
                .as_deref()
                .is_some_and(|p| p.ends_with(".indexeddb.leveldb"))
                && parts.len() >= 3
                && parts[parts.len() - 3].eq_ignore_ascii_case("indexeddb") =>
        {
            chromium(Data::IndexedDb, 3)
        }
        // `<profile>/Service Worker/CacheStorage/<origin hash>/<cache>/<16 hex>_0`.
        n if is_cache_storage_entry(n, &parts) => chromium(Data::CacheStorage, 5),
        // The HTTP cache: `<profile>/Cache/Cache_Data/` (older: `<profile>/Cache/`),
        // its block files by `data_1`, else one `<16 hex>_0` a response.
        n if (n == "data_1" || is_simple_entry(n))
            && matches!(parent.as_deref(), Some("cache_data" | "cache")) =>
        {
            chromium(
                Data::HttpCache,
                if parent.as_deref() == Some("cache_data") {
                    3
                } else {
                    2
                },
            )
        }
        // Firefox: `<profile>/cache2/entries/<SHA-1, 40 hex>`.
        n if n.len() == 40
            && n.bytes().all(|c| c.is_ascii_hexdigit())
            && parent.as_deref() == Some("entries")
            && parts.len() >= 3
            && parts[parts.len() - 3].eq_ignore_ascii_case("cache2") =>
        {
            firefox(Data::HttpCache)
        }
        // `<profile>/storage/default/<origin>/idb/<hash>.sqlite`, `.../cache/caches.sqlite`
        // (not the browser's own, `storage/permanent/chrome`).
        n if n.ends_with(".sqlite")
            && parent.as_deref() == Some("idb")
            && norm.to_lowercase().contains("/storage/default/") =>
        {
            firefox(Data::IndexedDb)
        }
        "caches.sqlite"
            if parent.as_deref() == Some("cache")
                && norm.to_lowercase().contains("/storage/default/") =>
        {
            firefox(Data::CacheStorage)
        }
        // WebKit's (Safari, every iOS app's web views): `WebsiteData/Default/<salted
        // origin>/<salted origin>/LocalStorage/localstorage.sqlite3`.
        "localstorage.sqlite3" if parent.as_deref() == Some("localstorage") => {
            safari(Data::LocalStorage)
        }
        "webappsstore.sqlite" => firefox(Data::LocalStorage),
        "data.sqlite" if parent.as_deref() == Some("ls") => firefox(Data::LocalStorage),
        "prefs.js" => firefox(Data::Profile),
        "web data" => chromium(Data::Forms, 1),
        "cookies" => chromium(
            Data::Cookies,
            if parent.as_deref() == Some("network") {
                2
            } else {
                1
            },
        ),
        "manifest.json" => {
            // `<profile>\Extensions\<id>\<version>\manifest.json`
            let at = parts.len().checked_sub(4)?;
            if !parts[at].eq_ignore_ascii_case("extensions") {
                return None;
            }
            chromium(Data::Extensions, 4)
        }
        n if is_chromium_session(n) => chromium(
            Data::Sessions,
            if parent.as_deref() == Some("sessions") {
                2
            } else {
                1
            },
        ),
        "sessionstore.jsonlz4" | "recovery.jsonlz4" | "recovery.baklz4" | "previous.jsonlz4" => {
            firefox(Data::Sessions)
        }
        // Firefox for Android: its open tabs.
        "mozilla_components_session_storage_gecko.json" => firefox(Data::Sessions),
        // Huawei Browser: its own history, searches and bookmarks.
        "huawei_browser.db" if norm.to_lowercase().contains("/com.huawei.browser/") => {
            chromium(Data::Huawei, 1)
        }
        // Chrome for Android: a file a tab, `app_tabs/<window>/tab<id>` (and the
        // tabs other apps opened, `app_tabs/custom_tabs/tab<id>`).
        n if is_android_tab(n, &parts) => chromium(Data::Sessions, 3),
        // Opera for Android: its tabs, in SQLite (`app_opera/session_db`).
        "session_db" if parent.as_deref() == Some("app_opera") => chromium(Data::Sessions, 1),
        // Firefox for iOS: a window's tabs (JSON) and each tab's navigation history
        // (WebKit's session state), one file a window or a tab, no extension.
        n if is_firefox_ios_session(n, parent.as_deref()) => firefox(Data::Sessions),
        n if n.starts_with("upgrade.jsonlz4") => firefox(Data::Sessions),
        "cookies.sqlite" => firefox(Data::Cookies),
        "formhistory.sqlite" => firefox(Data::Forms),
        "logins.json" => firefox(Data::Logins),
        // Firefox for iOS: its logins, the secret fields sealed with a key of the keychain.
        "loginsperfield.db" => firefox(Data::Logins),
        "extensions.json" => firefox(Data::Extensions),
        _ => None,
    }
}

// --- times and values --------------------------------------------------------

fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_text)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn secs_text(secs: i64) -> Option<String> {
    crate::dates::text_after_1970(secs)
}

/// Chromium's time: microseconds since 1601-01-01.
fn webkit(v: Option<&Value>) -> Option<String> {
    let us = v?.as_int()?;
    if us <= 0 {
        return None;
    }
    secs_text(us / 1_000_000 - 11_644_473_600)
}

/// Firefox's: microseconds since 1970-01-01. Firefox for Android (its places
/// library, application-services) writes milliseconds in the same columns: a
/// value under 1e14 is one (as microseconds it would be before March 1973), and
/// read as microseconds it gave the year 1970.
fn unix_us(v: Option<&Value>) -> Option<String> {
    let t = v?.as_int()?;
    secs_text(if t.unsigned_abs() < 100_000_000_000_000 {
        t / 1000
    } else {
        t / 1_000_000
    })
}

/// The columns of a table, by name (lower case) to position.
struct Cols(Vec<String>);

impl Cols {
    fn of(table: &Object) -> Cols {
        Cols(
            crate::sqlite::table_columns(&table.sql)
                .into_iter()
                .map(|c| c.to_lowercase())
                .collect(),
        )
    }
    fn at(&self, name: &str) -> Option<usize> {
        self.0.iter().position(|c| c.eq_ignore_ascii_case(name))
    }
}

fn get(v: &[Value], i: Option<usize>) -> Option<&Value> {
    i.and_then(|i| v.get(i))
}

fn put(row: &mut NewArtifact, key: &str, value: Option<String>) {
    if let Some(v) = value.filter(|v| !v.is_empty()) {
        row.data.insert(key.into(), v.into());
    }
}

const CHROMIUM_TRANSITIONS: &[&str] = &[
    "link",
    "typed",
    "auto bookmark",
    "auto subframe",
    "manual subframe",
    "generated",
    "start page",
    "form submit",
    "reload",
    "keyword",
    "keyword generated",
];

/// A Chromium transition: its core type, then its qualifiers.
fn chromium_transition(t: i64) -> String {
    let t = t as u32;
    let mut s = CHROMIUM_TRANSITIONS
        .get((t & 0xFF) as usize)
        .map_or_else(|| format!("type {}", t & 0xFF), |n| n.to_string());
    for (bit, name) in [
        (0x0100_0000, "forward/back"),
        (0x0200_0000, "from address bar"),
        (0x0400_0000, "home page"),
        (0x0800_0000, "from API"),
        (0x4000_0000, "client redirect"),
        (0x8000_0000, "server redirect"),
    ] {
        if t & bit != 0 {
            s.push_str(", ");
            s.push_str(name);
        }
    }
    s
}

fn firefox_transition(t: i64) -> String {
    match t {
        1 => "link",
        2 => "typed",
        3 => "bookmark",
        4 => "embedded",
        5 => "permanent redirect",
        6 => "temporary redirect",
        7 => "download",
        8 => "framed link",
        9 => "reload",
        n => return format!("type {n}"),
    }
    .into()
}

// --- searches ----------------------------------------------------------------

/// The search engines: `(host fragment, path prefix, parameter, name)`.
const ENGINES: &[(&str, &str, &str, &str)] = &[
    ("google.", "/search", "q", "Google"),
    // The mobile results page (Opera Touch, older Safari for iOS): `/m` itself, never `/maps`.
    ("google.", "/m", "q", "Google"),
    ("bing.com", "/search", "q", "Bing"),
    ("duckduckgo.com", "/", "q", "DuckDuckGo"),
    ("search.yahoo.", "/search", "p", "Yahoo"),
    ("ecosia.org", "/search", "q", "Ecosia"),
    ("qwant.com", "/", "q", "Qwant"),
    ("yandex.", "/search", "text", "Yandex"),
    ("search.brave.com", "/search", "q", "Brave Search"),
    ("startpage.com", "/", "query", "Startpage"),
    ("youtube.com", "/results", "search_query", "YouTube"),
    ("baidu.com", "/s", "wd", "Baidu"),
    ("wikipedia.org", "/w/index.php", "search", "Wikipedia"),
    ("qwant.com", "/", "q", "Qwant"),
];

/// `(engine, words)` of a search results address.
fn search_of(url: &str) -> Option<(&'static str, String)> {
    let rest = url.split_once("://")?.1;
    let (host, after) = rest.split_once('/').map_or((rest, ""), |(h, a)| (h, a));
    let host = host.to_ascii_lowercase();
    let after = format!("/{after}");
    let (path, query) = after.split_once('?').unwrap_or((after.as_str(), ""));
    let query = query.split('#').next().unwrap_or("");
    ENGINES
        .iter()
        .filter(|(h, p, _, _)| {
            host.contains(h) && path.starts_with(p) && (*p != "/m" || path == "/m")
        })
        .find_map(|(_, _, param, engine)| {
            query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| k == param)
                .map(|(_, v)| crate::util::percent_decode(v, true))
                .filter(|v| !v.trim().is_empty())
                .map(|v| (*engine, v))
        })
}

// --- the readers --------------------------------------------------------------

/// One visit, as a reader found it.
#[derive(Default)]
struct Visit<'a> {
    url: String,
    title: Option<String>,
    when: Option<String>,
    transition: String,
    /// Microseconds on the page (Chromium).
    duration: Option<i64>,
    from_url: Option<String>,
    /// Where it is in the file (`visit 12`).
    origin: String,
    /// What carved it out of the file, for a deleted visit.
    deleted: Option<&'a str>,
    /// The Windows user, when the file is not one user's (a cache of the system).
    profile: Option<String>,
    /// How many times the page was reached, when the browser counts.
    visits: Option<i64>,
    /// The cache the record is in, when a file holds several.
    container: Option<String>,
    /// Where the visit was made, when the browser says (Safari: another device, via iCloud).
    device: Option<String>,
    /// `when` is the machine's local time, not UTC.
    local: bool,
}

/// What the readers share: the rows to hand on, in batches, and the three
/// artefacts asked for.
struct Sink<'a> {
    browser: String,
    profile: String,
    want_history: bool,
    want_downloads: bool,
    want_searches: bool,
    want_bookmarks: bool,
    batch: Vec<NewArtifact>,
    searches: Vec<NewArtifact>,
    total: usize,
    part: &'a mut dyn FnMut(Vec<NewArtifact>),
}

impl Sink<'_> {
    fn base(&self, kind: &str) -> NewArtifact {
        let mut row = NewArtifact {
            kind: kind.into(),
            ..Default::default()
        };
        row.data
            .insert("web_browser".into(), self.browser.clone().into());
        row.data
            .insert("profile".into(), self.profile.clone().into());
        row
    }

    /// Hands a row on; `false` when enough have been read.
    fn push(&mut self, row: NewArtifact) -> bool {
        self.batch.push(row);
        self.total += 1;
        if self.batch.len() >= BATCH {
            (self.part)(std::mem::take(&mut self.batch));
        }
        room(self.total, MAX_ROWS, "rows")
    }

    /// A visit: its history row and, when it is a search, its search row.
    /// `false` when enough rows have been read.
    fn visit(&mut self, v: Visit) -> bool {
        let Visit {
            url,
            title,
            when,
            transition,
            duration,
            from_url,
            origin,
            deleted,
            profile,
            visits,
            container,
            device,
            local,
        } = v;
        let mut keep = true;
        if self.want_searches {
            if let Some((engine, terms)) = search_of(&url) {
                let mut row = self.base("browsers.searches");
                row.occurred = when.clone();
                row.title = Some(terms.clone());
                row.origin_locator = Some(origin.clone());
                put(&mut row, "engine", Some(engine.into()));
                put(&mut row, "term", Some(terms));
                put(
                    &mut row,
                    if local {
                        "visit_time_local"
                    } else {
                        "visit_time"
                    },
                    when.clone(),
                );
                put(&mut row, "url", Some(url.clone()));
                if let Some(p) = &profile {
                    row.data.insert("profile".into(), p.clone().into());
                }
                put(&mut row, "deleted", deleted.map(String::from));
                if room(self.searches.len(), MAX_ROWS, "searches") {
                    self.searches.push(row);
                }
            }
        }
        if self.want_history {
            let mut row = self.base("browsers.history");
            row.occurred = when.clone();
            row.title = title.clone().or_else(|| Some(url.clone()));
            row.origin_locator = Some(origin);
            put(&mut row, "url", Some(url));
            put(&mut row, "title", title);
            put(
                &mut row,
                if local {
                    "visit_time_local"
                } else {
                    "visit_time"
                },
                when,
            );
            if let Some(profile) = profile {
                row.data.insert("profile".into(), profile.into());
            }
            if let Some(n) = visits {
                row.data.insert("visits".into(), n.into());
            }
            put(&mut row, "container", container);
            put(&mut row, "device", device);
            put(&mut row, "transition", Some(transition));
            if let Some(us) = duration.filter(|d| *d > 0) {
                row.data
                    .insert("visit_duration".into(), (us as f64 / 1_000_000.0).into());
            }
            put(&mut row, "from_url", from_url);
            put(&mut row, "deleted", deleted.map(String::from));
            keep = self.push(row);
        }
        keep
    }

    /// The end: the searches (after the history), then what is left.
    fn finish(mut self) -> Vec<NewArtifact> {
        let mut searches = std::mem::take(&mut self.searches);
        searches.sort_by(|a, b| a.occurred.cmp(&b.occurred));
        for row in searches {
            self.push(row);
        }
        self.batch
    }
}

fn sink<'a>(
    input: &Input,
    engine: Engine,
    wanted: &HashSet<&str>,
    part: &'a mut dyn FnMut(Vec<NewArtifact>),
) -> Option<Sink<'a>> {
    let (browser, profile) = identify(input.path, engine)?;
    Some(Sink {
        browser,
        profile,
        want_history: wanted.contains("browsers.history"),
        want_downloads: wanted.contains("browsers.downloads"),
        want_searches: wanted.contains("browsers.searches"),
        want_bookmarks: wanted.contains("browsers.bookmarks"),
        batch: Vec::new(),
        searches: Vec::new(),
        total: 0,
        part,
    })
}

fn state_name(engine: Engine, state: i64) -> String {
    match (engine, state) {
        (Engine::Chromium, 0) => "in progress",
        (Engine::Chromium, 1) => "complete",
        (Engine::Chromium, 2) => "cancelled",
        (Engine::Chromium, 3) => "interrupted",
        (Engine::Firefox, 0) => "in progress",
        (Engine::Firefox, 1) => "complete",
        (Engine::Firefox, 2) => "failed",
        (Engine::Firefox, 3) => "cancelled",
        (Engine::Firefox, 4) => "paused",
        (Engine::Firefox, 5) => "blocked",
        (Engine::Firefox, 6) => "dirty (antivirus)",
        (_, n) => return format!("state {n}"),
    }
    .into()
}

/// Whether the file is an SQLite database: a file called `History` or
/// `Cookies` anywhere on a disk is a candidate (see [`identify`]); the content
/// says whether it is a browser's.
fn is_sqlite(input: &Input) -> bool {
    input
        .source
        .read_range(0..input.source.len().min(18))
        .is_ok_and(|b| {
            // The header, and a page size SQLite can have (1 stands for 65 536).
            let page = b
                .get(16..18)
                .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])));
            b.starts_with(b"SQLite format 3\0")
                && page
                    .is_some_and(|p| p == 1 || (p.is_power_of_two() && (512..=32768).contains(&p)))
        })
}

pub fn chromium(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    if !is_sqlite(input) {
        return Ok(Vec::new());
    }
    let Some(mut out) = sink(input, Engine::Chromium, wanted, part) else {
        return Ok(Vec::new());
    };
    let db = super::open_sqlite(input)?;
    let table = |name: &str| db.table(name).map_err(|e| e.to_string());
    let Some(urls_table) = table("urls")? else {
        return Ok(Vec::new());
    };
    // The addresses: `id` is the row id.
    let uc = Cols::of(&urls_table);
    let mut urls: HashMap<i64, (String, Option<String>)> = HashMap::new();
    db.scan(urls_table.root, &mut |rowid, v| {
        if let (Some(id), Some(url)) = (rowid, text(get(&v, uc.at("url")))) {
            urls.insert(id, (url, text(get(&v, uc.at("title")))));
        }
        room(urls.len(), MAX_ROWS, "urls")
    })
    .map_err(|e| e.to_string())?;
    if out.want_history || out.want_searches {
        if let Some(visits) = table("visits")? {
            let vc = Cols::of(&visits);
            let (url_i, time_i, from_i, tr_i, dur_i) = (
                vc.at("url"),
                vc.at("visit_time"),
                vc.at("from_visit"),
                vc.at("transition"),
                vc.at("visit_duration"),
            );
            // The address of each visit, to name the page a visit came from.
            let mut by_visit: HashMap<i64, i64> = HashMap::new();
            let mut live: HashSet<(i64, i64)> = HashSet::new();
            db.scan(visits.root, &mut |rowid, v| {
                let (Some(id), Some(url_id)) = (rowid, get(&v, url_i).and_then(Value::as_int))
                else {
                    return true;
                };
                if by_visit.len() < MAX_REMEMBERED {
                    by_visit.insert(id, url_id);
                }
                let Some((url, title)) = urls.get(&url_id) else {
                    return true;
                };
                let time = get(&v, time_i).and_then(Value::as_int).unwrap_or(0);
                live.insert((url_id, time));
                let from = get(&v, from_i)
                    .and_then(Value::as_int)
                    .and_then(|f| by_visit.get(&f))
                    .and_then(|u| urls.get(u))
                    .map(|(u, _)| u.clone());
                out.visit(Visit {
                    url: url.clone(),
                    title: title.clone(),
                    when: webkit(get(&v, time_i)),
                    transition: chromium_transition(
                        get(&v, tr_i).and_then(Value::as_int).unwrap_or(0),
                    ),
                    duration: get(&v, dur_i).and_then(Value::as_int),
                    from_url: from,
                    origin: format!("visit {id}"),
                    deleted: None,
                    ..Default::default()
                })
            })
            .map_err(|e| e.to_string())?;
            // What was deleted and is still in the file.
            for gone in db.recover(&visits).unwrap_or_default() {
                let (Some(url_id), Some(time)) = (
                    get(&gone.values, url_i).and_then(Value::as_int),
                    get(&gone.values, time_i).and_then(Value::as_int),
                ) else {
                    continue;
                };
                let Some((url, title)) = urls.get(&url_id) else {
                    continue;
                };
                // A free page often holds a copy of a row still there.
                if !live.insert((url_id, time)) {
                    continue;
                }
                let tr = get(&gone.values, tr_i).and_then(Value::as_int).unwrap_or(0);
                if !out.visit(Visit {
                    url: url.clone(),
                    title: title.clone(),
                    when: webkit(get(&gone.values, time_i)),
                    transition: chromium_transition(tr),
                    duration: get(&gone.values, dur_i).and_then(Value::as_int),
                    from_url: None,
                    origin: format!("visit {}", gone.rowid.map_or("?".into(), |r| r.to_string())),
                    deleted: Some(gone.origin),
                    ..Default::default()
                }) {
                    break;
                }
            }
        }
    }
    if out.want_downloads {
        chromium_downloads(&db, &mut out)?;
    }
    Ok(out.finish())
}

fn chromium_downloads(db: &Database, out: &mut Sink) -> Result<(), String> {
    let Some(table) = db.table("downloads").map_err(|e| e.to_string())? else {
        return Ok(());
    };
    // The addresses a download went through (the last is the file's).
    let mut chains: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
    if let Some(t) = db
        .table("downloads_url_chains")
        .map_err(|e| e.to_string())?
    {
        let c = Cols::of(&t);
        db.read(&t, &mut |_, v| {
            if let (Some(id), Some(i), Some(url)) = (
                get(&v, c.at("id")).and_then(Value::as_int),
                get(&v, c.at("chain_index")).and_then(Value::as_int),
                text(get(&v, c.at("url"))),
            ) {
                chains.entry(id).or_default().push((i, url));
            }
            true
        });
    }
    let c = Cols::of(&table);
    let build = |rowid: Option<i64>, v: &[Value], deleted: Option<&str>| {
        let g = |name: &str| get(v, c.at(name));
        let target = text(g("target_path")).or_else(|| text(g("current_path")));
        let chain = rowid.and_then(|id| chains.get(&id));
        let source = chain
            .and_then(|ch| ch.iter().max_by_key(|(i, _)| *i))
            .map(|(_, u)| u.clone())
            .or_else(|| text(g("tab_url")));
        let mut row = out.base("browsers.downloads");
        row.occurred = webkit(g("start_time"));
        row.title = target
            .as_deref()
            .and_then(|t| t.rsplit(['\\', '/']).next())
            .map(String::from);
        row.origin_locator = rowid.map(|r| format!("download {r}"));
        put(&mut row, "file", target);
        put(&mut row, "url", source);
        put(
            &mut row,
            "referrer_url",
            text(g("referrer")).or_else(|| text(g("tab_referrer_url"))),
        );
        put(&mut row, "start_time", webkit(g("start_time")));
        put(&mut row, "end_time", webkit(g("end_time")));
        for (key, col) in [
            ("received_bytes", "received_bytes"),
            ("total_bytes", "total_bytes"),
        ] {
            if let Some(n) = g(col).and_then(Value::as_int).filter(|n| *n >= 0) {
                row.data.insert(key.into(), n.into());
            }
        }
        if let Some(s) = g("state").and_then(Value::as_int) {
            put(&mut row, "state", Some(state_name(Engine::Chromium, s)));
        }
        put(&mut row, "mime_type", text(g("mime_type")));
        if let Some(o) = g("opened").and_then(Value::as_int) {
            put(
                &mut row,
                "opened",
                Some(if o != 0 { "yes" } else { "no" }.into()),
            );
        }
        put(&mut row, "deleted", deleted.map(String::from));
        row
    };
    let mut rows = Vec::new();
    let mut seen: HashSet<(Option<String>, Option<String>)> = HashSet::new();
    db.scan(table.root, &mut |rowid, v| {
        let row = build(rowid, &v, None);
        seen.insert((
            row.data
                .get("file")
                .and_then(|x| x.as_str())
                .map(String::from),
            row.data
                .get("start_time")
                .and_then(|x| x.as_str())
                .map(String::from),
        ));
        rows.push(row);
        room(rows.len(), MAX_ROWS, "downloads")
    })
    .map_err(|e| e.to_string())?;
    for gone in db.recover(&table).unwrap_or_default() {
        let row = build(gone.rowid, &gone.values, Some(gone.origin));
        let key = (
            row.data
                .get("file")
                .and_then(|x| x.as_str())
                .map(String::from),
            row.data
                .get("start_time")
                .and_then(|x| x.as_str())
                .map(String::from),
        );
        if row.data.contains_key("file") && seen.insert(key) {
            rows.push(row);
        }
    }
    for row in rows {
        out.push(row);
    }
    Ok(())
}

/// Opera Touch's `Opera_Touch.sqlite` (iOS).
pub fn opera_touch(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    opera::read(input, wanted, part)
}

/// Safari's `History.db`.
pub fn safari_history(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    safari::history(input, wanted, part)
}

pub fn firefox(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    if !is_sqlite(input) {
        return Ok(Vec::new());
    }
    let Some(mut out) = sink(input, Engine::Firefox, wanted, part) else {
        return Ok(Vec::new());
    };
    let db = super::open_sqlite(input)?;
    let table = |name: &str| db.table(name).map_err(|e| e.to_string());
    let Some(places) = table("moz_places")? else {
        return Ok(Vec::new());
    };
    let pc = Cols::of(&places);
    let mut pages: HashMap<i64, (String, Option<String>)> = HashMap::new();
    db.scan(places.root, &mut |rowid, v| {
        if let (Some(id), Some(url)) = (rowid, text(get(&v, pc.at("url")))) {
            pages.insert(id, (url, text(get(&v, pc.at("title")))));
        }
        room(pages.len(), MAX_ROWS, "moz_places")
    })
    .map_err(|e| e.to_string())?;
    if out.want_history || out.want_searches {
        if let Some(visits) = table("moz_historyvisits")? {
            let vc = Cols::of(&visits);
            let (from_i, place_i, date_i, type_i) = (
                vc.at("from_visit"),
                vc.at("place_id"),
                vc.at("visit_date"),
                vc.at("visit_type"),
            );
            let mut by_visit: HashMap<i64, i64> = HashMap::new();
            let mut live: HashSet<(i64, i64)> = HashSet::new();
            db.scan(visits.root, &mut |rowid, v| {
                let (Some(id), Some(place)) = (rowid, get(&v, place_i).and_then(Value::as_int))
                else {
                    return true;
                };
                if by_visit.len() < MAX_REMEMBERED {
                    by_visit.insert(id, place);
                }
                let Some((url, title)) = pages.get(&place) else {
                    return true;
                };
                live.insert((place, get(&v, date_i).and_then(Value::as_int).unwrap_or(0)));
                let from = get(&v, from_i)
                    .and_then(Value::as_int)
                    .and_then(|f| by_visit.get(&f))
                    .and_then(|p| pages.get(p))
                    .map(|(u, _)| u.clone());
                out.visit(Visit {
                    url: url.clone(),
                    title: title.clone(),
                    when: unix_us(get(&v, date_i)),
                    transition: firefox_transition(
                        get(&v, type_i).and_then(Value::as_int).unwrap_or(0),
                    ),
                    duration: None,
                    from_url: from,
                    origin: format!("visit {id}"),
                    deleted: None,
                    ..Default::default()
                })
            })
            .map_err(|e| e.to_string())?;
            for gone in db.recover(&visits).unwrap_or_default() {
                let (Some(place), Some(date)) = (
                    get(&gone.values, place_i).and_then(Value::as_int),
                    get(&gone.values, date_i).and_then(Value::as_int),
                ) else {
                    continue;
                };
                let Some((url, title)) = pages.get(&place) else {
                    continue;
                };
                if !live.insert((place, date)) {
                    continue;
                }
                if !out.visit(Visit {
                    url: url.clone(),
                    title: title.clone(),
                    when: unix_us(get(&gone.values, date_i)),
                    transition: firefox_transition(
                        get(&gone.values, type_i)
                            .and_then(Value::as_int)
                            .unwrap_or(0),
                    ),
                    duration: None,
                    from_url: None,
                    origin: format!("visit {}", gone.rowid.map_or("?".into(), |r| r.to_string())),
                    deleted: Some(gone.origin),
                    ..Default::default()
                }) {
                    break;
                }
            }
        }
    }
    if out.want_downloads {
        firefox_downloads(&db, &pages, &mut out)?;
    }
    if out.want_bookmarks {
        firefox_bookmarks(&db, &pages, &mut out)?;
    }
    Ok(out.finish())
}

/// Firefox's downloads: annotations of the page the file came from.
fn firefox_downloads(
    db: &Database,
    pages: &HashMap<i64, (String, Option<String>)>,
    out: &mut Sink,
) -> Result<(), String> {
    let (Some(annos), Some(names)) = (
        db.table("moz_annos").map_err(|e| e.to_string())?,
        db.table("moz_anno_attributes").map_err(|e| e.to_string())?,
    ) else {
        return Ok(());
    };
    let nc = Cols::of(&names);
    let mut attribute: HashMap<i64, String> = HashMap::new();
    db.read(&names, &mut |rowid, v| {
        if let (Some(id), Some(n)) = (rowid, text(get(&v, nc.at("name")))) {
            attribute.insert(id, n);
        }
        true
    });
    // By place: the destination (with its time) and the metadata.
    #[derive(Default)]
    struct Download {
        destination: Option<String>,
        started: Option<String>,
        meta: Option<Json>,
    }
    let ac = Cols::of(&annos);
    let mut found: BTreeMap<i64, Download> = BTreeMap::new();
    db.scan(annos.root, &mut |_, v| {
        let (Some(place), Some(attr)) = (
            get(&v, ac.at("place_id")).and_then(Value::as_int),
            get(&v, ac.at("anno_attribute_id"))
                .and_then(Value::as_int)
                .and_then(|a| attribute.get(&a)),
        ) else {
            return true;
        };
        let content = text(get(&v, ac.at("content")));
        match attr.as_str() {
            "downloads/destinationFileURI" => {
                let d = found.entry(place).or_default();
                d.destination = content;
                d.started = unix_us(get(&v, ac.at("dateadded")));
            }
            "downloads/metaData" => {
                found.entry(place).or_default().meta = content
                    .as_deref()
                    .and_then(|c| serde_json::from_str(c).ok());
            }
            _ => {}
        }
        true
    })
    .map_err(|e| e.to_string())?;
    let mut rows: Vec<NewArtifact> = found
        .into_iter()
        .filter(|(_, d)| d.destination.is_some())
        .map(|(place, d)| {
            let target = d.destination.as_deref().map(file_uri_path);
            let mut row = out.base("browsers.downloads");
            row.occurred = d.started.clone();
            row.title = target
                .as_deref()
                .and_then(|t| t.rsplit(['\\', '/']).next())
                .map(String::from);
            row.origin_locator = Some(format!("place {place}"));
            put(&mut row, "file", target);
            put(&mut row, "url", pages.get(&place).map(|(u, _)| u.clone()));
            put(&mut row, "start_time", d.started);
            if let Some(meta) = d.meta {
                if let Some(ms) = meta.get("endTime").and_then(Json::as_i64) {
                    put(&mut row, "end_time", secs_text(ms / 1000));
                }
                if let Some(n) = meta
                    .get("fileSize")
                    .and_then(Json::as_i64)
                    .filter(|n| *n >= 0)
                {
                    row.data.insert("total_bytes".into(), n.into());
                }
                if let Some(s) = meta.get("state").and_then(Json::as_i64) {
                    put(&mut row, "state", Some(state_name(Engine::Firefox, s)));
                }
                if meta.get("deleted").and_then(Json::as_bool) == Some(true) {
                    put(&mut row, "deleted", Some("deleted by the user".into()));
                }
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| a.occurred.cmp(&b.occurred));
    for row in rows {
        out.push(row);
    }
    Ok(())
}

/// `file:///C:/Users/a/x.pdf` as `C:\Users\a\x.pdf` (a Unix path keeps its `/`).
fn file_uri_path(uri: &str) -> String {
    let rest = uri.strip_prefix("file://").unwrap_or(uri);
    let decoded = crate::util::percent_decode(&rest.replace('+', "%2B"), true);
    let rest = decoded.strip_prefix('/').unwrap_or(&decoded);
    if rest.len() >= 2 && rest.as_bytes()[1] == b':' {
        rest.replace('/', "\\")
    } else {
        decoded
    }
}

// --- Internet Explorer / Edge Legacy -------------------------------------------

/// What a WebCache `Url` of a history cache says: `Visited: user@<address>`
/// (the `History` caches) or `:<from><to>: user@<address>` (the daily and
/// weekly `MSHist01` ones, with the range they cover). `(period, user, address)`.
fn webcache_url(url: &str) -> Option<(Option<String>, String, String)> {
    let (period, rest) = if let Some(rest) = url.strip_prefix("Visited: ") {
        (None, rest)
    } else if let Some(rest) = url.strip_prefix(':') {
        let (range, rest) = rest.split_once(": ")?;
        let digits = range.len() == 16 && range.bytes().all(|b| b.is_ascii_digit());
        if !digits {
            return None;
        }
        (Some(format!("{}..{}", &range[..8], &range[8..])), rest)
    } else {
        return None;
    };
    let (user, address) = rest.split_once('@')?;
    // The local computer's own heading (`:Host: Ce PC`) names no page.
    if address.starts_with(":Host:") || address.is_empty() {
        return None;
    }
    Some((period, user.to_string(), address.to_string()))
}

/// The history of Internet Explorer and Edge Legacy (Windows 8 to 10),
/// from `WebCacheV01.dat` (ESE) with its transaction logs: the `History`
/// caches (one row a page, the last time it was reached, in UTC) and the
/// daily and weekly `MSHist01` ones (the visit's time is `ModifiedTime`, in the
/// machine's **local** time; `AccessedTime` there is when the cache was last
/// brought up to date). Local files and drives opened from the shell appear
/// as `file:///` addresses.
pub fn webcache(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    use crate::ese::Database;
    let mut out = Sink {
        browser: "Internet Explorer / Edge".into(),
        profile: String::new(),
        want_history: wanted.contains("browsers.history"),
        want_downloads: wanted.contains("browsers.downloads"),
        want_searches: wanted.contains("browsers.searches"),
        want_bookmarks: false,
        batch: Vec::new(),
        searches: Vec::new(),
        total: 0,
        part,
    };
    let want_cookies = wanted.contains("browsers.cookies");
    let want_storage = wanted.contains("browsers.local_storage");
    let want_cache = wanted.contains("browsers.http_cache");
    let db =
        Database::open_with_logs(input.source.clone(), input.sibling).map_err(|e| e.to_string())?;
    // Each container's name and folder (where a cookie container's files are).
    let mut names = HashMap::<i64, String>::new();
    let mut folders = HashMap::<i64, String>::new();
    let mut secure = HashMap::<i64, String>::new();
    if let Some(t) = db.table("Containers") {
        let (id, name, dir, subdirs) = (
            t.column("ContainerId"),
            t.column("Name"),
            t.column("Directory"),
            t.column("SecureDirectories"),
        );
        db.read(t, &mut |row| {
            let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            if let (Some(crate::ese::Value::Int(i)), Some(crate::ese::Value::Text(n))) =
                (get(id), get(name))
            {
                names.insert(*i, n.clone());
                if let Some(crate::ese::Value::Text(d)) = get(dir) {
                    folders.insert(*i, d.clone());
                }
                if let Some(crate::ese::Value::Text(d)) = get(subdirs) {
                    secure.insert(*i, d.clone());
                }
            }
            true
        });
    }
    let filetime = |v: Option<&crate::ese::Value>| {
        v.and_then(crate::ese::Value::as_int)
            .and_then(|t| u64::try_from(t).ok())
            .filter(|t| *t > 0)
            .and_then(crate::filesystem::archive::filetime_utc)
    };
    for t in db.tables() {
        let Some(number) = t
            .name
            .strip_prefix("Container_")
            .and_then(|n| n.parse::<i64>().ok())
        else {
            continue;
        };
        let container = names.get(&number).cloned().unwrap_or_default();
        if container == "iedownload" {
            if out.want_downloads {
                ie_downloads(&db, t, &mut out)?;
            }
            continue;
        }
        if container == "Cookies" {
            if want_cookies {
                let folder = folders.get(&number).map(String::as_str).unwrap_or("");
                let subdirs = secure.get(&number).map(String::as_str).unwrap_or("");
                ie_cookies(&db, t, input, (folder, subdirs), &mut out)?;
            }
            continue;
        }
        if container == "Content" {
            if want_cache {
                let folder = folders.get(&number).map(String::as_str).unwrap_or("");
                let subdirs = secure.get(&number).map(String::as_str).unwrap_or("");
                ie_content(&db, t, (folder, subdirs), &mut out)?;
            }
            continue;
        }
        if container == "DOMStore" {
            if want_storage {
                let folder = folders.get(&number).map(String::as_str).unwrap_or("");
                let subdirs = secure.get(&number).map(String::as_str).unwrap_or("");
                ie_domstore(&db, t, input, (folder, subdirs), &mut out)?;
            }
            continue;
        }
        // History caches only (not the content or application ones).
        let mshist = container.starts_with("MSHist01");
        if container != "History" && !mshist {
            continue;
        }
        let (url, accessed, modified, count, entry) = (
            t.column("Url"),
            t.column("AccessedTime"),
            t.column("ModifiedTime"),
            t.column("AccessCount"),
            t.column("EntryId"),
        );
        let mut scanned = 0usize;
        db.scan(t, &mut |row| {
            scanned += 1;
            let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            let Some((period, user, address)) = get(url)
                .and_then(|v| match v {
                    crate::ese::Value::Text(s) => Some(s.as_str()),
                    _ => None,
                })
                .and_then(webcache_url)
            else {
                return room(scanned, MAX_ROWS, &container);
            };
            let id = get(entry).and_then(crate::ese::Value::as_int);
            // The visit's time: the page's last access in UTC; in the daily
            // and weekly caches the modification, in local time.
            let (when, local) = if mshist {
                (filetime(get(modified)), true)
            } else {
                (
                    filetime(get(accessed)).or_else(|| filetime(get(modified))),
                    false,
                )
            };
            let label = match &period {
                Some(range) => format!("{container} {range}"),
                None => container.clone(),
            };
            let keep = out.visit(Visit {
                url: address,
                when,
                transition: String::new(),
                origin: format!(
                    "{container} entry {}",
                    id.map_or("?".into(), |i| i.to_string())
                ),
                profile: Some(user),
                visits: get(count).and_then(crate::ese::Value::as_int),
                container: Some(label),
                local,
                ..Default::default()
            });
            keep && room(scanned, MAX_ROWS, &container)
        })
        .map_err(|e| e.to_string())?;
    }
    Ok(out.finish())
}

/// A FILETIME of a WebCache column, as naive UTC.
fn ese_filetime(v: Option<&crate::ese::Value>) -> Option<String> {
    v.and_then(crate::ese::Value::as_int)
        .and_then(|t| u64::try_from(t).ok())
        .filter(|t| *t > 0)
        .and_then(crate::filesystem::archive::filetime_utc)
}

/// What an `iedownload` entry's `ResponseHeaders` holds (Edge Legacy): a
/// header -- the end of the download (FILETIME at 0x24), its size (0x48) --
/// then, from 0x158, NUL-ended UTF-16 strings: the publisher of a signed
/// file (absent otherwise), the page it came from, the temporary
/// `.partial` file, the source address, the file saved. Read from the end:
/// the last four are always there.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct IeDownload {
    pub end: Option<String>,
    pub size: Option<u64>,
    pub publisher: Option<String>,
    pub referrer: Option<String>,
    pub temporary: Option<String>,
    pub url: Option<String>,
    pub file: Option<String>,
}

pub(crate) fn ie_download(b: &[u8]) -> Option<IeDownload> {
    use crate::filesystem::archive::{filetime_utc, le64};
    let units: Vec<u16> = b
        .get(0x158..)?
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let strings: Vec<String> = units
        .split(|&u| u == 0)
        .take_while(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect();
    let mut from_end = strings.into_iter().rev();
    let file = from_end.next()?;
    Some(IeDownload {
        end: le64(b, 0x24).and_then(filetime_utc),
        size: le64(b, 0x48).filter(|n| *n > 0),
        file: Some(file),
        url: from_end.next(),
        temporary: from_end.next(),
        referrer: from_end.next(),
        publisher: from_end.next(),
    })
}

/// The downloads of Edge Legacy (an `iedownload` container).
fn ie_downloads(
    db: &crate::ese::Database,
    t: &crate::ese::Table,
    out: &mut Sink,
) -> Result<(), String> {
    let (headers, entry, accessed) = (
        t.column("ResponseHeaders"),
        t.column("EntryId"),
        t.column("AccessedTime"),
    );
    db.scan(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let Some(d) = (match get(headers) {
            Some(crate::ese::Value::Bytes(b)) => ie_download(b),
            _ => None,
        }) else {
            return true;
        };
        let mut r = out.base("browsers.downloads");
        let end = d.end.or_else(|| ese_filetime(get(accessed)));
        r.occurred = end.clone();
        r.title = d
            .file
            .as_deref()
            .and_then(|f| f.rsplit(['\\', '/']).next())
            .map(String::from);
        r.origin_locator = Some(format!(
            "iedownload entry {}",
            get(entry)
                .and_then(crate::ese::Value::as_int)
                .map_or("?".into(), |i| i.to_string())
        ));
        put(&mut r, "file", d.file);
        put(&mut r, "url", d.url);
        put(&mut r, "referrer_url", d.referrer);
        put(&mut r, "end_time", end);
        if let Some(n) = d.size {
            r.data.insert("total_bytes".into(), n.into());
        }
        put(&mut r, "publisher", d.publisher);
        put(&mut r, "temporary_file", d.temporary);
        out.push(r)
    })
    .map_err(|e| e.to_string())
}

/// One cookie of an Internet Explorer / Edge Legacy `.cookie` file.
#[derive(Debug, PartialEq)]
pub(crate) struct IeCookie {
    pub name: String,
    pub value: String,
    /// `host/path`.
    pub location: String,
    pub flags: u32,
    pub expires: Option<String>,
    pub created: Option<String>,
}

/// A `.cookie` file: nine lines a cookie -- name, value, `host/path`,
/// flags, expiry and creation as FILETIMEs split in low and high halves --
/// each ended by `*`.
pub(crate) fn ie_cookie_file(text: &str) -> Vec<IeCookie> {
    let ft = |lo: &str, hi: &str| {
        let (lo, hi) = (
            lo.trim().parse::<u64>().ok()?,
            hi.trim().parse::<u64>().ok()?,
        );
        crate::filesystem::archive::filetime_utc(hi.checked_shl(32)? | (lo & 0xFFFF_FFFF))
    };
    let lines: Vec<&str> = text.lines().collect();
    lines
        .split(|l| l.trim() == "*")
        .filter_map(|c| {
            let [name, value, location, flags, elo, ehi, clo, chi, ..] = c else {
                return None;
            };
            Some(IeCookie {
                name: name.to_string(),
                value: value.to_string(),
                location: location.to_string(),
                flags: flags.trim().parse().unwrap_or(0),
                expires: ft(elo, ehi),
                created: ft(clo, chi),
            })
        })
        .collect()
}

/// A container's folder and its subfolders' names (`SecureDirectories`: eight
/// characters each, end to end).
type Folder<'a> = (&'a str, &'a str);

/// The file `name` of a WebCache entry as a path of this volume: the
/// container's folder (`C:\Users\a\...\`, without its drive letter), the
/// subfolder the entry's `SecureDirectory` numbers (from 1) when the
/// container has some, the name.
fn container_file((folder, subdirs): Folder, secure: Option<i64>, name: &str) -> Option<String> {
    let dir = folder
        .get(2..)
        .filter(|_| folder.as_bytes().get(1) == Some(&b':'))?
        .replace('\\', "/");
    let dir = dir.trim_end_matches('/');
    if name.contains(['/', '\\']) {
        return None;
    }
    // Numbered from 1 (0: none).
    let sub = secure
        .and_then(|i| usize::try_from(i).ok()?.checked_sub(1))
        .and_then(|i| subdirs.get(i.checked_mul(8)?..i.checked_mul(8)?.checked_add(8)?))
        .filter(|s| s.chars().all(|c| c.is_ascii_alphanumeric()));
    Some(match sub {
        Some(sub) => format!("{dir}/{sub}/{name}"),
        None => format!("{dir}/{name}"),
    })
}

/// The bytes (`max` at most) of a WebCache entry's file: in its subfolder,
/// else in the container's folder itself.
fn container_bytes(
    input: &Input,
    folder: Folder,
    secure: Option<i64>,
    name: &str,
    max: u64,
) -> Option<Vec<u8>> {
    [secure, None]
        .into_iter()
        .filter_map(|s| container_file(folder, s, name))
        .find_map(|p| (input.sibling)(&p))
        .and_then(|s| s.read_range(0..s.len().min(max)).ok())
}

/// The package a WebCache folder belongs to (`...\Packages\<package>\AC\...`):
/// the application whose web view kept the data (Edge Legacy is one).
fn package_of(folder: &str) -> Option<String> {
    let parts: Vec<&str> = folder.split('\\').collect();
    let i = parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("packages"))?;
    parts.get(i + 1).map(|p| p.to_string())
}

/// The page cache of Internet Explorer, Edge Legacy and the applications' web
/// views (`INetCache`, `Content.IE5`): each entry of a `Content` container is a
/// response -- its URL, headers (as text), dates, how often it was used -- and
/// names its body, a file of the container's folder (kept decoded: the
/// headers' `Content-Encoding` is not the file's).
fn ie_content(
    db: &crate::ese::Database,
    t: &crate::ese::Table,
    folder: Folder,
    out: &mut Sink,
) -> Result<(), String> {
    let (url, file, sub, size, headers, entry) = (
        t.column("Url"),
        t.column("Filename"),
        t.column("SecureDirectory"),
        t.column("FileSize"),
        t.column("ResponseHeaders"),
        t.column("EntryId"),
    );
    let (created, accessed, modified, expires, count) = (
        t.column("CreationTime"),
        t.column("AccessedTime"),
        t.column("ModifiedTime"),
        t.column("ExpiryTime"),
        t.column("AccessCount"),
    );
    let profile = package_of(folder.0).unwrap_or_default();
    db.scan(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let text = |i| match get(i) {
            Some(crate::ese::Value::Text(s)) => Some(s.clone()),
            _ => None,
        };
        let Some(address) = text(url) else {
            return true;
        };
        let mut r = out.base("browsers.http_cache");
        r.data.insert("profile".into(), profile.clone().into());
        r.title = Some(address.clone());
        put(&mut r, "url", Some(address));
        if let Some(resp) = match get(headers) {
            Some(crate::ese::Value::Bytes(b)) => crate::http_cache::text_response(b),
            Some(crate::ese::Value::Text(t)) => crate::http_cache::text_response(t.as_bytes()),
            _ => None,
        } {
            put(&mut r, "status", resp.status().map(|s| s.to_string()));
            put(
                &mut r,
                "content_type",
                resp.header("content-type").map(String::from),
            );
        }
        if let Some(n) = get(size).and_then(crate::ese::Value::as_int) {
            put(&mut r, "size", Some(n.to_string()));
        }
        put(&mut r, "date_added", ese_filetime(get(created)));
        put(&mut r, "last_fetched", ese_filetime(get(accessed)));
        put(&mut r, "last_modified", ese_filetime(get(modified)));
        put(&mut r, "date_expires", ese_filetime(get(expires)));
        if let Some(n) = get(count).and_then(crate::ese::Value::as_int) {
            put(&mut r, "fetch_count", Some(n.to_string()));
        }
        let secure = get(sub).and_then(crate::ese::Value::as_int);
        put(
            &mut r,
            "body_file",
            text(file).and_then(|name| container_file(folder, secure, &name)),
        );
        r.occurred = r
            .data
            .get("last_fetched")
            .or_else(|| r.data.get("date_added"))
            .and_then(|v| v.as_str())
            .map(String::from);
        r.origin_locator = Some(format!(
            "Content entry {}",
            get(entry)
                .and_then(crate::ese::Value::as_int)
                .map_or("?".into(), |i| i.to_string())
        ));
        out.push(r)
    })
    .map_err(|e| e.to_string())
}

/// What sites kept (`localStorage`) in Internet Explorer, Edge Legacy and
/// the applications' web views: each entry of a `DOMStore` container names
/// its site (`DOMStore:<origin>`) and an XML file of the container's folder.
fn ie_domstore(
    db: &crate::ese::Database,
    t: &crate::ese::Table,
    input: &Input,
    folder: Folder,
    out: &mut Sink,
) -> Result<(), String> {
    let (url, file, sub) = (
        t.column("Url"),
        t.column("Filename"),
        t.column("SecureDirectory"),
    );
    let profile = package_of(folder.0).unwrap_or_default();
    let browser = out.browser.clone();
    db.scan(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let text = |i| match get(i) {
            Some(crate::ese::Value::Text(s)) => Some(s.clone()),
            _ => None,
        };
        let (Some(origin), Some(name)) = (
            text(url).and_then(|u| u.strip_prefix("DOMStore:").map(String::from)),
            text(file),
        ) else {
            return true;
        };
        let secure = get(sub).and_then(crate::ese::Value::as_int);
        let Some(bytes) = container_bytes(input, folder, secure, &name, 16 << 20) else {
            return true;
        };
        let origin = origin.trim_end_matches('/');
        for mut r in local_storage::domstore_rows(&bytes, &browser, &profile, origin) {
            r.origin_locator = Some(format!("DOMStore {name}"));
            if !out.push(r) {
                return false;
            }
        }
        true
    })
    .map_err(|e| e.to_string())
}

/// The cookies of a `Cookies` container: each entry names a `.cookie` file
/// of the container's folder, read for the cookies' names and values; an
/// entry whose file is gone keeps its host and dates.
fn ie_cookies(
    db: &crate::ese::Database,
    t: &crate::ese::Table,
    input: &Input,
    folder: Folder,
    out: &mut Sink,
) -> Result<(), String> {
    let sub = t.column("SecureDirectory");
    let (url, file, created, expires, accessed, entry) = (
        t.column("Url"),
        t.column("Filename"),
        t.column("CreationTime"),
        t.column("ExpiryTime"),
        t.column("AccessedTime"),
        t.column("EntryId"),
    );
    db.scan(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let text = |i| match get(i) {
            Some(crate::ese::Value::Text(s)) => Some(s.clone()),
            _ => None,
        };
        let Some((user, location)) = text(url)
            .as_deref()
            .and_then(|u| u.strip_prefix("Cookie:"))
            .and_then(|u| u.split_once('@'))
            .map(|(u, l)| (u.to_string(), l.to_string()))
        else {
            return true;
        };
        let name = text(file);
        let locator = format!(
            "Cookies entry {}{}",
            get(entry)
                .and_then(crate::ese::Value::as_int)
                .map_or("?".into(), |i| i.to_string()),
            name.as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        );
        let cookies = name
            .as_deref()
            .and_then(|n| {
                let secure = get(sub).and_then(crate::ese::Value::as_int);
                container_bytes(input, folder, secure, n, 1 << 20)
            })
            .map(|b| ie_cookie_file(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        let last_used = ese_filetime(get(accessed));
        let base = |out: &Sink, location: &str| {
            let mut r = out.base("browsers.cookies");
            r.data.insert("profile".into(), user.clone().into());
            r.origin_locator = Some(locator.clone());
            let (host, path) = location.split_once('/').unwrap_or((location, ""));
            put(&mut r, "host", Some(host.to_string()));
            put(&mut r, "path", Some(format!("/{path}")));
            put(&mut r, "date_last_used", last_used.clone());
            r
        };
        if cookies.is_empty() {
            let mut r = base(out, &location);
            r.occurred = ese_filetime(get(created));
            put(&mut r, "date_created", ese_filetime(get(created)));
            put(&mut r, "date_expires", ese_filetime(get(expires)));
            return out.push(r);
        }
        for c in cookies {
            let mut r = base(out, &c.location);
            r.occurred = c.created.clone();
            r.title = Some(c.name.clone());
            put(&mut r, "name", Some(c.name));
            put(&mut r, "value", Some(c.value));
            let yes_no = |b: bool| Some(if b { "yes" } else { "no" }.to_string());
            put(&mut r, "secure", yes_no(c.flags & 0x1 != 0));
            put(&mut r, "http_only", yes_no(c.flags & 0x2000 != 0));
            put(&mut r, "date_created", c.created);
            put(&mut r, "date_expires", c.expires);
            if !out.push(r) {
                return false;
            }
        }
        true
    })
    .map_err(|e| e.to_string())
}

// --- bookmarks, cookies, forms, logins, extensions -------------------------------

/// Rows of these small artefacts at most from a file.
const MAX_SMALL: usize = 1_000_000;

fn small_row(kind: &str, browser: &str, profile: &str) -> NewArtifact {
    let mut row = NewArtifact {
        kind: kind.into(),
        ..Default::default()
    };
    row.data.insert("web_browser".into(), browser.into());
    row.data.insert("profile".into(), profile.into());
    row
}

fn put_int(row: &mut NewArtifact, key: &str, v: Option<&Value>) {
    if let Some(n) = v.and_then(Value::as_int).filter(|n| *n > 0) {
        row.data.insert(key.into(), n.into());
    }
}

fn yes_no(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_int)
        .map(|n| if n != 0 { "yes" } else { "no" }.into())
}

/// Chromium's time in a JSON string or number (microseconds since 1601).
fn webkit_json(v: Option<&Json>) -> Option<String> {
    let us = v.and_then(|v| match v {
        Json::String(s) => s.parse::<i64>().ok(),
        other => other.as_i64(),
    })?;
    webkit(Some(&Value::Int(us)))
}

/// A unix time in milliseconds.
fn millis(v: Option<&Json>) -> Option<String> {
    secs_text(v.and_then(Json::as_i64)? / 1000)
}

/// The rows of one of a profile's data files (see [`identify_data`]).
pub fn data(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some((what, engine, browser, profile)) = identify_data(input.path) else {
        return Ok(Vec::new());
    };
    let (b, p) = (browser.as_str(), profile.as_str());
    let in_sqlite = matches!(
        (what, engine),
        (
            Data::Cookies | Data::Forms | Data::Logins | Data::TopSites,
            Engine::Chromium
        ) | (
            Data::Cookies
                | Data::Forms
                | Data::Favicons
                | Data::LocalStorage
                | Data::IndexedDb
                | Data::CacheStorage,
            Engine::Firefox
        )
    );
    if in_sqlite && !is_sqlite(input) {
        return Ok(Vec::new());
    }
    match (what, engine) {
        (Data::Bookmarks, Engine::Chromium) => chromium_bookmarks(input, b, p),
        (Data::Cookies, Engine::Chromium) => chromium_cookies(input, b, p),
        (Data::Forms, Engine::Chromium) => chromium_forms(input, b, p),
        (Data::Logins, Engine::Chromium) => chromium_logins(input, b, p),
        (Data::Extensions, Engine::Chromium) => chromium_extension(input, b, p),
        (Data::Cookies, Engine::Firefox) => firefox_cookies(input, b, p),
        (Data::Forms, Engine::Firefox) => firefox_forms(input, b, p),
        (Data::Logins, Engine::Firefox)
            if input.path.to_lowercase().ends_with("loginsperfield.db") =>
        {
            firefox_ios_logins(input, b, p)
        }
        (Data::Logins, Engine::Firefox) => firefox_logins(input, b, p),
        (Data::Extensions, Engine::Firefox) => firefox_extensions(input, b, p),
        (Data::Downloads, Engine::Safari) => safari::downloads(input, b, p),
        (Data::Bookmarks, Engine::Safari) => safari::bookmarks(input, b, p),
        (Data::Sessions, Engine::Safari) => safari::sessions(input, b, p),
        (Data::TopSites, Engine::Safari) => safari::top_sites(input, b, p),
        (Data::Cookies, Engine::Safari) => safari::cookies(input, b, p),
        (Data::Profile, Engine::Chromium) => profile::chromium(input, b, p),
        (Data::Profile, Engine::Firefox) => profile::firefox(input, b, p),
        (Data::TopSites, Engine::Chromium) => profile::top_sites(input, b, p),
        (Data::Typed, Engine::Chromium) => profile::typed(input, b, p),
        (Data::Favicons, Engine::Chromium) => profile::favicons_chromium(input, b, p),
        (Data::Favicons, Engine::Firefox) => profile::favicons_firefox(input, b, p),
        (Data::Sessions, Engine::Chromium) => chromium_sessions(input, b, p),
        (Data::Sessions, Engine::Firefox) => firefox_sessions(input, b, p),
        (Data::Bookmarks, Engine::Firefox) => Ok(Vec::new()),
        (Data::LocalStorage, Engine::Chromium) => local_storage::chromium(input, b, p),
        (Data::LocalStorage, Engine::Firefox)
            if input.path.to_lowercase().ends_with("/ls/data.sqlite") =>
        {
            local_storage::firefox_ls(input, b, p)
        }
        (Data::LocalStorage, Engine::Firefox) => local_storage::firefox_webappsstore(input, b, p),
        (Data::LocalStorage, Engine::Safari) => local_storage::webkit(input, b, p),
        (Data::IndexedDb, Engine::Chromium) => site_data::chromium_idb(input, b, p),
        (Data::IndexedDb, Engine::Firefox) => site_data::firefox_idb(input, b, p),
        (Data::CacheStorage, Engine::Chromium) => site_data::chromium_cache(input, b, p),
        (Data::CacheStorage, Engine::Firefox) => site_data::firefox_cache(input, b, p),
        (Data::HttpCache, Engine::Chromium) if input.path.ends_with("data_1") => {
            http_cache::chromium_blocks(input, b, p)
        }
        (Data::HttpCache, Engine::Chromium) => http_cache::chromium_simple(input, b, p),
        (Data::HttpCache, Engine::Firefox) => http_cache::firefox(input, b, p),
        (Data::Sync, Engine::Chromium) => sync::chromium(input, b, p),
        (Data::Huawei, Engine::Chromium) => huawei(input, b),
        (Data::Sync | Data::Huawei, _) => Ok(Vec::new()),
        // The rest of Safari's files are not read (yet), nor Chromium's/Firefox's downloads (in their history).
        (_, Engine::Safari | Engine::OperaTouch)
        | (Data::Downloads | Data::TopSites | Data::Typed, Engine::Firefox)
        | (Data::Downloads, _) => Ok(Vec::new()),
    }
}

/// What `each_row` hands each row to: the columns, the row id, the values;
/// `false` stops.
type RowVisit<'a> = dyn FnMut(&Cols, Option<i64>, &[Value]) -> bool + 'a;

/// The rows of `table` of a database, with the columns' positions; none when
/// the file has no such table.
fn each_row(input: &Input, table: &str, visit: &mut RowVisit) -> Result<(), String> {
    let db = super::open_sqlite(input)?;
    let Some(t) = db.table(table).map_err(|e| e.to_string())? else {
        return Ok(());
    };
    let cols = Cols::of(&t);
    db.scan(t.root, &mut |rowid, v| visit(&cols, rowid, &v))
        .map_err(|e| e.to_string())
}

fn chromium_cookies(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let keys = ValueKeys::new(input, b);
    let mut rows = Vec::new();
    each_row(input, "cookies", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.cookies", b, p);
        row.occurred = webkit(g("creation_utc"));
        let host = text(g("host_key"));
        let name = text(g("name"));
        row.title = name.clone();
        put(&mut row, "host", host);
        put(&mut row, "name", name);
        put(&mut row, "path", text(g("path")));
        let encrypted = g("encrypted_value").and_then(Value::as_blob);
        // The value is decrypted when the case's secrets open the user's
        // DPAPI master key (the password of their Windows session); else
        // never read.
        match text(g("value")).or_else(|| encrypted.and_then(|b| keys.decrypt(b))) {
            Some(value) => put(&mut row, "value", Some(value)),
            None if encrypted.is_some_and(|b| !b.is_empty()) => {
                put(&mut row, "protected", Some("encrypted".into()))
            }
            None => {}
        }
        put(&mut row, "secure", yes_no(g("is_secure")));
        put(&mut row, "http_only", yes_no(g("is_httponly")));
        put(&mut row, "date_created", webkit(g("creation_utc")));
        put(&mut row, "date_last_used", webkit(g("last_access_utc")));
        if g("has_expires").and_then(Value::as_int) != Some(0) {
            put(&mut row, "date_expires", webkit(g("expires_utc")));
        }
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

fn firefox_cookies(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut rows = Vec::new();
    each_row(input, "moz_cookies", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.cookies", b, p);
        let created = unix_us(g("creationtime"));
        row.occurred = created.clone();
        let name = text(g("name"));
        row.title = name.clone();
        put(&mut row, "host", text(g("host")));
        put(&mut row, "name", name);
        put(&mut row, "path", text(g("path")));
        put(&mut row, "value", text(g("value")));
        put(&mut row, "secure", yes_no(g("issecure")));
        put(&mut row, "http_only", yes_no(g("ishttponly")));
        put(&mut row, "date_created", created);
        put(&mut row, "date_last_used", unix_us(g("lastaccessed")));
        put(
            &mut row,
            "date_expires",
            g("expiry").and_then(Value::as_int).and_then(secs_text),
        );
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

/// A time of Chromium's `autofill` tables: seconds since 1970.
fn unix_secs(v: Option<&Value>) -> Option<String> {
    secs_text(v?.as_int()?)
}

fn chromium_forms(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut rows = Vec::new();
    each_row(input, "autofill", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.forms", b, p);
        let used = unix_secs(g("date_last_used")).or_else(|| unix_secs(g("date_created")));
        row.occurred = used.clone();
        let value = text(g("value"));
        row.title = value.clone();
        put(&mut row, "field", text(g("name")));
        put(&mut row, "value", value);
        put_int(&mut row, "times_used", g("count"));
        put(&mut row, "date_created", unix_secs(g("date_created")));
        put(&mut row, "date_last_used", unix_secs(g("date_last_used")));
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    // The addresses it fills forms with.
    rows.extend(addresses::chromium(input, b, p)?);
    rows.extend(addresses::cards(input, b, p)?);
    Ok(rows)
}

fn firefox_forms(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut rows = Vec::new();
    each_row(input, "moz_formhistory", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.forms", b, p);
        let used = unix_us(g("lastused")).or_else(|| unix_us(g("firstused")));
        row.occurred = used;
        let value = text(g("value"));
        row.title = value.clone();
        put(&mut row, "field", text(g("fieldname")));
        put(&mut row, "value", value);
        put_int(&mut row, "times_used", g("timesused"));
        put(&mut row, "date_created", unix_us(g("firstused")));
        put(&mut row, "date_last_used", unix_us(g("lastused")));
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

/// Saved logins: where, which account, how often, when, and the password when
/// the profile's key can be unwrapped (`chromium_decrypt`).
fn chromium_logins(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let keys = ValueKeys::new(input, b);
    let mut rows = Vec::new();
    each_row(input, "logins", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.logins", b, p);
        let last = webkit(g("date_last_used")).or_else(|| webkit(g("date_created")));
        row.occurred = last;
        let site = text(g("origin_url")).or_else(|| text(g("signon_realm")));
        row.title = site.clone();
        put(&mut row, "site", site);
        put(&mut row, "action_url", text(g("action_url")));
        put(&mut row, "username", text(g("username_value")));
        // The password is kept in the clear in the case, like the secrets it sits beside.
        put(
            &mut row,
            "password",
            Some(
                g("password_value")
                    .and_then(Value::as_blob)
                    .filter(|b| !b.is_empty())
                    .map(|b| keys.decrypt(b).unwrap_or_else(|| keys.why(b).into())),
            )
            .flatten(),
        );
        put_int(&mut row, "times_used", g("times_used"));
        put(&mut row, "date_created", webkit(g("date_created")));
        put(&mut row, "date_last_used", webkit(g("date_last_used")));
        put(
            &mut row,
            "date_password_changed",
            webkit(g("date_password_modified")),
        );
        if g("blacklisted_by_user").and_then(Value::as_int) == Some(1) {
            put(&mut row, "blocked", Some("never save for this site".into()));
        }
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

fn read_json(input: &Input, max: u64) -> Result<Option<Json>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(max))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    Ok(serde_json::from_str(&text).ok())
}

/// Firefox's `logins.json`: the sites with a saved login (the user name and
/// the password are encrypted with the profile's key: neither is read).
/// The key that opens a Firefox profile's logins: `key4.db` (else the old
/// `key3.db`) beside `logins.json`, unlocked with the empty master password
/// and then the case's secrets (`document_passwords`). `None` when the store
/// is missing, unreadable or locked by a password the case doesn't know.
fn firefox_login_key(input: &Input) -> Option<crate::mail::nss::LoginKey> {
    use crate::mail::nss::KeyMaterial;
    let material = if let Some(file) = (input.sibling)("key4.db") {
        let db = Database::open(file, (input.sibling)("key4.db-wal")).ok()?;
        KeyMaterial::read(&db).ok()?
    } else {
        let file = (input.sibling)("key3.db")?;
        let bytes = file.read_range(0..file.len().min(64 << 20)).ok()?;
        KeyMaterial::read_key3(&bytes).ok()?
    };
    std::iter::once(String::new())
        .chain(crate::crypto::document_passwords::get())
        .find_map(|password| material.unlock(&password))
}

/// The key of Firefox for iOS's per-field encryption (`appservices.key.logins.perfield`): an item
/// of the keychain of the backup, which the volume writes out opened
/// (`/_Backup/keychain-backup (decrypted).json`, `filesystem::ios_backup`), its secret a
/// JWK (`{"kty":"oct","k":"<256 bits, base64url>"}`). `None` without the file (a backup
/// that was not encrypted has no keychain) or without the item.
fn firefox_ios_login_key(input: &Input) -> Option<[u8; 32]> {
    use base64::Engine;
    let file = (input.sibling)("/_Backup/keychain-backup (decrypted).json")?;
    let bytes = file.read_range(0..file.len().min(256 << 20)).ok()?;
    let doc: Json = serde_json::from_slice(&bytes).ok()?;
    let item = doc.get("items")?.as_array()?.iter().find(|i| {
        i.get("table").and_then(Json::as_str) == Some("genp")
            && i.get("acct").and_then(Json::as_str) == Some("appservices.key.logins.perfield")
            && i.get("agrp")
                .and_then(Json::as_str)
                .is_some_and(|g| g.ends_with("org.mozilla.ios.Firefox"))
    })?;
    let jwk: Json = serde_json::from_str(item.get("v_Data")?.as_str()?).ok()?;
    let k = jwk.get("k")?.as_str()?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(k.trim_end_matches('='))
        .ok()?
        .try_into()
        .ok()
}

/// The `(username, password)` of a `secFields` value: a compact JWE (`dir`, `A256GCM`):
/// `header..iv.ciphertext.tag`, the header's own text the authenticated data, the
/// plain text a JSON object with `u` (the account) and `p` (the password).
fn firefox_ios_open(key: &[u8; 32], jwe: &str) -> Option<(Option<String>, Option<String>)> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit};
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let parts: Vec<&str> = jwe.trim().split('.').collect();
    let [header, encrypted_key, iv, cipher, tag] = parts.as_slice() else {
        return None;
    };
    // `dir`: no wrapped key.
    if !encrypted_key.is_empty() {
        return None;
    }
    let iv = b64.decode(iv).ok()?;
    let mut sealed = b64.decode(cipher).ok()?;
    sealed.extend(b64.decode(tag).ok()?);
    let plain = Aes256Gcm::new_from_slice(key)
        .ok()?
        .decrypt(
            iv.as_slice().try_into().ok()?,
            Payload {
                msg: &sealed,
                aad: header.as_bytes(),
            },
        )
        .ok()?;
    let fields: Json = serde_json::from_slice(&plain).ok()?;
    let field = |n: &str| {
        fields
            .get(n)
            .and_then(Json::as_str)
            .filter(|v| !v.is_empty())
            .map(String::from)
    };
    // The application writes the short names (`u`, `p`).
    Some((
        field("u").or_else(|| field("username")),
        field("p").or_else(|| field("password")),
    ))
}

/// Firefox for iOS's `profile.profile/loginsPerField.db` (`loginsM`): the site, the
/// names of the form's fields, the counts and the dates are clear; the account and the
/// password are in `secFields`, opened with the keychain's key when the backup has it.
fn firefox_ios_logins(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let key = firefox_ios_login_key(input);
    let mut rows = Vec::new();
    each_row(input, "loginsM", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.logins", b, p);
        let ms = |n: &str| {
            g(n).and_then(Value::as_int)
                .filter(|t| *t > 0)
                .and_then(|t| secs_text(t / 1000))
        };
        let last = ms("timelastused").or_else(|| ms("timecreated"));
        row.occurred = last.clone();
        let site = text(g("origin"));
        row.title = site.clone();
        put(&mut row, "site", site);
        put(&mut row, "action_url", text(g("formactionorigin")));
        let sealed = match g("secfields") {
            Some(Value::Text(t)) => Some(t.clone()),
            Some(Value::Blob(b)) => String::from_utf8(b.clone()).ok(),
            _ => None,
        };
        let opened = key
            .as_ref()
            .zip(sealed.as_deref())
            .and_then(|(k, s)| firefox_ios_open(k, s));
        let (user, password) = opened.unwrap_or_default();
        let why = if sealed.is_none() {
            None
        } else if key.is_some() {
            Some("(encrypted: the key did not open it)")
        } else {
            Some("(encrypted: the key is in the phone's keychain)")
        };
        put(&mut row, "username", user.or_else(|| why.map(String::from)));
        // The password is kept in the clear in the case, like the secrets it sits beside.
        put(
            &mut row,
            "password",
            password.or_else(|| why.map(String::from)),
        );
        put_int(&mut row, "times_used", g("timesused"));
        put(&mut row, "date_created", ms("timecreated"));
        put(&mut row, "date_last_used", ms("timelastused"));
        put(&mut row, "date_password_changed", ms("timepasswordchanged"));
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

fn firefox_logins(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = read_json(input, 64 << 20)? else {
        return Ok(Vec::new());
    };
    let key = firefox_login_key(input);
    let mut rows = Vec::new();
    for login in doc
        .get("logins")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let mut row = small_row("browsers.logins", b, p);
        let last = millis(login.get("timeLastUsed")).or_else(|| millis(login.get("timeCreated")));
        row.occurred = last.clone();
        let site = login
            .get("hostname")
            .and_then(Json::as_str)
            .map(String::from);
        row.title = site.clone();
        put(&mut row, "site", site);
        put(
            &mut row,
            "action_url",
            login
                .get("formSubmitURL")
                .and_then(Json::as_str)
                .map(String::from),
        );
        let field = |name: &str| login.get(name).and_then(Json::as_str);
        let read = |name: &str| key.as_ref()?.decrypt(field(name)?);
        put(
            &mut row,
            "username",
            Some(read("encryptedUsername").unwrap_or_else(|| "(encrypted)".into())),
        );
        // The password is kept in the clear in the case, like the secrets it sits beside.
        put(
            &mut row,
            "password",
            Some(read("encryptedPassword").unwrap_or_else(|| "(encrypted)".into())),
        );
        if let Some(n) = login
            .get("timesUsed")
            .and_then(Json::as_i64)
            .filter(|n| *n > 0)
        {
            row.data.insert("times_used".into(), n.into());
        }
        put(&mut row, "date_created", millis(login.get("timeCreated")));
        put(&mut row, "date_last_used", last);
        put(
            &mut row,
            "date_password_changed",
            millis(login.get("timePasswordChanged")),
        );
        rows.push(row);
        if rows.len() >= MAX_SMALL {
            break;
        }
    }
    // Sites the user told Firefox never to save a password for.
    for host in doc
        .get("disabledHosts")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(h) = host.as_str() {
            let mut row = small_row("browsers.logins", b, p);
            row.title = Some(h.to_string());
            put(&mut row, "site", Some(h.to_string()));
            put(&mut row, "blocked", Some("never save for this site".into()));
            rows.push(row);
        }
    }
    Ok(rows)
}

/// Chromium's bookmarks: a JSON tree (`roots`: the bookmarks bar, "other",
/// "mobile"/"synced"), one row for each address, with its folders' names.
fn chromium_bookmarks(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = read_json(input, 256 << 20)? else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    fn walk(
        node: &Json,
        folder: &str,
        depth: usize,
        b: &str,
        p: &str,
        rows: &mut Vec<NewArtifact>,
    ) {
        if depth > 64 || rows.len() >= MAX_SMALL {
            return;
        }
        let name = node.get("name").and_then(Json::as_str).unwrap_or("");
        match node.get("type").and_then(Json::as_str) {
            Some("url") => {
                let mut row = small_row("browsers.bookmarks", b, p);
                let added = webkit_json(node.get("date_added"));
                row.occurred = added.clone();
                row.title = Some(name.to_string()).filter(|n| !n.is_empty());
                put(&mut row, "title", Some(name.to_string()));
                put(
                    &mut row,
                    "url",
                    node.get("url").and_then(Json::as_str).map(String::from),
                );
                put(&mut row, "folder", Some(folder.to_string()));
                put(&mut row, "date_created", added);
                put(
                    &mut row,
                    "date_last_used",
                    webkit_json(node.get("date_last_used")),
                );
                rows.push(row);
            }
            _ => {
                let here = if folder.is_empty() {
                    name.to_string()
                } else {
                    format!("{folder}/{name}")
                };
                for child in node
                    .get("children")
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                {
                    walk(child, &here, depth + 1, b, p, rows);
                }
            }
        }
    }
    for root in doc
        .get("roots")
        .and_then(Json::as_object)
        .into_iter()
        .flat_map(|r| r.values())
        .filter(|v| v.is_object())
    {
        walk(root, "", 0, b, p, &mut rows);
    }
    Ok(rows)
}

/// Firefox's bookmarks: `moz_bookmarks` (folders and bookmarks, in a tree by
/// `parent`) and the addresses of `moz_places`; the tags are not bookmarks.
fn firefox_bookmarks(
    db: &Database,
    pages: &HashMap<i64, (String, Option<String>)>,
    out: &mut Sink,
) -> Result<(), String> {
    let Some(table) = db.table("moz_bookmarks").map_err(|e| e.to_string())? else {
        return Ok(());
    };
    let c = Cols::of(&table);
    struct Node {
        kind: i64,
        parent: i64,
        place: Option<i64>,
        title: Option<String>,
        added: Option<String>,
        modified: Option<String>,
    }
    let mut nodes: HashMap<i64, Node> = HashMap::new();
    db.scan(table.root, &mut |rowid, v| {
        let g = |n: &str| get(&v, c.at(n));
        if let Some(id) = rowid {
            nodes.insert(
                id,
                Node {
                    kind: g("type").and_then(Value::as_int).unwrap_or(0),
                    parent: g("parent").and_then(Value::as_int).unwrap_or(0),
                    place: g("fk").and_then(Value::as_int),
                    title: text(g("title")),
                    added: unix_us(g("dateadded")),
                    modified: unix_us(g("lastmodified")),
                },
            );
        }
        nodes.len() < MAX_SMALL
    })
    .map_err(|e| e.to_string())?;
    // The folders above a node, outermost first; the root's own name is dropped.
    let folder_of = |mut parent: i64| -> (String, bool) {
        let mut names = Vec::new();
        let mut tag = false;
        for _ in 0..64 {
            // 4: the tags' root folder.
            if parent == 4 {
                tag = true;
            }
            match nodes.get(&parent) {
                Some(n) if parent > 1 => {
                    names.push(n.title.clone().unwrap_or_default());
                    parent = n.parent;
                }
                _ => break,
            }
        }
        names.reverse();
        (names.join("/"), tag)
    };
    let mut ids: Vec<&i64> = nodes.keys().collect();
    ids.sort();
    for id in ids {
        let n = &nodes[id];
        let Some((url, page_title)) = (n.kind == 1)
            .then(|| n.place.and_then(|f| pages.get(&f)))
            .flatten()
        else {
            continue;
        };
        let (folder, tag) = folder_of(n.parent);
        if tag {
            continue;
        }
        let mut row = out.base("browsers.bookmarks");
        row.occurred = n.added.clone();
        let title = n.title.clone().or_else(|| page_title.clone());
        row.title = title.clone();
        row.origin_locator = Some(format!("bookmark {id}"));
        put(&mut row, "title", title);
        put(&mut row, "url", Some(url.clone()));
        put(&mut row, "folder", Some(folder));
        put(&mut row, "date_created", n.added.clone());
        put(&mut row, "date_modified", n.modified.clone());
        out.push(row);
    }
    Ok(())
}

/// A Chromium extension's `manifest.json`: its name (a `__MSG_x__` is read
/// from its `_locales`), version, permissions and update address; the
/// folder's id is the extension's.
fn chromium_extension(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(m) = read_json(input, 4 << 20)? else {
        return Ok(Vec::new());
    };
    let norm = input.path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let (id, version_dir) = match parts.len() {
        n if n >= 3 => (parts[n - 3], parts[n - 2]),
        _ => ("", ""),
    };
    let default_locale = m
        .get("default_locale")
        .and_then(Json::as_str)
        .map(String::from);
    // `__MSG_appName__`: the message of that name in the default locale.
    let resolve = |s: &str| -> String {
        let Some(key) = s.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) else {
            return s.to_string();
        };
        let locales = default_locale
            .iter()
            .map(String::as_str)
            .chain(["en", "en_US", "en_GB"]);
        for locale in locales {
            let Some(file) = (input.sibling)(&format!("_locales/{locale}/messages.json")) else {
                continue;
            };
            let Ok(bytes) = file.read_range(0..file.len().min(4 << 20)) else {
                continue;
            };
            let Ok(Json::Object(messages)) =
                serde_json::from_str(&super::powershell::decode(&bytes))
            else {
                continue;
            };
            let found = messages
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .and_then(|(_, v)| v.get("message"))
                .and_then(Json::as_str);
            if let Some(message) = found {
                return message.to_string();
            }
        }
        s.to_string()
    };
    let field = |k: &str| m.get(k).and_then(Json::as_str).map(&resolve);
    let mut row = small_row("browsers.extensions", b, p);
    let name = field("name");
    row.title = name.clone();
    put(&mut row, "name", name);
    put(&mut row, "extension_id", Some(id.to_string()));
    put(
        &mut row,
        "version",
        field("version").or_else(|| Some(version_dir.to_string())),
    );
    put(&mut row, "description", field("description"));
    let list = |k: &str| -> Vec<String> {
        m.get(k)
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    };
    let mut permissions = list("permissions");
    permissions.extend(list("host_permissions"));
    put(&mut row, "permissions", Some(permissions.join(", ")));
    put(&mut row, "source_url", field("update_url"));
    Ok(vec![row])
}

/// Firefox's `extensions.json`: what is installed in the profile -- the
/// built-in and system add-ons are left out.
fn firefox_extensions(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = read_json(input, 64 << 20)? else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for addon in doc
        .get("addons")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let location = addon.get("location").and_then(Json::as_str).unwrap_or("");
        if location.starts_with("app-builtin") || location.starts_with("app-system") {
            continue;
        }
        let s = |v: &Json, k: &str| v.get(k).and_then(Json::as_str).map(String::from);
        let locale = addon.get("defaultLocale");
        let mut row = small_row("browsers.extensions", b, p);
        let installed = millis(addon.get("installDate"));
        row.occurred = installed.clone();
        let name = locale.and_then(|l| s(l, "name")).or_else(|| s(addon, "id"));
        row.title = name.clone();
        put(&mut row, "name", name);
        put(&mut row, "extension_id", s(addon, "id"));
        put(&mut row, "version", s(addon, "version"));
        put(
            &mut row,
            "description",
            locale.and_then(|l| s(l, "description")),
        );
        let permissions: Vec<String> = addon
            .get("userPermissions")
            .map(|u| {
                let mut all = Vec::new();
                for key in ["permissions", "origins"] {
                    all.extend(
                        u.get(key)
                            .and_then(Json::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v.as_str().map(String::from)),
                    );
                }
                all
            })
            .unwrap_or_default();
        put(&mut row, "permissions", Some(permissions.join(", ")));
        let active = addon.get("active").and_then(Json::as_bool).unwrap_or(false);
        let disabled = addon
            .get("userDisabled")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        put(
            &mut row,
            "enabled",
            Some(
                if active {
                    "yes"
                } else if disabled {
                    "disabled by the user"
                } else {
                    "no"
                }
                .into(),
            ),
        );
        put(&mut row, "extension_type", s(addon, "type"));
        put(&mut row, "date_created", installed);
        put(&mut row, "date_modified", millis(addon.get("updateDate")));
        put(&mut row, "source_url", s(addon, "sourceURI"));
        rows.push(row);
    }
    Ok(rows)
}

// --- sessions and tabs ---------------------------------------------------------

/// Bytes of a session file read at most, and rows given.
const MAX_SESSION: u64 = 256 << 20;
const MAX_SESSION_ROWS: usize = 500_000;

/// A reader of the values of a Chromium "pickle": 4-byte aligned integers,
/// strings with their length first.
struct Pickle<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Pickle<'a> {
    fn i32(&mut self) -> Option<i32> {
        let v = i32::from_le_bytes(self.b.get(self.at..self.at + 4)?.try_into().ok()?);
        self.at += 4;
        Some(v)
    }
    fn i64(&mut self) -> Option<i64> {
        let v = i64::from_le_bytes(self.b.get(self.at..self.at + 8)?.try_into().ok()?);
        self.at += 8;
        Some(v)
    }
    /// A string: its byte length, the bytes, padding to four.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.i32()?).ok()?;
        let v = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n.checked_add(3)? / 4 * 4;
        Some(v)
    }
    /// A UTF-16 string: its length in characters, then the same.
    fn utf16(&mut self) -> Option<String> {
        let n = usize::try_from(self.i32()?).ok()?.checked_mul(2)?;
        let v = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n.checked_add(3)? / 4 * 4;
        let units: Vec<u16> = v
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

/// One page of a tab's history, as the session file records it.
#[derive(Default, Clone)]
struct Navigation {
    url: String,
    title: String,
    time: Option<String>,
    transition: Option<String>,
}

#[derive(Default)]
struct Tab {
    window: Option<i32>,
    selected: Option<i32>,
    entries: std::collections::BTreeMap<i32, Navigation>,
    /// When the tab was closed (Windows time in microseconds), if it was.
    closed: Option<i64>,
    pinned: bool,
    /// Its group (the group's token, high and low), if it is in one.
    group: Option<(u64, u64)>,
    /// Pages the tab's history no longer has (pruned), kept: they were visited.
    pruned: Vec<Navigation>,
}

impl Tab {
    /// `count` pages from `index` pruned (Chromium drops them from the tab's
    /// history: a back list cut, or the forward pages replaced by a new
    /// navigation): set aside, the pages after them moving down.
    fn prune(&mut self, index: i32, count: i32) {
        if count <= 0 {
            return;
        }
        let end = index.saturating_add(count);
        let kept = std::mem::take(&mut self.entries);
        for (i, nav) in kept {
            if i < index {
                self.entries.insert(i, nav);
            } else if i >= end {
                self.entries.insert(i - count, nav);
            } else if self.pruned.len() < 10_000 {
                self.pruned.push(nav);
            }
        }
    }
}

/// What a session file builds: the tabs by id, when each window was closed,
/// the tab groups' titles by their token.
type SnssSession = (
    std::collections::BTreeMap<i32, Tab>,
    std::collections::HashMap<i32, i64>,
    std::collections::HashMap<(u64, u64), String>,
);

/// The commands of a Chromium session file (`SNSS`): the tabs they build.
fn snss_tabs(b: &[u8], restore: bool) -> Option<SnssSession> {
    if b.get(..4) != Some(b"SNSS") {
        return None;
    }
    let mut tabs: std::collections::BTreeMap<i32, Tab> = Default::default();
    // The tab groups' titles, by the group's token.
    let mut groups: std::collections::HashMap<(u64, u64), String> = Default::default();
    let mut windows_closed: std::collections::HashMap<i32, i64> = Default::default();
    let mut at = 8;
    while let Some(size) = b
        .get(at..at + 2)
        .map(|s| usize::from(u16::from_le_bytes([s[0], s[1]])))
    {
        if size == 0 {
            break;
        }
        let Some(command) = b.get(at + 2..at + 2 + size) else {
            break;
        };
        at += 2 + size;
        // The tab-restore service (`Tabs_*`: the recently closed tabs) numbers
        // its commands differently: 1 is a page, 4 the page shown and when.
        let (id, payload) = match (restore, command[0]) {
            (true, 1) => (6, &command[1..]),
            (true, 4) => (18, &command[1..]),
            (true, _) => continue,
            (false, id) => (id, &command[1..]),
        };
        let int = |o: usize| -> Option<i32> {
            Some(i32::from_le_bytes(payload.get(o..o + 4)?.try_into().ok()?))
        };
        let u64_at = |o: usize| -> Option<u64> {
            Some(u64::from_le_bytes(payload.get(o..o + 8)?.try_into().ok()?))
        };
        match id {
            // SetPinnedState: tab, pinned (a byte).
            12 if !restore => {
                if let (Some(t), Some(&pinned)) = (int(0), payload.get(4)) {
                    tabs.entry(t).or_default().pinned = pinned != 0;
                }
            }
            // SetTabGroup: tab, (padding), the group's token high and low, whether
            // the tab has a group.
            25 if !restore => {
                if let (Some(t), Some(high), Some(low), Some(&has)) =
                    (int(0), u64_at(8), u64_at(16), payload.get(24))
                {
                    tabs.entry(t).or_default().group = (has != 0).then_some((high, low));
                }
            }
            // SetTabGroupMetadata2: a pickle -- the group's token, its title.
            27 if !restore => {
                let mut p = Pickle { b: payload, at: 4 };
                if let (Some(high), Some(low), Some(title)) = (p.i64(), p.i64(), p.utf16()) {
                    groups.insert((high as u64, low as u64), title);
                }
            }
            // TabNavigationPathPruned: tab, index, count.
            24 if !restore => {
                if let (Some(t), Some(i), Some(n)) = (int(0), int(4), int(8)) {
                    tabs.entry(t).or_default().prune(i, n);
                }
            }
            // The older forms: pruned from the back (tab, index: what follows
            // goes), from the front (tab, count).
            5 if !restore => {
                if let (Some(t), Some(i)) = (int(0), int(4)) {
                    tabs.entry(t).or_default().prune(i, i32::MAX - i.max(0));
                }
            }
            11 if !restore => {
                if let (Some(t), Some(n)) = (int(0), int(4)) {
                    tabs.entry(t).or_default().prune(0, n);
                }
            }
            // SetTabWindow: window, tab.
            0 => {
                if let (Some(w), Some(t)) = (int(0), int(4)) {
                    tabs.entry(t).or_default().window = Some(w);
                }
            }
            // SetSelectedNavigationIndex: tab, index.
            7 => {
                if let (Some(t), Some(i)) = (int(0), int(4)) {
                    tabs.entry(t).or_default().selected = Some(i);
                }
            }
            // Tab restore's selected page: tab, index, then when (the tab
            // is one of the closed ones).
            18 => {
                if let (Some(t), Some(i), Some(when)) = (
                    int(0),
                    int(4),
                    payload
                        .get(8..16)
                        .and_then(|v| v.try_into().ok())
                        .map(i64::from_le_bytes),
                ) {
                    let tab = tabs.entry(t).or_default();
                    tab.selected = Some(i);
                    tab.closed = Some(when);
                }
            }
            // TabClosed / WindowClosed: id, then the time (8-byte aligned).
            16 | 17 => {
                if let (Some(t), Some(when)) = (
                    int(0),
                    payload
                        .get(8..16)
                        .and_then(|v| v.try_into().ok())
                        .map(i64::from_le_bytes),
                ) {
                    if id == 16 {
                        tabs.entry(t).or_default().closed = Some(when);
                    } else {
                        windows_closed.insert(t, when);
                    }
                }
            }
            // UpdateTabNavigation: a pickle (its size first), the tab, the
            // index, the address, the title, the page state, and more.
            6 => {
                let mut p = Pickle { b: payload, at: 4 };
                let (Some(tab), Some(index)) = (p.i32(), p.i32()) else {
                    continue;
                };
                let (Some(url), Some(title)) = (p.bytes(), p.utf16()) else {
                    continue;
                };
                let mut nav = Navigation {
                    url: String::from_utf8_lossy(url).into_owned(),
                    title,
                    ..Default::default()
                };
                // The page state, the transition, the post flag, the referrer, its policy,
                // the original address, the user-agent flag, then the time.
                if let (Some(_state), Some(transition), Some(_post)) = (p.bytes(), p.i32(), p.i32())
                {
                    nav.transition = Some(chromium_transition(i64::from(transition)));
                    if p.bytes().is_some()
                        && p.i32().is_some()
                        && p.bytes().is_some()
                        && p.i32().is_some()
                    {
                        nav.time = p.i64().and_then(|us| webkit(Some(&Value::Int(us))));
                    }
                }
                tabs.entry(tab).or_default().entries.insert(index, nav);
            }
            _ => {}
        }
    }
    Some((tabs, windows_closed, groups))
}

/// Huawei Browser's `huawei_browser.db` (Room, Unix milliseconds):
/// `history_record` (the visits: address, title, time), `search_history_record`
/// (the searches: `key`, `time_stamp`), `bookmark_new_item_record` (the
/// bookmarks: `name`, `url`, `create_time`, `last_modify`; folders left out).
fn huawei(input: &Input, b: &str) -> Result<Vec<NewArtifact>, String> {
    let p = "Default";
    let ms = |v: Option<&Value>| {
        v.and_then(Value::as_int)
            .filter(|t| *t > 0)
            .and_then(crate::util::unix_millis_text)
    };
    let mut rows = Vec::new();
    each_row(input, "history_record", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let Some(url) = text(g("url")) else {
            return true;
        };
        let mut r = small_row("browsers.history", b, p);
        r.title = text(g("title")).or_else(|| Some(url.clone()));
        r.occurred = ms(g("visit_time"));
        r.origin_locator = g("id")
            .and_then(Value::as_int)
            .map(|i| format!("history_record {i}"));
        put(&mut r, "url", Some(url));
        put(&mut r, "title", text(g("title")));
        put(&mut r, "visit_time", ms(g("visit_time")));
        rows.push(r);
        rows.len() < MAX_SMALL
    })?;
    each_row(input, "search_history_record", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let Some(term) = text(g("key")) else {
            return true;
        };
        let mut r = small_row("browsers.searches", b, p);
        r.title = Some(term.clone());
        r.occurred = ms(g("time_stamp"));
        put(&mut r, "term", Some(term));
        put(&mut r, "visit_time", ms(g("time_stamp")));
        put(&mut r, "url", text(g("url_addr")));
        rows.push(r);
        rows.len() < MAX_SMALL
    })?;
    each_row(input, "bookmark_new_item_record", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let (Some(url), false) = (
            text(g("url")),
            g("is_directory").and_then(Value::as_int) == Some(1),
        ) else {
            return true;
        };
        let mut r = small_row("browsers.bookmarks", b, p);
        r.title = text(g("name")).or_else(|| Some(url.clone()));
        r.occurred = ms(g("create_time"));
        put(&mut r, "title", text(g("name")));
        put(&mut r, "url", Some(url));
        put(&mut r, "date_created", ms(g("create_time")));
        put(&mut r, "date_modified", ms(g("last_modify")));
        rows.push(r);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

/// Opera for Android's tabs (`app_opera/session_db`): `tab` (the page shown,
/// `current_entry`), `navigation_entry` (a tab's pages: `ix`, the address, the
/// title in UTF-16LE), `recently_closed_tab`. No time is kept.
fn opera_sessions(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut current = HashMap::new();
    each_row(input, "tab", &mut |c, _, v| {
        if let (Some(t), Some(e)) = (
            get(v, c.at("tab")).and_then(Value::as_int),
            get(v, c.at("current_entry")).and_then(Value::as_int),
        ) {
            current.insert(t, e);
        }
        true
    })?;
    let mut closed = HashSet::new();
    each_row(input, "recently_closed_tab", &mut |c, _, v| {
        if let Some(t) = get(v, c.at("tab")).and_then(Value::as_int) {
            closed.insert(t);
        }
        true
    })?;
    let mut rows = Vec::new();
    each_row(input, "navigation_entry", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let (Some(tab), Some(ix)) = (
            g("tab").and_then(Value::as_int),
            g("ix").and_then(Value::as_int),
        ) else {
            return true;
        };
        let Some(url) = text(g("virtual_url")).or_else(|| text(g("url"))) else {
            return true;
        };
        let title = g("title").and_then(|t| match t {
            Value::Blob(b) => Some(String::from_utf16_lossy(
                &b.chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            )),
            other => other.as_text().map(String::from),
        });
        let mut row = small_row("browsers.sessions", b, p);
        row.title = title
            .clone()
            .filter(|t| !t.is_empty())
            .or_else(|| Some(url.clone()));
        row.origin_locator = Some(format!("session_db tab {tab} entry {ix}"));
        put(&mut row, "url", Some(url));
        put(&mut row, "title", title);
        put(&mut row, "file", Some("session_db".into()));
        row.data.insert("session_tab".into(), tab.into());
        row.data.insert("session_position".into(), (ix + 1).into());
        if current.get(&tab) == Some(&ix) {
            put(&mut row, "session_current", Some("yes".into()));
        }
        if closed.contains(&tab) {
            put(&mut row, "session_closed", Some("recently closed".into()));
        }
        rows.push(row);
        rows.len() < MAX_SESSION_ROWS
    })?;
    Ok(rows)
}

/// A tab of Chrome for Android (`app_tabs/<window>/tab<id>`, `TabState`): when
/// it was last shown (milliseconds since 1970, big-endian), its state's length
/// (big-endian), then the state -- a pickle: the number of pages, the page
/// shown, and each page (its length, then the same record as a session's
/// navigation: index, address, title, page state, transition, post flag,
/// referrer, policy, original address, user-agent flag, time).
fn android_tab(input: &Input, b: &str) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_SESSION))
        .map_err(|e| e.to_string())?;
    let parts: Vec<&str> = input.path.rsplit('/').take(2).collect();
    let name = parts.first().copied().unwrap_or("");
    let window = parts.get(1).copied().unwrap_or("");
    let tab: i64 = name.trim_start_matches("tab").parse().unwrap_or(0);
    let be = |r: std::ops::Range<usize>| bytes.get(r).map(<[u8]>::to_vec);
    let (Some(shown), Some(len)) = (be(0..8), be(8..12)) else {
        return Ok(Vec::new());
    };
    let shown = i64::from_be_bytes(shown.try_into().unwrap_or_default());
    let len = u32::from_be_bytes(len.try_into().unwrap_or_default()) as usize;
    let Some(state) = bytes.get(12..12usize.saturating_add(len)) else {
        return Ok(Vec::new());
    };
    let mut p = Pickle { b: state, at: 4 };
    let (Some(_version), Some(count), Some(current)) = (p.i32(), p.i32(), p.i32()) else {
        return Ok(Vec::new());
    };
    let file = format!("app_tabs/{window}/{name}");
    let mut rows = Vec::new();
    for i in 0..count.clamp(0, 10_000) {
        let Some(size) = p.i32().and_then(|s| usize::try_from(s).ok()) else {
            break;
        };
        let start = p.at;
        let Some(entry) = state.get(start..start.saturating_add(size)) else {
            break;
        };
        p.at = start + size;
        let mut e = Pickle { b: entry, at: 4 };
        let (Some(_index), Some(url), Some(title)) = (e.i32(), e.bytes(), e.utf16()) else {
            continue;
        };
        let url = String::from_utf8_lossy(url).into_owned();
        if url.is_empty() {
            continue;
        }
        let mut nav = Navigation {
            url,
            title,
            ..Default::default()
        };
        if let (Some(_state), Some(transition), Some(_post)) = (e.bytes(), e.i32(), e.i32()) {
            nav.transition = Some(chromium_transition(i64::from(transition)));
            if e.bytes().is_some() && e.i32().is_some() && e.bytes().is_some() && e.i32().is_some()
            {
                nav.time = e.i64().and_then(|us| webkit(Some(&Value::Int(us))));
            }
        }
        let mut row = small_row("browsers.sessions", b, "Default");
        row.occurred = nav.time.clone();
        row.title = Some(nav.title.clone())
            .filter(|t| !t.is_empty())
            .or_else(|| Some(nav.url.clone()));
        row.origin_locator = Some(format!("{file} entry {i}"));
        put(&mut row, "url", Some(nav.url));
        put(&mut row, "title", Some(nav.title));
        put(&mut row, "visit_time", nav.time);
        put(&mut row, "transition", nav.transition);
        put(&mut row, "file", Some(file.clone()));
        row.data.insert("session_tab".into(), tab.into());
        match window.parse::<i64>() {
            Ok(w) => {
                row.data.insert("session_window".into(), w.into());
            }
            // A tab another application opened (a "custom tab").
            Err(_) => put(
                &mut row,
                "session_closed",
                Some("opened by an application".into()),
            ),
        }
        row.data.insert("session_position".into(), (i + 1).into());
        if i == current {
            put(&mut row, "session_current", Some("yes".into()));
            put(&mut row, "last_shown", crate::util::unix_millis_text(shown));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn chromium_sessions(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    if input.path.to_ascii_lowercase().contains("/app_tabs/") {
        return android_tab(input, b);
    }
    if input
        .path
        .to_ascii_lowercase()
        .ends_with("/app_opera/session_db")
    {
        return opera_sessions(input, b, p);
    }
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_SESSION))
        .map_err(|e| e.to_string())?;
    let restore = {
        let name = input
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_lowercase();
        name.starts_with("tabs_") || name.ends_with(" tabs")
    };
    let Some((tabs, windows_closed, groups)) = snss_tabs(&bytes, restore) else {
        return Ok(Vec::new());
    };
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let mut rows = Vec::new();
    'tabs: for (tab, t) in &tabs {
        let closed = t
            .closed
            .or_else(|| t.window.and_then(|w| windows_closed.get(&w).copied()));
        let pages = t
            .entries
            .iter()
            .map(|(i, nav)| (Some(*i), nav))
            .chain(t.pruned.iter().map(|nav| (None, nav)));
        for (index, nav) in pages {
            if nav.url.is_empty() {
                continue;
            }
            let mut row = small_row("browsers.sessions", b, p);
            row.occurred = nav.time.clone();
            row.title = Some(nav.title.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| Some(nav.url.clone()));
            row.origin_locator = Some(match index {
                Some(i) => format!("{file} tab {tab} entry {i}"),
                None => format!("{file} tab {tab} pruned entry"),
            });
            put(&mut row, "url", Some(nav.url.clone()));
            put(&mut row, "title", Some(nav.title.clone()));
            put(&mut row, "visit_time", nav.time.clone());
            put(&mut row, "transition", nav.transition.clone());
            put(&mut row, "file", Some(file.clone()));
            row.data.insert("session_tab".into(), (*tab).into());
            if let Some(w) = t.window {
                row.data.insert("session_window".into(), w.into());
            }
            match index {
                Some(i) => {
                    row.data.insert("session_position".into(), (i + 1).into());
                    if t.selected == Some(i) {
                        put(&mut row, "session_current", Some("yes".into()));
                    }
                }
                // No longer in the tab's history (Chromium pruned it).
                None => put(&mut row, "session_pruned", Some("yes".into())),
            }
            if t.pinned {
                put(&mut row, "session_pinned", Some("yes".into()));
            }
            if let Some(g) = t.group {
                put(
                    &mut row,
                    "session_group",
                    Some(
                        groups
                            .get(&g)
                            .filter(|t| !t.is_empty())
                            .cloned()
                            .unwrap_or_else(|| format!("{:016x}{:016x}", g.0, g.1)),
                    ),
                );
            }
            if let Some(when) = closed {
                put(
                    &mut row,
                    "session_closed",
                    Some(
                        webkit(Some(&Value::Int(when)))
                            .map_or("closed".into(), |d| format!("closed {d}")),
                    ),
                );
            }
            rows.push(row);
            if rows.len() >= MAX_SESSION_ROWS {
                break 'tabs;
            }
        }
    }
    Ok(rows)
}

/// Firefox for Android's open tabs in the shape of desktop's session: one
/// window, a tab each -- its pages and the one shown from its `GECKO_STATE`
/// (`history`: `entries`, `index`), the tab's last access.
fn fenix_as_desktop(json: Json) -> Json {
    let tabs: Vec<Json> = json
        .get("sessionStateTuples")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let session = t.get("session")?;
            let state = t
                .get("engineSession")
                .and_then(|e| e.get("GECKO_STATE"))
                .and_then(|g| match g {
                    Json::String(s) => serde_json::from_str::<Json>(s).ok(),
                    other => Some(other.clone()),
                });
            let history = state.as_ref().and_then(|s| s.get("history"));
            let mut tab = serde_json::Map::new();
            match history.and_then(|h| h.get("entries")) {
                Some(entries) => {
                    tab.insert("entries".into(), entries.clone());
                    tab.insert(
                        "index".into(),
                        history
                            .and_then(|h| h.get("index"))
                            .cloned()
                            .unwrap_or(Json::Null),
                    );
                }
                // No history kept: the tab's own page.
                None => {
                    tab.insert(
                        "entries".into(),
                        serde_json::json!([{
                            "url": session.get("url"),
                            "title": session.get("title"),
                        }]),
                    );
                    tab.insert("index".into(), 1.into());
                }
            }
            if let Some(at) = session.get("lastAccess") {
                tab.insert("lastAccessed".into(), at.clone());
            }
            if let Some(form) = state.as_ref().and_then(|s| s.get("formdata")) {
                tab.insert("formdata".into(), form.clone());
            }
            Some(Json::Object(tab))
        })
        .collect();
    serde_json::json!({ "windows": [{ "tabs": tabs }] })
}

/// What a page of a Firefox session had typed in its forms, never submitted
/// perhaps (`formdata`: fields by `id` and by `xpath`, and the page's frames'
/// own, `children`): `field = value` a line.
fn firefox_form_data(entry: &Json) -> Option<String> {
    fn visit(e: &Json, depth: u32, out: &mut Vec<String>) {
        if depth > 8 || out.len() > 1000 {
            return;
        }
        if let Some(form) = e.get("formdata") {
            for part in ["id", "xpath"] {
                for (field, value) in form
                    .get(part)
                    .and_then(Json::as_object)
                    .into_iter()
                    .flatten()
                {
                    let value = match value {
                        Json::String(s) => s.clone(),
                        // A list's choice: `{"selectedIndex": 2, "value": "..."}`.
                        Json::Object(o) => o
                            .get("value")
                            .and_then(Json::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| value.to_string()),
                        other => other.to_string(),
                    };
                    if !value.is_empty() {
                        out.push(format!("{field} = {value}"));
                    }
                }
            }
        }
        for child in e
            .get("children")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            visit(child, depth + 1, out);
        }
    }
    let mut lines = Vec::new();
    visit(entry, 0, &mut lines);
    let text = lines.join("\n");
    (!text.is_empty()).then(|| text.chars().take(64 * 1024).collect())
}

/// `mozLz40\0`, the decompressed size, an LZ4 block: Firefox's JSON files.
fn mozlz4(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.get(..8) != Some(b"mozLz40\0") {
        return None;
    }
    let size = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
    if size > 512 << 20 {
        return None;
    }
    lz4_flex::block::decompress(bytes.get(12..)?, size).ok()
}

/// A file of Firefox for iOS's `profile.profile/`: `window-data/window-<UUID>` (and its
/// backup folder) or `tab-session-data/tab-<UUID>`.
fn is_firefox_ios_session(name: &str, parent: Option<&str>) -> bool {
    match parent {
        Some("window-data" | "window-data-backup") => name.starts_with("window-"),
        Some("tab-session-data") => name.starts_with("tab-"),
        _ => false,
    }
}

/// A time of Apple's (seconds since 2001) as text.
fn cocoa_secs(t: f64) -> Option<String> {
    // `1e300` is finite: converted, it saturates -- the sum is checked.
    (t.is_finite() && t > 0.0)
        .then(|| (t as i64).checked_add(978_307_200).and_then(secs_text))
        .flatten()
}

/// Firefox for iOS's `window-data/window-<UUID>`: `tabData`, a tab each (`title`,
/// `siteUrl`, `createdAtTime` and `lastUsedTime` in Apple's seconds, `isPrivate`, `id`:
/// the name of its `tab-session-data/tab-<id>` and of its screenshot), and the
/// `activeTabId`.
fn firefox_ios_window(
    bytes: &[u8],
    file: &str,
    folder: &str,
    b: &str,
    p: &str,
) -> Vec<NewArtifact> {
    let Some(json) = serde_json::from_slice::<Json>(bytes).ok() else {
        return Vec::new();
    };
    let active = json.get("activeTabId").and_then(Json::as_str);
    let mut rows = Vec::new();
    for (i, tab) in json
        .get("tabData")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .take(MAX_SESSION_ROWS)
        .enumerate()
    {
        let id = tab.get("id").and_then(Json::as_str).unwrap_or("");
        let url = tab.get("siteUrl").and_then(Json::as_str).unwrap_or("");
        let title = tab.get("title").and_then(Json::as_str).unwrap_or("");
        if url.is_empty() && title.is_empty() {
            continue;
        }
        let when = tab
            .get("lastUsedTime")
            .and_then(Json::as_f64)
            .and_then(cocoa_secs);
        let mut row = small_row("browsers.sessions", b, p);
        row.occurred = when.clone();
        row.title = Some(title.to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| Some(url.to_string()));
        row.origin_locator = Some(format!("{folder}/{file} tab {id}"));
        put(&mut row, "url", Some(url.to_string()));
        put(&mut row, "title", Some(title.to_string()));
        put(&mut row, "visit_time", when);
        put(&mut row, "file", Some(file.to_string()));
        row.data.insert("session_window".into(), 1.into());
        row.data.insert("session_tab".into(), (i + 1).into());
        row.data.insert("session_position".into(), 1.into());
        if active == Some(id) {
            put(&mut row, "session_current", Some("yes".into()));
        }
        if tab.get("isPrivate").and_then(Json::as_bool) == Some(true) {
            put(&mut row, "transition", Some("private tab".into()));
        }
        put(
            &mut row,
            "created",
            tab.get("createdAtTime")
                .and_then(Json::as_f64)
                .and_then(cocoa_secs),
        );
        rows.push(row);
    }
    rows
}

/// Firefox for iOS's `tab-session-data/tab-<UUID>`: WebKit's session state of a tab --
/// four bytes (the version) then a property list whose `SessionHistory` has the
/// pages the tab went through (`SessionHistoryEntries`: `…URL`, `…Title`) and the one
/// shown (`SessionHistoryCurrentIndex`, from 0).
fn firefox_ios_tab(bytes: &[u8], file: &str, b: &str, p: &str) -> Vec<NewArtifact> {
    let body = if bytes.starts_with(b"bplist") {
        bytes
    } else {
        bytes.get(4..).unwrap_or(&[])
    };
    let Ok(doc) = crate::util::plist_value(body) else {
        return Vec::new();
    };
    let Some(history) = doc
        .as_dictionary()
        .and_then(|d| d.get("SessionHistory"))
        .and_then(plist::Value::as_dictionary)
    else {
        return Vec::new();
    };
    // The index is a string in this file and a number in others.
    let current = history.get("SessionHistoryCurrentIndex").and_then(|v| {
        v.as_string()
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| v.as_signed_integer())
    });
    let mut rows = Vec::new();
    for (i, e) in history
        .get("SessionHistoryEntries")
        .and_then(plist::Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_SESSION_ROWS)
        .enumerate()
    {
        let Some(e) = e.as_dictionary() else { continue };
        let url = e
            .get("SessionHistoryEntryURL")
            .and_then(plist::Value::as_string)
            .unwrap_or("");
        let title = e
            .get("SessionHistoryEntryTitle")
            .and_then(plist::Value::as_string)
            .unwrap_or("");
        if url.is_empty() {
            continue;
        }
        let mut row = small_row("browsers.sessions", b, p);
        row.title = Some(title.to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| Some(url.to_string()));
        row.origin_locator = Some(format!("{file} entry {i}"));
        put(&mut row, "url", Some(url.to_string()));
        put(&mut row, "title", Some(title.to_string()));
        put(&mut row, "file", Some(file.to_string()));
        row.data.insert("session_position".into(), (i + 1).into());
        if current == Some(i as i64) {
            put(&mut row, "session_current", Some("yes".into()));
        }
        rows.push(row);
    }
    rows
}

fn firefox_sessions(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_SESSION))
        .map_err(|e| e.to_string())?;
    // Firefox for iOS keeps them as plain files in `profile.profile/`.
    let norm = input.path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    if let [.., folder, name] = parts.as_slice() {
        match *folder {
            "window-data" | "window-data-backup" => {
                return Ok(firefox_ios_window(&bytes, name, folder, b, p));
            }
            "tab-session-data" => return Ok(firefox_ios_tab(&bytes, name, b, p)),
            _ => {}
        }
    }
    // Firefox for Android: `{"selectedTabId", "sessionStateTuples": [{"session":
    // {...the tab}, "engineSession": {"GECKO_STATE": "<the tab's history, as
    // desktop's sessions keep it, JSON in a string>"}}]}` -- made desktop's
    // shape, one window.
    let fenix = input
        .path
        .to_ascii_lowercase()
        .ends_with("mozilla_components_session_storage_gecko.json");
    let json = if fenix {
        serde_json::from_slice::<Json>(&bytes)
            .ok()
            .map(fenix_as_desktop)
    } else {
        mozlz4(&bytes).and_then(|j| serde_json::from_slice::<Json>(&j).ok())
    };
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let mut rows: Vec<NewArtifact> = Vec::new();
    // A tab's pages: `entries` (the session history), the displayed one is `index`.
    let mut tab_rows =
        |tab: &Json, window: usize, number: usize, when: Option<String>, closed: Option<String>| {
            let current = tab.get("index").and_then(Json::as_i64);
            for (i, e) in tab
                .get("entries")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let Some(url) = e
                    .get("url")
                    .and_then(Json::as_str)
                    .filter(|u| !u.is_empty())
                else {
                    continue;
                };
                let title = e.get("title").and_then(Json::as_str).unwrap_or("");
                let mut row = small_row("browsers.sessions", b, p);
                row.occurred = when.clone();
                row.title = Some(title.to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| Some(url.to_string()));
                row.origin_locator = Some(format!("{file} window {window} tab {number} entry {i}"));
                put(&mut row, "url", Some(url.to_string()));
                put(&mut row, "title", Some(title.to_string()));
                put(&mut row, "visit_time", when.clone());
                put(&mut row, "file", Some(file.clone()));
                row.data.insert("session_window".into(), window.into());
                row.data.insert("session_tab".into(), number.into());
                row.data.insert("session_position".into(), (i + 1).into());
                // What was typed in its forms: the page's own (older versions), or
                // the tab's, for the page it shows (the recent ones).
                let mut form = firefox_form_data(e);
                if current == Some(i as i64 + 1) {
                    put(&mut row, "session_current", Some("yes".into()));
                    form = form.or_else(|| firefox_form_data(tab));
                }
                put(&mut row, "form_data", form);
                put(&mut row, "session_closed", closed.clone());
                rows.push(row);
            }
        };
    let windows = |list: Option<&Json>| -> Vec<Json> {
        list.and_then(Json::as_array).cloned().unwrap_or_default()
    };
    let mut n = 0;
    let mut visit_window = |w: &Json, closed_window: Option<String>, n: usize| {
        for (t, tab) in w
            .get("tabs")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            tab_rows(
                tab,
                n,
                t + 1,
                millis(tab.get("lastAccessed")),
                closed_window.clone().map(|c| format!("window closed {c}")),
            );
        }
        for (t, closed) in w
            .get("_closedTabs")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let when = millis(closed.get("closedAt"));
            if let Some(state) = closed.get("state") {
                tab_rows(
                    state,
                    n,
                    1000 + t,
                    when.clone(),
                    Some(when.map_or("tab closed".into(), |c| format!("tab closed {c}"))),
                );
            }
        }
    };
    for w in windows(json.get("windows")) {
        n += 1;
        visit_window(&w, None, n);
    }
    for w in windows(json.get("_closedWindows")) {
        n += 1;
        let at = millis(w.get("closedAt")).unwrap_or_default();
        visit_window(&w, Some(at), n);
    }
    rows.truncate(MAX_SESSION_ROWS);
    Ok(rows)
}

// --- Chromium's own encryption (`os_crypt`, `Local State`) ------------------

/// The key a Chromium profile seals its cookies and passwords with, by the
/// operating system it ran on.
enum OsCryptKey {
    /// Windows (Chrome 80+): `Local State`'s AES-256-GCM key.
    Gcm(Vec<u8>),
    /// macOS (the "Safe Storage" item of the login keychain) and Linux
    /// (`peanuts`): AES-128-CBC.
    Cbc(Vec<u8>),
}

/// What opens the values of a Chromium profile's cookies and passwords: the
/// profile's own key ([`OsCryptKey`]) and, for the values a Windows profile
/// from before Chrome 80 (or one upgraded since) still has as DPAPI blobs of
/// their own, the user's master keys, each unlocked once.
struct ValueKeys<'a> {
    input: &'a Input<'a>,
    os: Option<OsCryptKey>,
    master: std::cell::RefCell<HashMap<String, Option<Vec<u8>>>>,
    /// `v20`'s own chain ([`chromium_app_bound`]): computed once, only when a
    /// `v20` value is actually met (reading the machine's hives and the
    /// user's `Protect` folder is not free).
    app_bound: std::cell::OnceCell<AppBound>,
}

/// A DPAPI blob: version 1, then the provider's GUID `df9d8cd0-1501-11d1-8c7a-00c04fc297eb`.
const DPAPI_HEADER: [u8; 8] = [1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf];

impl<'a> ValueKeys<'a> {
    fn new(input: &'a Input<'a>, browser: &str) -> Self {
        ValueKeys {
            input,
            os: chromium_os_crypt_key(input, browser),
            master: Default::default(),
            app_bound: Default::default(),
        }
    }

    /// A value protected the way Chromium protects a cookie or a saved
    /// password, opened when its key is known. `None` leaves the caller's own
    /// "(encrypted)"/"protected" marker in place. Since Chrome 130 a cookie's
    /// plaintext starts with the SHA-256 of its host: dropped when it is not text.
    fn decrypt(&self, raw: &[u8]) -> Option<String> {
        let plain = if raw.starts_with(&DPAPI_HEADER) {
            self.dpapi(raw)?
        } else {
            match self.os.as_ref()? {
                OsCryptKey::Gcm(k) => crate::crypto::dpapi::chromium_gcm_decrypt(k, raw)?,
                OsCryptKey::Cbc(k) => crate::crypto::dpapi::chromium_cbc_decrypt(k, raw)?,
            }
        };
        String::from_utf8(plain.clone())
            .ok()
            .or_else(|| String::from_utf8(plain.get(32..)?.to_vec()).ok())
    }

    /// A value that is a `CryptProtectData` blob: the master key it names, from the
    /// owner's `Protect` folder, opened with the case's secrets.
    fn dpapi(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let blob = crate::crypto::dpapi::Blob::parse(raw)?;
        let key = self
            .master
            .borrow_mut()
            .entry(blob.master_key.clone())
            .or_insert_with(|| {
                let user_data = user_data_dir(self.input.path)?;
                chromium_unlock_master_key(self.input, &user_data, &blob.master_key)
            })
            .clone()?;
        blob.decrypt(&key, None)
    }

    /// Why a value `decrypt` could not open stays closed.
    fn why(&self, raw: &[u8]) -> &'static str {
        if raw.starts_with(&DPAPI_HEADER) {
            return "(encrypted: the Windows password is not in the case's secrets)";
        }
        match (raw.get(..3), self.os.as_ref()) {
            (Some(b"v10" | b"v11"), None) => "(encrypted: the profile's key is not available)",
            // The key opens other values of the profile (Edge's does its cookies) but not this
            // one: it was sealed with a key `Local State` no longer holds.
            (Some(b"v10" | b"v11"), Some(_)) => "(encrypted: not this key)",
            (Some(b"v20"), _) => self
                .app_bound
                .get_or_init(|| chromium_app_bound(self.input))
                .why(),
            _ => "(encrypted: format not supported)",
        }
    }
}

/// How far Chrome's app-bound chain (`os_crypt.app_bound_encrypted_key`,
/// Chrome 127+) opens on its own, without the one secret this reader never
/// embeds or fetches: `elevation_service.exe`'s own key for its build. Even
/// short of that, what is peeled says what the service checked (the
/// browser's own path, a protection level) -- useful on its own, and exactly
/// where the chain stops.
pub(super) enum AppBound {
    /// No `app_bound_encrypted_key`, or it does not parse.
    None,
    /// The elevated service's own layer did not open: `SYSTEM`/`SECURITY` are
    /// missing or damaged (this layer needs nothing the case lacks).
    NoSystemLayer,
    /// The owning user's own master key did not open (no password in the
    /// case's secrets, or the wrong one): the one step that is, in principle,
    /// within reach of the case.
    NoUserKey,
    /// Both DPAPI layers opened: the service's own record, still sealed with
    /// its embedded key.
    Record(crate::crypto::dpapi::AppBoundRecord),
}

impl AppBound {
    fn why(&self) -> &'static str {
        match self {
            AppBound::None => "(encrypted: app-bound key, not supported)",
            AppBound::NoSystemLayer => {
                "(encrypted: app-bound, the machine's own DPAPI secret did not open)"
            }
            AppBound::NoUserKey => {
                "(encrypted: app-bound, the Windows session password is not in the case's secrets)"
            }
            AppBound::Record(r) if r.flag == 1 => {
                "(encrypted: app-bound, the browser's own embedded key is not available)"
            }
            AppBound::Record(_) => "(encrypted: app-bound, a later build's own scheme)",
        }
    }
}

/// Peels `os_crypt.app_bound_encrypted_key`'s two DPAPI layers (ordinary
/// [`crate::crypto::dpapi::Blob`]s, like any other): the elevated service's
/// own, offline (`wlan::system_master_key`, the same `DPAPI_SYSTEM` secret
/// every machine-protected blob uses), then, inside that, the owning user's
/// own (the case's secrets, [`chromium_unlock_master_key`]).
pub(super) fn chromium_app_bound(input: &Input) -> AppBound {
    use crate::crypto::dpapi::Blob;
    let Some(user_data) = user_data_dir(input.path) else {
        return AppBound::None;
    };
    let Some(local_state) = (input.sibling)(&format!("{user_data}/Local State")) else {
        return AppBound::None;
    };
    let Ok(bytes) = local_state.read_range(0..local_state.len().min(8 << 20)) else {
        return AppBound::None;
    };
    let Some(b64) = serde_json::from_slice::<Json>(&bytes).ok().and_then(|v| {
        v.get("os_crypt")?
            .get("app_bound_encrypted_key")?
            .as_str()
            .map(String::from)
    }) else {
        return AppBound::None;
    };
    use base64::Engine;
    let Some(der) = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .ok()
        .and_then(|raw| raw.strip_prefix(b"APPB").map(<[u8]>::to_vec))
    else {
        return AppBound::None;
    };
    let Some(outer) = Blob::parse(&der) else {
        return AppBound::None;
    };
    let Some(machine_key) = super::wlan::system_master_key(input, &outer.master_key) else {
        return AppBound::NoSystemLayer;
    };
    let Some(middle) = outer.decrypt(&machine_key, None) else {
        return AppBound::NoSystemLayer;
    };
    let Some(inner) = Blob::parse(&middle) else {
        return AppBound::NoUserKey;
    };
    let Some(user_key) = chromium_unlock_master_key(input, &user_data, &inner.master_key) else {
        return AppBound::NoUserKey;
    };
    let Some(plain) = inner.decrypt(&user_key, None) else {
        return AppBound::NoUserKey;
    };
    match crate::crypto::dpapi::parse_app_bound_record(&plain) {
        Some(record) => AppBound::Record(record),
        None => AppBound::None,
    }
}

/// The key of a profile: on Windows `Local State`'s AES-256-GCM key (Chrome
/// 80+: `os_crypt.encrypted_key`, "DPAPI" + a DPAPI blob the user's own master
/// key decrypts); on macOS the browser's "Safe Storage" item of the user's
/// login keychain; on Linux the fixed `peanuts` key of the profiles with no
/// keyring (`v10`). `None` when any step fails -- the file is missing, too old
/// to have one, or the needed password isn't in the case's secrets. Nothing is
/// ever guessed: only `crypto::document_passwords` (the case's trousseau) is
/// tried, the same list every encrypted document in the case already uses.
fn chromium_os_crypt_key(input: &Input, browser: &str) -> Option<OsCryptKey> {
    let norm = input.path.replace('\\', "/");
    let lower = norm.to_lowercase();
    if let Some(at) = lower.find("/library/application support/") {
        return chromium_mac_key(input, &norm[..at], browser).map(OsCryptKey::Cbc);
    }
    if lower.contains("/.config/") {
        return Some(OsCryptKey::Cbc(chromium_cbc_key(b"peanuts", 1)));
    }
    chromium_windows_key(input).map(OsCryptKey::Gcm)
}

/// PBKDF2-HMAC-SHA-1 of a password with Chromium's fixed salt: the AES-128 key.
fn chromium_cbc_key(password: &[u8], rounds: u32) -> Vec<u8> {
    let mut key = vec![0u8; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, b"saltysalt", rounds, &mut key);
    key
}

/// The "Safe Storage" password of `browser` in the keychain of the macOS user
/// whose home is `home`, opened with the case's secrets (or the empty password).
fn chromium_mac_key(input: &Input, home: &str, browser: &str) -> Option<Vec<u8>> {
    let service = match browser {
        "Chrome" => "Chrome Safe Storage",
        "Chromium" => "Chromium Safe Storage",
        "Edge" => "Microsoft Edge Safe Storage",
        "Brave" => "Brave Safe Storage",
        "Opera" => "Opera Safe Storage",
        "Vivaldi" => "Vivaldi Safe Storage",
        _ => return None,
    };
    // `login.keychain-db` since macOS Sierra, `login.keychain` before.
    let file = ["login.keychain-db", "login.keychain"]
        .iter()
        .find_map(|n| (input.sibling)(&format!("{home}/Library/Keychains/{n}")))?;
    let bytes = file.read_range(0..file.len().min(64 << 20)).ok()?;
    // macOS 26.4 and later: an entropy file goes with the keychain's password.
    let entropy = crate::crypto::keychain::Keychain::parse(&bytes)
        .and_then(|k| k.entropy_path())
        .and_then(|p| {
            (input.sibling)(&format!(
                "{}{p}",
                crate::crypto::keychain::volume_root(home)
            ))
        })
        .and_then(|f| f.read_range(0..f.len().min(4096)).ok())
        .and_then(|b| crate::crypto::keychain::entropy_from_plist(&b));
    crate::crypto::keychain::safe_storage_key(
        &bytes,
        service,
        &crate::crypto::document_passwords::get(),
        entropy.as_deref(),
    )
    .ok()
}

fn chromium_windows_key(input: &Input) -> Option<Vec<u8>> {
    let user_data = user_data_dir(input.path)?;
    let local_state = (input.sibling)(&format!("{user_data}/Local State"))?;
    let bytes = local_state
        .read_range(0..local_state.len().min(8 << 20))
        .ok()?;
    let v: Json = serde_json::from_slice(&bytes).ok()?;
    let b64 = v.get("os_crypt")?.get("encrypted_key")?.as_str()?;
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let der = raw.strip_prefix(b"DPAPI")?;
    let blob = crate::crypto::dpapi::Blob::parse(der)?;
    let key = chromium_unlock_master_key(input, &user_data, &blob.master_key)?;
    blob.decrypt(&key, None)
}

/// The master key `guid` names, from the owning Windows user's own `Protect`
/// folder (read as an absolute, volume-rooted path, the same way
/// `hives::mounted` reaches a sibling hive), unlocked with the case's
/// secrets -- the user's own session password, never guessed.
pub(super) fn chromium_unlock_master_key(
    input: &Input,
    user_data: &str,
    guid: &str,
) -> Option<Vec<u8>> {
    let (profile_root, sid) = chromium_owner(input, user_data)?;
    let path = format!("{profile_root}/AppData/Roaming/Microsoft/Protect/{sid}/{guid}");
    let file = (input.sibling)(&path)?;
    let bytes = file.read_range(0..file.len().min(4 << 20)).ok()?;
    let master_key = crate::crypto::dpapi::MasterKeyFile::parse(&bytes)?;
    crate::crypto::document_passwords::get()
        .into_iter()
        .chain(std::iter::once(String::new()))
        .find_map(|password| master_key.unlock(&sid, &password))
}

/// The Windows profile that owns `user_data` (the folder above `AppData`)
/// and its SID, from the volume's own `SOFTWARE` hive (`ProfileList`, the
/// same key `hives::software::profiles` reads for "Comptes utilisateurs").
fn chromium_owner(input: &Input, user_data: &str) -> Option<(String, String)> {
    let lower = user_data.to_lowercase();
    let at = lower.find("/appdata/")?;
    let profile_root = user_data[..at].to_string();
    let user = profile_root.rsplit('/').next()?;
    let software = super::hives::open_sibling_hive(input, "/Windows/System32/config/SOFTWARE")?;
    let root = software.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")?;
    software.subkeys(&root).into_iter().find_map(|k| {
        let image = software.value(&k, "ProfileImagePath")?.display();
        let name = image.rsplit(['\\', '/']).next()?;
        name.eq_ignore_ascii_case(user)
            .then(|| (profile_root.clone(), k.name.clone()))
    })
}

/// The absolute, volume-rooted path of a Chromium profile's "User Data"
/// folder, from any file under it (`Local State` is its direct child).
pub(crate) fn user_data_dir(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let at = parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("user data"))?;
    Some(format!("/{}", parts[..=at].join("/")))
}
