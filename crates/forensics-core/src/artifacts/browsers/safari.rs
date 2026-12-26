//! Safari (macOS, iOS): `History.db` (SQLite: `history_items`, `history_visits`,
//! `history_tombstones`; times are seconds since 2001-01-01, UTC), and the
//! property lists `Downloads.plist`, `Bookmarks.plist`, `LastSession.plist`
//! and `RecentlyClosedTabs.plist` (binary `bplist00`, read with the `plist`
//! crate), and `Cookies.binarycookies` (Apple's own page format, **not
//! encrypted**: the value is read). The columns are the other engines' ones.
//!
//! Also `TopSites.plist` and `CloudTabs.db` (the tabs of the user's other
//! devices). Not read: `Form Values` (sealed with a key of the keychain; no
//! sample) and the keychain's saved passwords as Safari's.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use plist::Value as Plist;

use super::{
    get, is_sqlite, put, secs_text, sink, small_row, text, Cols, Engine, Visit, MAX_REMEMBERED,
    MAX_SMALL,
};
use crate::artifacts::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::sqlite::Value;

/// A property list is small; one this big is not Safari's.
const MAX_PLIST: u64 = 64 << 20;
/// The back/forward lists read from `BrowserState.db`, in bytes.
const MAX_LISTS: usize = 512 << 20;

/// `(browser, profile)` of `History.db`: Safari has one profile, but macOS 14+
/// keeps a folder of each (`Safari/Profiles/<UUID>/`).
pub(super) fn identity(path: &str) -> Option<(String, String)> {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let profile = parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("Profiles"))
        .and_then(|i| parts.get(i + 1))
        .filter(|_| parts.len() > 2)
        .map_or("Default", |p| p);
    Some(("Safari".into(), profile.to_string()))
}

/// The same for Safari's other files; a `Cookies.binarycookies` is also kept by
/// every application that shows web pages (Mail, the App Store...): named by
/// the container it is in.
pub(super) fn identity_data(path: &str) -> Option<(String, String)> {
    let (browser, profile) = identity(path)?;
    let norm = path.replace('\\', "/");
    let lower = norm.to_lowercase();
    if !lower.ends_with(".binarycookies") && !lower.ends_with("/localstorage.sqlite3") {
        return Some((browser, profile));
    }
    // Every application that shows web pages keeps `.binarycookies` (and its
    // web storage) of its own.
    let app = app_of(&norm).map(|a| a.to_lowercase());
    let name = match app.as_deref() {
        Some(a) if a.contains("mobilesafari") || a.ends_with("apple.safari") => None,
        Some(a) => Some(a.to_string()),
        // `/private/var/mobile/Library/Cookies/<service>.binarycookies`
        None if !lower.contains("safari") => norm
            .rsplit('/')
            .next()
            .and_then(|f| {
                f.strip_suffix(".binarycookies")
                    .or_else(|| f.strip_suffix(".BinaryCookies"))
            })
            .filter(|n| !n.eq_ignore_ascii_case("cookies"))
            .map(String::from),
        None => None,
    };
    let Some(name) = name else {
        return Some((browser, profile));
    };
    match ios_browser_of_bundle(&name) {
        Some(browser) => Some((browser.to_string(), "Default".into())),
        None => Some(("WebKit (applications)".into(), name)),
    }
}

/// The browsers of iOS by their bundle identifier (or their app group's,
/// `group.<id>...`): the name the rows give them.
const IOS_BROWSERS: &[(&str, &str)] = &[
    ("com.google.chrome.ios", "Chrome (iOS)"),
    ("com.opera.operatouch", "Opera Touch"),
    ("org.mozilla.ios.firefox", "Firefox (iOS)"),
    ("org.mozilla.ios.focus", "Firefox Focus (iOS)"),
    ("org.mozilla.ios.klar", "Firefox Klar (iOS)"),
    ("com.brave.ios.browser", "Brave (iOS)"),
    ("com.microsoft.msedge", "Edge (iOS)"),
    ("com.duckduckgo", "DuckDuckGo (iOS)"),
];

/// The browser a bundle (or app group) identifier is.
pub(crate) fn ios_browser_of_bundle(id: &str) -> Option<&'static str> {
    let id = id.to_ascii_lowercase();
    let id = id.strip_prefix("group.").unwrap_or(&id);
    IOS_BROWSERS
        .iter()
        .find(|(bundle, _)| id == *bundle || id.starts_with(&format!("{bundle}.")))
        .map(|(_, name)| *name)
}

/// The iOS browser whose container holds the file read: the container named
/// by bundle identifier, else by UUID -- then its identity is in the
/// container's metadata (`.com.apple.mobile_container_manager.metadata.plist`,
/// `MCMMetadataIdentifier`). None outside an app container, or for an app
/// that is no browser.
pub(crate) fn ios_app_browser(input: &Input) -> Option<&'static str> {
    let norm = input.path.replace('\\', "/");
    let id = app_of(&norm)?;
    if let Some(browser) = ios_browser_of_bundle(&id) {
        return Some(browser);
    }
    // The container's own folder, up to its identifier.
    let at = norm.find(&format!("/{id}/")).or_else(|| {
        norm.ends_with(&format!("/{id}"))
            .then(|| norm.len() - id.len() - 1)
    })?;
    let root = &norm[..at + 1 + id.len()];
    let meta = (input.sibling)(&format!(
        "{root}/.com.apple.mobile_container_manager.metadata.plist"
    ))?;
    if meta.len() > MAX_PLIST {
        return None;
    }
    let bytes = meta.read_range(0..meta.len()).ok()?;
    let plist = crate::util::plist_value(bytes).ok()?;
    let bundle = plist
        .as_dictionary()?
        .get("MCMMetadataIdentifier")?
        .as_string()?;
    ios_browser_of_bundle(bundle)
}

/// The application whose container holds `path`: `/Containers/Data/Application/<id>/`
/// (iOS, where an extraction names it by bundle identifier or by UUID),
/// `/Containers/<id>/` (macOS), `/Shared/AppGroup/<id>/`.
fn app_of(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let at = |name: &str| parts.iter().position(|p| p.eq_ignore_ascii_case(name));
    let id = at("Application")
        .or_else(|| at("AppGroup"))
        .and_then(|i| parts.get(i + 1))
        .or_else(|| {
            at("Containers")
                .and_then(|i| parts.get(i + 1))
                .filter(|p| !p.eq_ignore_ascii_case("Data"))
        })?;
    Some(id.to_string())
}

/// A time in seconds since 2001 as UTC text.
fn cocoa(seconds: f64) -> Option<String> {
    // Zero or less, or not a number: no date.
    if seconds.is_nan() || seconds <= 0.0 {
        return None;
    }
    secs_text(crate::util::apple_to_unix(seconds)?)
}

fn plist_time(v: Option<&Plist>) -> Option<String> {
    let t = SystemTime::from(v?.as_date()?);
    secs_text(t.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64)
}

fn parse_plist(input: &Input) -> Option<Plist> {
    if input.source.len() > MAX_PLIST {
        return None;
    }
    let bytes = input.source.read_range(0..input.source.len()).ok()?;
    crate::util::plist_value(bytes).ok()
}

fn string(v: Option<&Plist>) -> Option<String> {
    v?.as_string().filter(|s| !s.is_empty()).map(String::from)
}

// --- History.db -------------------------------------------------------------

pub(super) fn history(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    if !is_sqlite(input) {
        return Ok(Vec::new());
    }
    let Some(mut out) = sink(input, Engine::Safari, wanted, part) else {
        return Ok(Vec::new());
    };
    let db = super::super::open_sqlite(input)?;
    let table = |name: &str| db.table(name).map_err(|e| e.to_string());
    let (Some(items), Some(visits)) = (table("history_items")?, table("history_visits")?) else {
        return Ok(Vec::new());
    };
    let ic = Cols::of(&items);
    let mut pages: HashMap<i64, (String, Option<i64>)> = HashMap::new();
    db.scan(items.root, &mut |rowid, v| {
        if let (Some(id), Some(url)) = (rowid, text(get(&v, ic.at("url")))) {
            pages.insert(
                id,
                (url, get(&v, ic.at("visit_count")).and_then(Value::as_int)),
            );
        }
        pages.len() < MAX_REMEMBERED
    })
    .map_err(|e| e.to_string())?;
    let vc = Cols::of(&visits);
    let (item_i, time_i, title_i) = (vc.at("history_item"), vc.at("visit_time"), vc.at("title"));
    let (ok_i, post_i, synth_i) = (
        vc.at("load_successful"),
        vc.at("http_non_get"),
        vc.at("synthesized"),
    );
    let (from_i, origin_i) = (vc.at("redirect_source"), vc.at("origin"));
    // Which page each visit was, to name the page a redirect came from.
    let mut by_visit: HashMap<i64, i64> = HashMap::new();
    let mut live: HashSet<(i64, i64)> = HashSet::new();
    let flag =
        |row: &[Value], i: Option<usize>| get(row, i).and_then(Value::as_int).unwrap_or(0) != 0;
    let describe = |row: &[Value]| {
        let mut parts: Vec<&str> = Vec::new();
        if get(row, from_i).and_then(Value::as_int).is_some() {
            parts.push("redirect");
        }
        if flag(row, post_i) {
            parts.push("form submission (POST)");
        }
        if flag(row, synth_i) {
            parts.push("synthesized");
        }
        if get(row, ok_i).and_then(Value::as_int) == Some(0) {
            parts.push("load failed");
        }
        if parts.is_empty() {
            "visit".to_string()
        } else {
            parts.join(", ")
        }
    };
    let device = |row: &[Value]| match get(row, origin_i).and_then(Value::as_int) {
        Some(0) | None => None,
        Some(1) => Some("iCloud (another device)".to_string()),
        Some(n) => Some(format!("origin {n}")),
    };
    db.scan(visits.root, &mut |rowid, v| {
        let (Some(id), Some(item)) = (rowid, get(&v, item_i).and_then(Value::as_int)) else {
            return true;
        };
        if by_visit.len() < MAX_REMEMBERED {
            by_visit.insert(id, item);
        }
        let Some((url, count)) = pages.get(&item) else {
            return true;
        };
        let time = get(&v, time_i).and_then(Value::as_f64).unwrap_or(0.0);
        live.insert((item, time as i64));
        let from = get(&v, from_i)
            .and_then(Value::as_int)
            .and_then(|f| by_visit.get(&f))
            .and_then(|i| pages.get(i))
            .map(|(u, _)| u.clone());
        out.visit(Visit {
            url: url.clone(),
            title: text(get(&v, title_i)),
            when: cocoa(time),
            transition: describe(&v),
            from_url: from,
            origin: format!("visit {id}"),
            visits: *count,
            device: device(&v),
            ..Default::default()
        })
    })
    .map_err(|e| e.to_string())?;
    // What was deleted and is still in the file.
    for gone in db.recover(&visits).unwrap_or_default() {
        let (Some(item), Some(time)) = (
            get(&gone.values, item_i).and_then(Value::as_int),
            get(&gone.values, time_i).and_then(Value::as_f64),
        ) else {
            continue;
        };
        let Some((url, count)) = pages.get(&item) else {
            continue;
        };
        if !live.insert((item, time as i64)) {
            continue;
        }
        if !out.visit(Visit {
            url: url.clone(),
            title: text(get(&gone.values, title_i)),
            when: cocoa(time),
            transition: describe(&gone.values),
            origin: format!("visit {}", gone.rowid.map_or("?".into(), |r| r.to_string())),
            visits: *count,
            device: device(&gone.values),
            deleted: Some(gone.origin),
            ..Default::default()
        }) {
            break;
        }
    }
    // The cleared history keeps a tombstone for each deleted page (so that the
    // deletion reaches the other devices): the address and the time it was cleared.
    if let Some(t) = table("history_tombstones")? {
        let tc = Cols::of(&t);
        db.read(&t, &mut |rowid, v| {
            if let Some(url) = text(get(&v, tc.at("url"))) {
                out.visit(Visit {
                    url,
                    when: cocoa(
                        get(&v, tc.at("end_time"))
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0),
                    ),
                    transition: "cleared".into(),
                    origin: format!("tombstone {}", rowid.map_or("?".into(), |r| r.to_string())),
                    deleted: Some("history cleared (tombstone)"),
                    ..Default::default()
                });
            }
            true
        });
    }
    Ok(out.finish())
}

// --- the property lists -----------------------------------------------------

pub(super) fn downloads(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(list) = doc
        .as_dictionary()
        .and_then(|d| d.get("DownloadHistory"))
        .and_then(Plist::as_array)
    else {
        return Ok(Vec::new());
    };
    Ok(list
        .iter()
        .take(MAX_SMALL)
        .filter_map(|e| {
            let e = e.as_dictionary()?;
            let path = string(e.get("DownloadEntryPath"));
            let started = plist_time(e.get("DownloadEntryDateAddedKey"));
            let finished = plist_time(e.get("DownloadEntryDateFinishedKey"));
            let number = |k: &str| e.get(k).and_then(|v| v.as_unsigned_integer());
            let (got, total) = (
                number("DownloadEntryProgressBytesSoFar"),
                number("DownloadEntryProgressTotalToLoad"),
            );
            let mut row = small_row("browsers.downloads", b, p);
            row.occurred = started.clone();
            row.title = path
                .as_deref()
                .and_then(|t| t.rsplit('/').next())
                .map(String::from);
            row.origin_locator =
                string(e.get("DownloadEntryIdentifier")).map(|i| format!("download {i}"));
            put(&mut row, "file", path);
            put(&mut row, "url", string(e.get("DownloadEntryURL")));
            put(&mut row, "start_time", started);
            put(&mut row, "end_time", finished.clone());
            for (key, n) in [("received_bytes", got), ("total_bytes", total)] {
                if let Some(n) = n {
                    row.data.insert(key.into(), n.into());
                }
            }
            let state = match (finished.is_some(), got, total) {
                (true, Some(g), Some(t)) if g >= t => "complete",
                (true, ..) => "finished",
                _ => "incomplete",
            };
            put(&mut row, "state", Some(state.into()));
            Some(row)
        })
        .collect())
}

pub(super) fn bookmarks(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    if input.path.to_ascii_lowercase().ends_with(".db") {
        return sqlite_bookmarks(input, b, p);
    }
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    fn walk(
        node: &Plist,
        folder: &str,
        depth: usize,
        b: &str,
        p: &str,
        rows: &mut Vec<NewArtifact>,
    ) {
        let Some(d) = node.as_dictionary() else {
            return;
        };
        if rows.len() >= MAX_SMALL || depth > 64 {
            return;
        }
        match d.get("WebBookmarkType").and_then(Plist::as_string) {
            Some("WebBookmarkTypeLeaf") => {
                let title = d
                    .get("URIDictionary")
                    .and_then(Plist::as_dictionary)
                    .and_then(|u| string(u.get("title")))
                    .or_else(|| string(d.get("Title")));
                let mut row = small_row("browsers.bookmarks", b, p);
                row.title = title.clone();
                put(&mut row, "title", title);
                put(&mut row, "url", string(d.get("URLString")));
                put(&mut row, "folder", Some(folder.to_string()));
                // The reading list keeps when an address was added.
                let reading = d.get("ReadingList").and_then(Plist::as_dictionary);
                let added = plist_time(reading.and_then(|r| r.get("DateAdded")));
                row.occurred = added.clone();
                put(&mut row, "date_created", added);
                put(
                    &mut row,
                    "date_last_used",
                    plist_time(reading.and_then(|r| r.get("DateLastViewed"))),
                );
                rows.push(row);
            }
            Some("WebBookmarkTypeList") => {
                let title = match string(d.get("Title")) {
                    Some(t) if t == "com.apple.ReadingList" => "Reading List".to_string(),
                    Some(t) if t == "BookmarksBar" => "Favorites Bar".to_string(),
                    Some(t) if t == "BookmarksMenu" => "Bookmarks Menu".to_string(),
                    Some(t) => t,
                    None => String::new(),
                };
                let here = match (folder.is_empty(), title.is_empty()) {
                    (_, true) => folder.to_string(),
                    (true, false) => title,
                    (false, false) => format!("{folder}/{title}"),
                };
                for child in d
                    .get("Children")
                    .and_then(Plist::as_array)
                    .into_iter()
                    .flatten()
                {
                    walk(child, &here, depth + 1, b, p, rows);
                }
            }
            _ => {}
        }
    }
    walk(&doc, "", 0, b, p, &mut rows);
    Ok(rows)
}

/// `LastSession.plist` (the tabs open when Safari was left) and
/// `RecentlyClosedTabs.plist` (the windows and tabs closed since): for each
/// tab its back/forward list (`SessionState` is a property list of its own,
/// after four bytes), else its address and title.
pub(super) fn sessions(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    if input.path.to_ascii_lowercase().ends_with(".db") {
        return sqlite_sessions(input, b, p);
    }
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let recent = file.eq_ignore_ascii_case("RecentlyClosedTabs.plist");
    // `(window state, closed?)` in the order of the file.
    let windows: Vec<&plist::Dictionary> = if recent {
        root.get("ClosedTabOrWindowPersistentStates")
            .and_then(Plist::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| e.as_dictionary()?.get("PersistentState")?.as_dictionary())
            .collect()
    } else {
        root.get("SessionWindows")
            .and_then(Plist::as_array)
            .into_iter()
            .flatten()
            .filter_map(Plist::as_dictionary)
            .collect()
    };
    let mut rows = Vec::new();
    for (w, window) in windows.iter().enumerate() {
        let private = window.get("IsPrivateWindow").and_then(Plist::as_boolean) == Some(true);
        let selected = window
            .get("SelectedTabIndex")
            .and_then(|v| v.as_unsigned_integer());
        for (t, tab) in window
            .get("TabStates")
            .and_then(Plist::as_array)
            .into_iter()
            .flatten()
            .filter_map(Plist::as_dictionary)
            .enumerate()
        {
            let closed =
                plist_time(tab.get("DateClosed")).or_else(|| plist_time(window.get("DateClosed")));
            // The tab's pages: its back/forward list, else the page it shows.
            let encrypted = tab
                .get("SessionStateIsEncrypted")
                .and_then(Plist::as_boolean)
                == Some(true);
            let (mut entries, mut current) =
                match (tab.get("SessionState").and_then(Plist::as_data), encrypted) {
                    (Some(data), false) => session_state(data),
                    _ => (Vec::new(), None),
                };
            if entries.is_empty() {
                if let Some(url) = string(tab.get("TabURL")) {
                    entries.push((url, string(tab.get("TabTitle"))));
                    current = Some(0);
                }
            }
            let tab_current =
                !recent && selected == tab.get("TabIndex").and_then(|v| v.as_unsigned_integer());
            for (i, (url, title)) in entries.iter().enumerate() {
                let mut row = small_row("browsers.sessions", b, p);
                row.occurred = closed.clone();
                row.title = title.clone().or_else(|| Some(url.clone()));
                row.origin_locator =
                    Some(format!("{file} window {} tab {} entry {i}", w + 1, t + 1));
                put(&mut row, "url", Some(url.clone()));
                put(&mut row, "title", title.clone());
                put(&mut row, "visit_time", closed.clone());
                put(&mut row, "file", Some(file.clone()));
                put(
                    &mut row,
                    "transition",
                    private.then(|| "private window".to_string()),
                );
                row.data.insert("session_window".into(), (w + 1).into());
                row.data.insert("session_tab".into(), (t + 1).into());
                row.data.insert("session_position".into(), (i + 1).into());
                if current == Some(i as u64) && (recent || tab_current) {
                    put(&mut row, "session_current", Some("yes".into()));
                }
                if recent {
                    put(
                        &mut row,
                        "session_closed",
                        Some(
                            closed
                                .as_ref()
                                .map_or("closed".into(), |c| format!("closed {c}")),
                        ),
                    );
                }
                rows.push(row);
                if rows.len() >= MAX_SMALL {
                    return Ok(rows);
                }
            }
        }
    }
    Ok(rows)
}

// --- Cookies.binarycookies ----------------------------------------------------

/// `cook`, the number of pages and their sizes (big-endian); each page: a
/// header, the number of cookies, their offsets (little-endian), and each
/// cookie -- size, flags (1 secure, 4 HTTP only), the offsets of its domain,
/// name, path and value, the expiry and creation times (doubles, seconds since
/// 2001) and the NUL-ended strings. Every offset is checked against its page.
pub(super) fn cookies(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    if input.source.len() > MAX_PLIST {
        return Ok(Vec::new());
    }
    let bytes = input
        .source
        .read_range(0..input.source.len())
        .map_err(|e| e.to_string())?;
    let be32 = |o: usize| -> Option<usize> {
        Some(u32::from_be_bytes(bytes.get(o..o + 4)?.try_into().ok()?) as usize)
    };
    if bytes.get(..4) != Some(b"cook") {
        return Ok(Vec::new());
    }
    let pages = be32(4).unwrap_or(0).min(100_000);
    let mut rows = Vec::new();
    let mut at = 8 + pages * 4;
    for i in 0..pages {
        let Some(size) = be32(8 + i * 4) else { break };
        let Some(page) = bytes.get(at..at.saturating_add(size)) else {
            break;
        };
        at += size;
        rows.extend(cookie_page(page, b, p));
        if rows.len() >= MAX_SMALL {
            break;
        }
    }
    Ok(rows)
}

fn cookie_page(page: &[u8], b: &str, p: &str) -> Vec<NewArtifact> {
    let le32 = |o: usize| -> Option<usize> {
        Some(u32::from_le_bytes(page.get(o..o + 4)?.try_into().ok()?) as usize)
    };
    if page.get(..4) != Some(&[0, 0, 1, 0]) {
        return Vec::new();
    }
    let count = le32(4).unwrap_or(0).min(page.len() / 4);
    let mut rows = Vec::new();
    for i in 0..count {
        let Some(start) = le32(8 + i * 4) else { break };
        let Some(size) = le32(start) else { continue };
        let Some(cookie) = start.checked_add(size).and_then(|end| page.get(start..end)) else {
            continue;
        };
        // A NUL-ended string at an offset inside the cookie.
        let string = |o: usize| -> Option<String> {
            let off = u32::from_le_bytes(cookie.get(o..o + 4)?.try_into().ok()?) as usize;
            let s = cookie.get(off..)?;
            let end = s.iter().position(|&c| c == 0)?;
            Some(String::from_utf8_lossy(&s[..end]).into_owned()).filter(|s| !s.is_empty())
        };
        let flags = cookie
            .get(8..12)
            .and_then(|f| f.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        let time = |o: usize| {
            cookie
                .get(o..o + 8)
                .and_then(|t| t.try_into().ok())
                .map(f64::from_le_bytes)
                .and_then(cocoa)
        };
        let mut row = small_row("browsers.cookies", b, p);
        let name = string(20);
        row.title = name.clone();
        put(&mut row, "host", string(16));
        put(&mut row, "name", name);
        put(&mut row, "path", string(24));
        put(&mut row, "value", string(28));
        put(
            &mut row,
            "secure",
            Some(if flags & 1 != 0 { "yes" } else { "no" }.into()),
        );
        put(
            &mut row,
            "http_only",
            Some(if flags & 4 != 0 { "yes" } else { "no" }.into()),
        );
        let (expires, created) = (time(40), time(48));
        row.occurred = created.clone();
        put(&mut row, "date_created", created);
        put(&mut row, "date_expires", expires);
        rows.push(row);
    }
    rows
}

// --- iOS: the same data in SQLite -----------------------------------------------

/// A tab's `SessionState` -- four bytes, then a property list with the tab's
/// back/forward list -- as its pages `(address, title)` and the index of the one
/// shown. Empty when it is not one (unreadable, or encrypted).
fn session_state(data: &[u8]) -> (Vec<(String, Option<String>)>, Option<u64>) {
    let Some(state) = data.get(4..).and_then(|d| crate::util::plist_value(d).ok()) else {
        return (Vec::new(), None);
    };
    let history = state
        .as_dictionary()
        .and_then(|d| d.get("SessionHistory"))
        .and_then(Plist::as_dictionary);
    let current = history
        .and_then(|h| h.get("SessionHistoryCurrentIndex"))
        .and_then(|v| v.as_unsigned_integer());
    let entries = history
        .and_then(|h| h.get("SessionHistoryEntries"))
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(Plist::as_dictionary)
        .filter_map(|e| {
            Some((
                string(e.get("SessionHistoryEntryURL"))?,
                string(e.get("SessionHistoryEntryTitle")),
            ))
        })
        .collect();
    (entries, current)
}

/// The tabs of iOS Safari: `BrowserState.db` (`tabs`, one row for each open tab,
/// and `tab_sessions`, the back/forward list of each -- on an iPhone whose
/// `History.db` was cleared, the pages visited that are left) and
/// `CloudTabs.db`: the tabs the user's other devices have open, as iCloud
/// told this one (the device and when it last said so).
fn cloud_tabs(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let db = super::super::open_sqlite(input)?;
    let mut devices: HashMap<String, (String, Option<String>)> = HashMap::new();
    if let Some(t) = db.table("cloud_tab_devices").map_err(|e| e.to_string())? {
        let c = Cols::of(&t);
        db.scan(t.root, &mut |_, v| {
            let g = |n: &str| get(&v, c.at(n));
            if let Some(uuid) = text(g("device_uuid")) {
                let seen = g("last_modified").and_then(Value::as_f64).and_then(cocoa);
                devices.insert(uuid, (text(g("device_name")).unwrap_or_default(), seen));
            }
            devices.len() < MAX_SMALL
        })
        .map_err(|e| e.to_string())?;
    }
    let mut rows = Vec::new();
    if let Some(t) = db.table("cloud_tabs").map_err(|e| e.to_string())? {
        let c = Cols::of(&t);
        db.scan(t.root, &mut |_, v| {
            let g = |n: &str| get(&v, c.at(n));
            let (name, seen) = text(g("device_uuid"))
                .and_then(|u| devices.get(&u).cloned())
                .unwrap_or_default();
            let mut row = small_row("browsers.sessions", b, p);
            let url = text(g("url"));
            row.title = text(g("title")).or_else(|| url.clone());
            row.occurred = seen.clone();
            put(&mut row, "url", url);
            put(&mut row, "title", text(g("title")));
            put(&mut row, "visit_time", seen);
            put(&mut row, "session_current", Some("iCloud".into()));
            if g("is_pinned").and_then(Value::as_int) == Some(1) {
                put(&mut row, "session_closed", Some("pinned".into()));
            }
            put(&mut row, "file", Some(format!("CloudTabs.db: {name}")));
            rows.push(row);
            rows.len() < MAX_SMALL
        })
        .map_err(|e| e.to_string())?;
    }
    Ok(rows)
}

/// `TopSites.plist`: the sites Safari shows on its start page. The ones it
/// ships with (`TopSiteIsBuiltIn`) say nothing of the user and are left out.
pub(super) fn top_sites(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(sites) = doc
        .as_dictionary()
        .and_then(|d| d.get("TopSites"))
        .and_then(Plist::as_array)
    else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for (i, site) in sites.iter().filter_map(Plist::as_dictionary).enumerate() {
        if site.get("TopSiteIsBuiltIn").and_then(Plist::as_boolean) == Some(true)
            || site
                .get("TopSiteIsBuiltIn")
                .and_then(|v| v.as_unsigned_integer())
                == Some(1)
        {
            continue;
        }
        let mut row = small_row("browsers.topsites", b, p);
        let url = string(site.get("TopSiteURLString"));
        row.title = string(site.get("TopSiteTitle")).or_else(|| url.clone());
        put(&mut row, "url", url);
        put(&mut row, "title", string(site.get("TopSiteTitle")));
        row.data.insert("rank".into(), (i as i64 + 1).into());
        rows.push(row);
        if rows.len() >= MAX_SMALL {
            break;
        }
    }
    Ok(rows)
}

/// `SafariTabs.db` (`bookmarks`: the tab groups, the private tabs, the
/// recently closed ones, the pinned ones).
fn sqlite_sessions(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    if !is_sqlite(input) {
        return Ok(Vec::new());
    }
    if input.path.to_ascii_lowercase().ends_with("cloudtabs.db") {
        return cloud_tabs(input, b, p);
    }
    let db = super::super::open_sqlite(input)?;
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let table = |name: &str| db.table(name).map_err(|e| e.to_string());
    let mut rows = Vec::new();
    if let Some(tabs) = table("tabs")? {
        // The back/forward lists, by tab (capped: a list is a few kilobytes).
        let mut lists: HashMap<String, Vec<u8>> = HashMap::new();
        if let Some(t) = table("tab_sessions")? {
            let c = Cols::of(&t);
            let mut kept = 0usize;
            db.scan(t.root, &mut |_, v| {
                if let (Some(uuid), Some(blob)) = (
                    text(get(&v, c.at("tab_uuid"))),
                    get(&v, c.at("session_data")).and_then(Value::as_blob),
                ) {
                    kept += blob.len();
                    if kept <= MAX_LISTS {
                        lists.insert(uuid, blob.to_vec());
                    }
                }
                kept <= MAX_LISTS
            })
            .map_err(|e| e.to_string())?;
        }
        let c = Cols::of(&tabs);
        db.scan(tabs.root, &mut |_, v| {
            let g = |n: &str| get(&v, c.at(n));
            let uuid = text(g("uuid")).unwrap_or_default();
            let viewed = g("last_viewed_time")
                .and_then(Value::as_f64)
                .and_then(cocoa);
            let (mut entries, mut current) = lists
                .get(&uuid)
                .map_or((Vec::new(), None), |d| session_state(d));
            if entries.is_empty() {
                if let Some(url) = text(g("url")).or_else(|| text(g("user_visible_url"))) {
                    entries.push((url, text(g("title"))));
                    current = Some(0);
                }
            }
            let private = g("private_browsing").and_then(Value::as_int) == Some(1);
            for (i, (url, title)) in entries.iter().enumerate() {
                let mut row = small_row("browsers.sessions", b, p);
                row.occurred = viewed.clone();
                row.title = title.clone().or_else(|| Some(url.clone()));
                row.origin_locator = Some(format!("{file} tab {uuid} entry {i}"));
                put(&mut row, "url", Some(url.clone()));
                put(&mut row, "title", title.clone());
                put(&mut row, "visit_time", viewed.clone());
                put(&mut row, "file", Some(file.clone()));
                put(
                    &mut row,
                    "transition",
                    private.then(|| "private tab".to_string()),
                );
                if let Some(w) = g("browser_window_id").and_then(Value::as_int) {
                    row.data.insert("session_window".into(), w.into());
                }
                if let Some(o) = g("order_index").and_then(Value::as_int) {
                    row.data.insert("session_tab".into(), (o + 1).into());
                }
                row.data.insert("session_position".into(), (i + 1).into());
                if current == Some(i as u64) {
                    put(&mut row, "session_current", Some("yes".into()));
                }
                rows.push(row);
            }
            rows.len() < MAX_SMALL
        })
        .map_err(|e| e.to_string())?;
    }
    if let Some(t) = table("bookmarks")? {
        let c = Cols::of(&t);
        // Every row once: a tab's folder says what it is (Local, Private, recentlyClosed...).
        let mut all: HashMap<i64, (Option<i64>, i64, Option<String>)> = HashMap::new();
        let mut tabs: Vec<(i64, Vec<Value>)> = Vec::new();
        db.scan(t.root, &mut |rowid, v| {
            let Some(id) = rowid else { return true };
            let g = |n: &str| get(&v, c.at(n));
            all.insert(
                id,
                (
                    g("parent").and_then(Value::as_int),
                    g("type").and_then(Value::as_int).unwrap_or(-1),
                    text(g("title")),
                ),
            );
            if g("type").and_then(Value::as_int) == Some(0) && text(g("url")).is_some() {
                tabs.push((id, v));
            }
            all.len() < MAX_SMALL
        })
        .map_err(|e| e.to_string())?;
        for (id, v) in tabs {
            let g = |n: &str| get(&v, c.at(n));
            let own = |wanted: &[&str]| {
                let mut at = g("parent").and_then(Value::as_int);
                for _ in 0..16 {
                    let Some((parent, _, title)) = at.and_then(|i| all.get(&i)) else {
                        return false;
                    };
                    if title
                        .as_deref()
                        .is_some_and(|t| wanted.iter().any(|w| t.eq_ignore_ascii_case(w)))
                    {
                        return true;
                    }
                    at = *parent;
                }
                false
            };
            let private = own(&["Private", "privatePinned"]);
            let closed = own(&["recentlyClosed"]);
            let when = g("date_closed")
                .and_then(Value::as_f64)
                .and_then(cocoa)
                .or_else(|| g("last_modified").and_then(Value::as_f64).and_then(cocoa));
            let url = text(g("url")).unwrap_or_default();
            let mut row = small_row("browsers.sessions", b, p);
            row.occurred = when.clone();
            row.title = text(g("title")).or_else(|| Some(url.clone()));
            row.origin_locator = Some(format!("{file} tab {id}"));
            put(&mut row, "url", Some(url));
            put(&mut row, "title", text(g("title")));
            put(&mut row, "visit_time", when.clone());
            put(&mut row, "file", Some(file.clone()));
            put(
                &mut row,
                "transition",
                private.then(|| "private tab".to_string()),
            );
            if let Some(o) = g("order_index").and_then(Value::as_int) {
                row.data.insert("session_tab".into(), (o + 1).into());
            }
            if closed {
                put(
                    &mut row,
                    "session_closed",
                    Some(when.map_or("closed".into(), |w| format!("closed {w}"))),
                );
            }
            rows.push(row);
            if rows.len() >= MAX_SMALL {
                break;
            }
        }
    }
    Ok(rows)
}

/// iOS Safari's `Bookmarks.db`: the same tree as the property list, in a
/// `bookmarks` table (`type` 0: an address, 1: a folder, `parent`).
fn sqlite_bookmarks(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    if !is_sqlite(input) {
        return Ok(Vec::new());
    }
    let db = super::super::open_sqlite(input)?;
    let Some(t) = db.table("bookmarks").map_err(|e| e.to_string())? else {
        return Ok(Vec::new());
    };
    let c = Cols::of(&t);
    let mut all: Vec<(i64, Vec<Value>)> = Vec::new();
    db.scan(t.root, &mut |rowid, v| {
        if let Some(id) = rowid {
            all.push((id, v));
        }
        all.len() < MAX_SMALL
    })
    .map_err(|e| e.to_string())?;
    let folders: HashMap<i64, (Option<i64>, String)> = all
        .iter()
        .filter(|(_, v)| get(v, c.at("type")).and_then(Value::as_int) == Some(1))
        .map(|(id, v)| {
            let title = match text(get(v, c.at("title"))).as_deref() {
                Some("com.apple.ReadingList") => "Reading List".to_string(),
                Some("BookmarksBar") => "Favorites Bar".to_string(),
                Some("BookmarksMenu") => "Bookmarks Menu".to_string(),
                Some("Root") | None => String::new(),
                Some(t) => t.to_string(),
            };
            (*id, (get(v, c.at("parent")).and_then(Value::as_int), title))
        })
        .collect();
    let mut rows = Vec::new();
    for (_, v) in &all {
        let g = |n: &str| get(v, c.at(n));
        if g("type").and_then(Value::as_int) != Some(0)
            || g("deleted").and_then(Value::as_int) == Some(1)
        {
            continue;
        }
        let Some(url) = text(g("url")) else { continue };
        let (mut at, mut names) = (g("parent").and_then(Value::as_int), Vec::new());
        for _ in 0..16 {
            let Some((parent, title)) = at.and_then(|i| folders.get(&i)) else {
                break;
            };
            if !title.is_empty() {
                names.push(title.clone());
            }
            at = *parent;
        }
        names.reverse();
        let mut row = small_row("browsers.bookmarks", b, p);
        let modified = g("last_modified").and_then(Value::as_f64).and_then(cocoa);
        row.title = text(g("title"));
        row.occurred = modified.clone();
        put(&mut row, "title", text(g("title")));
        put(&mut row, "url", Some(url));
        put(&mut row, "folder", Some(names.join("/")));
        put(&mut row, "date_modified", modified);
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod ios_browser_tests {
    use super::*;
    use crate::datasource::memory::BytesSource;
    use std::sync::Arc;

    #[test]
    fn an_ios_browser_is_named_by_its_bundle_or_its_container() {
        assert_eq!(
            ios_browser_of_bundle("com.brave.ios.browser"),
            Some("Brave (iOS)")
        );
        assert_eq!(
            ios_browser_of_bundle("group.com.duckduckgo.bookmarks"),
            Some("DuckDuckGo (iOS)")
        );
        assert_eq!(
            ios_browser_of_bundle("org.mozilla.ios.Focus"),
            Some("Firefox Focus (iOS)")
        );
        assert_eq!(ios_browser_of_bundle("com.example.notes"), None);
        // A container named by UUID: its metadata says which app it is.
        let root =
            "/private/var/mobile/Containers/Data/Application/11111111-2222-4333-8444-555555555555";
        let path = format!("{root}/Library/Application Support/x/History");
        let meta = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>MCMMetadataIdentifier</key><string>com.microsoft.msedge</string></dict></plist>".to_vec();
        let wanted = format!("{root}/.com.apple.mobile_container_manager.metadata.plist");
        let sibling = move |n: &str| -> Option<Arc<dyn crate::datasource::DataSource>> {
            (n == wanted).then(|| {
                Arc::new(BytesSource::new(meta.clone())) as Arc<dyn crate::datasource::DataSource>
            })
        };
        let input = Input {
            path: &path,
            source: Arc::new(BytesSource::new(Vec::new())),
            sibling: &sibling,
        };
        assert_eq!(ios_app_browser(&input), Some("Edge (iOS)"));
        // Outside an app container: nothing.
        let input = Input {
            path: "/Users/a/Library/Safari/History.db",
            source: Arc::new(BytesSource::new(Vec::new())),
            sibling: &|_| None,
        };
        assert_eq!(ios_app_browser(&input), None);
    }
}
