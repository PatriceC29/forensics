//! What a browser profile says of itself and of its owner: the account it is
//! signed in to, when it was made, where it saves downloads, what it opens on
//! start, which extensions were installed when -- and the sites it showed most.
//!
//! Chromium keeps them in three JSON files: `Preferences` (the profile's
//! settings), `Secure Preferences` (the extensions' state, with the dates of
//! their installation), and `Local State` (the list of the browser's profiles,
//! beside them); Firefox in `prefs.js`. A row is one fact -- a category, a name,
//! a value and, when it has one, a date -- so a page of them reads like the
//! browser's own settings. Chromium's most visited sites (`Top Sites`) are a
//! small SQLite table.

use serde_json::Value as Json;

use super::{each_row, get, put, read_json, small_row, text, Input, NewArtifact, MAX_SMALL};
use crate::mail::thunderbird::parse_prefs;

/// A row of `browsers.profile`.
fn fact(
    b: &str,
    p: &str,
    category: &str,
    name: &str,
    value: String,
    date: Option<String>,
) -> NewArtifact {
    let mut row = small_row("browsers.profile", b, p);
    row.occurred = date.clone();
    row.title = Some(name.to_string());
    put(&mut row, "category", Some(category.into()));
    put(&mut row, "name", Some(name.into()));
    put(&mut row, "value", Some(value));
    put(&mut row, "date", date);
    row
}

/// Chromium's time -- microseconds since 1601, a number or a string of digits.
fn webkit(v: Option<&Json>) -> Option<String> {
    let us = match v? {
        Json::String(s) => s.parse::<i64>().ok()?,
        other => other.as_i64()?,
    };
    super::secs_text((us > 0).then_some(us / 1_000_000 - 11_644_473_600)?)
}

/// A date in seconds since 1970 (what `Local State` writes, with decimals).
fn unix(v: Option<&Json>) -> Option<String> {
    let secs = v?.as_f64().filter(|s| *s > 0.0)?;
    super::secs_text(secs as i64)
}

fn string(v: Option<&Json>) -> Option<String> {
    match v? {
        Json::String(s) => Some(s.clone()),
        Json::Bool(b) => Some(b.to_string()),
        Json::Number(n) => Some(n.to_string()),
        Json::Array(a) => Some(
            a.iter()
                .filter_map(|x| string(Some(x)))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

/// `Preferences`, `Secure Preferences` or `Local State` of a Chromium profile.
pub(super) fn chromium(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let Some(root) = read_json(input, 32 << 20)? else {
        return Ok(Vec::new());
    };
    // A `Preferences` file of some other program has none of these.
    const KNOWN: &[&str] = &[
        "profile",
        "extensions",
        "browser",
        "intl",
        "os_crypt",
        "sync",
    ];
    if !KNOWN.iter().any(|k| root.get(k).is_some()) {
        return Ok(Vec::new());
    }
    let lower = input.path.to_lowercase();
    let mut rows = Vec::new();
    if lower.ends_with("/secure preferences") || lower.ends_with("\\secure preferences") {
        extensions(&root, b, p, &mut rows);
    } else if lower.ends_with("/local state") || lower.ends_with("\\local state") {
        profile_list(&root, b, &mut rows);
    } else {
        preferences(&root, b, p, &mut rows);
    }
    rows.truncate(MAX_SMALL);
    Ok(rows)
}

fn preferences(root: &Json, b: &str, p: &str, rows: &mut Vec<NewArtifact>) {
    let at = |path: &str| -> Option<&Json> { path.split('.').try_fold(root, |v, k| v.get(k)) };
    let add = |rows: &mut Vec<NewArtifact>,
               category: &str,
               name: &str,
               path: &str,
               date: Option<String>| {
        if let Some(v) = string(at(path)) {
            rows.push(fact(b, p, category, name, v, date));
        }
    };
    // The browser's own account of the profile.
    add(rows, "profile", "name", "profile.name", None);
    // The profile's creation and its last use: the date is the value.
    if let Some(version) = string(at("profile.created_by_version")) {
        let date = webkit(at("profile.creation_time"));
        rows.push(fact(
            b,
            p,
            "profile",
            "created",
            format!("version {version}"),
            date,
        ));
    }
    if let Some(date) = webkit(at("profile.last_engagement_time")) {
        rows.push(fact(
            b,
            p,
            "profile",
            "last_engagement",
            date.clone(),
            Some(date),
        ));
    }
    add(
        rows,
        "profile",
        "languages",
        "intl.selected_languages",
        None,
    );
    add(
        rows,
        "profile",
        "last_version",
        "extensions.last_chrome_version",
        None,
    );
    add(
        rows,
        "download",
        "download_directory",
        "download.default_directory",
        None,
    );
    add(
        rows,
        "download",
        "ask_where_to_save",
        "download.prompt_for_download",
        None,
    );
    add(
        rows,
        "download",
        "save_as_directory",
        "savefile.default_directory",
        None,
    );
    add(rows, "startup", "homepage", "homepage", None);
    add(
        rows,
        "startup",
        "open_on_start",
        "session.restore_on_startup",
        None,
    );
    add(rows, "startup", "start_pages", "session.startup_urls", None);
    add(
        rows,
        "search",
        "default_engine",
        "default_search_provider_data.template_url_data.short_name",
        None,
    );
    add(
        rows,
        "search",
        "default_engine_url",
        "default_search_provider_data.template_url_data.url",
        None,
    );
    // The accounts it is signed in to.
    if let Some(accounts) = at("account_info").and_then(Json::as_array) {
        for a in accounts {
            let get = |k: &str| string(a.get(k));
            let who = get("email").unwrap_or_default();
            if !who.is_empty() {
                rows.push(fact(b, p, "account", "email", who.clone(), None));
            }
            for (name, key) in [("full_name", "full_name"), ("account_id", "gaia")] {
                if let Some(v) = get(key) {
                    rows.push(fact(b, p, "account", name, v, None));
                }
            }
        }
    }
    // When the account's token was last received: the sign-in's own trace.
    if let Some(t) = at("google.services.signin") {
        if let Some(map) = t.as_object() {
            for (what, v) in map {
                let when = v.get("time").and_then(Json::as_str).map(str::to_string);
                if let Some(date) = when.as_deref().and_then(iso) {
                    let value = string(v.get("value")).unwrap_or_default();
                    rows.push(fact(
                        b,
                        p,
                        "account",
                        &what.to_lowercase(),
                        value,
                        Some(date),
                    ));
                }
            }
        }
    }
    add(
        rows,
        "sync",
        "setup_completed",
        "sync.has_setup_completed",
        None,
    );
    if let Some(date) = webkit(at("sync.last_synced_time")) {
        rows.push(fact(b, p, "sync", "last_synced", date.clone(), Some(date)));
    }
}

/// `2023-11-14T22:13:20.924Z` as `2023-11-14 22:13:20`.
fn iso(s: &str) -> Option<String> {
    crate::dates::utc(s)
}

/// `extensions.settings` of `Secure Preferences`: each extension, installed when.
fn extensions(root: &Json, b: &str, p: &str, rows: &mut Vec<NewArtifact>) {
    let Some(all) = root
        .get("extensions")
        .and_then(|e| e.get("settings"))
        .and_then(Json::as_object)
    else {
        return;
    };
    for (id, e) in all {
        let manifest = e.get("manifest");
        let name = string(manifest.and_then(|m| m.get("name"))).unwrap_or_else(|| id.clone());
        let mut value = vec![format!("id {id}")];
        if let Some(v) = string(manifest.and_then(|m| m.get("version"))) {
            value.push(format!("version {v}"));
        }
        let flag = |k: &str| e.get(k).and_then(Json::as_bool);
        value.push(
            match flag("from_webstore") {
                Some(true) => "web store",
                Some(false) => "not from the web store",
                None => "source unknown",
            }
            .into(),
        );
        if flag("was_installed_by_default") == Some(true) {
            value.push("installed by default".into());
        }
        if let Some(s) = e.get("state").and_then(Json::as_i64) {
            value.push(if s == 1 {
                "enabled".into()
            } else {
                format!("state {s}")
            });
        }
        if let Some(d) = webkit(e.get("last_update_time"))
            .filter(|d| Some(d) != webkit(e.get("first_install_time")).as_ref())
        {
            value.push(format!("updated {d}"));
        }
        rows.push(fact(
            b,
            p,
            "extension",
            &name,
            value.join("; "),
            webkit(e.get("first_install_time")),
        ));
    }
}

/// `profile.info_cache` of `Local State`: the browser's profiles and whose.
fn profile_list(root: &Json, b: &str, rows: &mut Vec<NewArtifact>) {
    let Some(all) = root
        .get("profile")
        .and_then(|p| p.get("info_cache"))
        .and_then(Json::as_object)
    else {
        return;
    };
    for (folder, info) in all {
        let parts: Vec<String> = ["name", "user_name", "gaia_name"]
            .iter()
            .filter_map(|k| string(info.get(*k)))
            .collect();
        if parts.is_empty() {
            continue;
        }
        rows.push(fact(
            b,
            folder,
            "profiles",
            folder,
            parts.join("; "),
            unix(info.get("active_time")),
        ));
    }
}

/// Firefox's `prefs.js`: the settings that tell of the user and the profile.
pub(super) fn firefox(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(16 << 20))
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    // A mail client's `prefs.js` is not a browser's.
    if text.contains("mail.account") || text.contains("mail.server") {
        return Ok(Vec::new());
    }
    let prefs = parse_prefs(&text);
    const KEYS: &[(&str, &str, &str)] = &[
        ("account", "services.sync.username", "sync_account"),
        (
            "account",
            "identity.fxaccounts.account.device.name",
            "device_name",
        ),
        ("account", "toolkit.telemetry.cachedClientID", "client_id"),
        ("startup", "browser.startup.homepage", "homepage"),
        ("startup", "browser.startup.page", "open_on_start"),
        ("download", "browser.download.dir", "download_directory"),
        (
            "download",
            "browser.download.lastDir",
            "last_download_directory",
        ),
        (
            "download",
            "browser.download.folderList",
            "download_folder_kind",
        ),
        ("profile", "extensions.lastAppVersion", "last_version"),
        ("profile", "browser.search.region", "region"),
        ("profile", "intl.accept_languages", "languages"),
        ("privacy", "places.history.enabled", "history_enabled"),
        ("privacy", "signon.rememberSignons", "remember_logins"),
        (
            "privacy",
            "network.cookie.cookieBehavior",
            "cookie_behavior",
        ),
        (
            "privacy",
            "privacy.sanitize.sanitizeOnShutdown",
            "clear_on_shutdown",
        ),
        ("network", "network.proxy.type", "proxy_type"),
        ("network", "network.proxy.http", "proxy_http"),
        ("network", "network.proxy.socks", "proxy_socks"),
    ];
    let mut rows = Vec::new();
    for (category, key, name) in KEYS {
        if let Some(v) = prefs.get(*key).filter(|v| !v.is_empty()) {
            rows.push(fact(b, p, category, name, v.clone(), None));
        }
    }
    // `app.update.lastUpdateTime.<what>`: seconds since 1970.
    for (key, v) in &prefs {
        if let Some(what) = key.strip_prefix("app.update.lastUpdateTime.") {
            if let Some(date) = v.parse::<i64>().ok().and_then(super::secs_text) {
                rows.push(fact(
                    b,
                    p,
                    "profile",
                    &format!("update_{what}"),
                    v.clone(),
                    Some(date),
                ));
            }
        }
    }
    Ok(rows)
}

/// Chromium's `Top Sites`: the most visited sites, in rank order.
pub(super) fn top_sites(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut rows = Vec::new();
    each_row(input, "top_sites", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut row = small_row("browsers.topsites", b, p);
        let url = text(g("url"));
        row.title = text(g("title")).or_else(|| url.clone());
        put(&mut row, "url", url);
        put(&mut row, "title", text(g("title")));
        if let Some(rank) = g("url_rank").and_then(crate::sqlite::Value::as_int) {
            row.data.insert("rank".into(), (rank + 1).into());
        }
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    rows.sort_by_key(|r| {
        r.data
            .get("rank")
            .and_then(Json::as_i64)
            .unwrap_or(i64::MAX)
    });
    Ok(rows)
}

/// What was typed in the address bar: `Shortcuts` (the omnibox's own memory of
/// what the user typed and which suggestion they chose, with when) and
/// `Network Action Predictor` (the same text with how often the guess was
/// right and wrong).
pub(super) fn typed(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_string();
    let mut rows = Vec::new();
    for (table, shortcuts) in [
        ("omni_box_shortcuts", true),
        ("network_action_predictor", false),
    ] {
        each_row(input, table, &mut |c, _, v| {
            let g = |n: &str| get(v, c.at(n));
            let mut row = small_row("browsers.typed", b, p);
            let typed = text(g(if shortcuts { "text" } else { "user_text" }));
            let url = text(g("url"));
            let when = if shortcuts {
                super::webkit(g("last_access_time"))
            } else {
                None
            };
            row.title = typed.clone().or_else(|| url.clone());
            row.occurred = when.clone();
            put(&mut row, "typed_text", typed);
            put(&mut row, "url", url);
            put(&mut row, "title", text(g("description")));
            super::put_int(&mut row, "times_used", g("number_of_hits"));
            super::put_int(&mut row, "misses", g("number_of_misses"));
            put(&mut row, "date_last_used", when);
            put(&mut row, "file", Some(file.clone()));
            rows.push(row);
            rows.len() < MAX_SMALL
        })?;
    }
    Ok(rows)
}

/// Chromium's `Favicons`: a page the browser fetched an icon for, with the
/// icon's address and when it was fetched. The mapping outlives the history: a
/// page whose visit was erased is often still here.
pub(super) fn favicons_chromium(
    input: &Input,
    b: &str,
    p: &str,
) -> Result<Vec<NewArtifact>, String> {
    use crate::sqlite::Value;
    let mut icons: std::collections::HashMap<i64, String> = Default::default();
    each_row(input, "favicons", &mut |c, rowid, v| {
        if let (Some(id), Some(url)) = (
            get(v, c.at("id")).and_then(Value::as_int).or(rowid),
            text(get(v, c.at("url"))),
        ) {
            icons.insert(id, url);
        }
        icons.len() < MAX_SMALL
    })?;
    // When each icon was last fetched.
    let mut fetched: std::collections::HashMap<i64, i64> = Default::default();
    each_row(input, "favicon_bitmaps", &mut |c, _, v| {
        if let (Some(icon), Some(at)) = (
            get(v, c.at("icon_id")).and_then(Value::as_int),
            get(v, c.at("last_updated")).and_then(Value::as_int),
        ) {
            let e = fetched.entry(icon).or_insert(0);
            *e = (*e).max(at);
        }
        fetched.len() < MAX_SMALL
    })?;
    let mut rows = Vec::new();
    each_row(input, "icon_mapping", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let Some(page) = text(g("page_url")) else {
            return true;
        };
        let icon = g("icon_id").and_then(Value::as_int);
        let mut row = small_row("browsers.favicons", b, p);
        let when = icon
            .and_then(|i| fetched.get(&i))
            .and_then(|us| super::webkit(Some(&Value::Int(*us))));
        row.title = Some(page.clone());
        row.occurred = when.clone();
        put(&mut row, "url", Some(page));
        put(
            &mut row,
            "icon_url",
            icon.and_then(|i| icons.get(&i).cloned()),
        );
        put(&mut row, "date", when);
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}

/// Firefox's `favicons.sqlite`: the pages it has an icon for (no date: the
/// file keeps only when the icon expires).
pub(super) fn favicons_firefox(
    input: &Input,
    b: &str,
    p: &str,
) -> Result<Vec<NewArtifact>, String> {
    use crate::sqlite::Value;
    let mut icons: std::collections::HashMap<i64, String> = Default::default();
    each_row(input, "moz_icons", &mut |c, rowid, v| {
        if let (Some(id), Some(url)) = (
            get(v, c.at("id")).and_then(Value::as_int).or(rowid),
            text(get(v, c.at("icon_url"))),
        ) {
            icons.insert(id, url);
        }
        icons.len() < MAX_SMALL
    })?;
    let mut icon_of: std::collections::HashMap<i64, i64> = Default::default();
    each_row(input, "moz_icons_to_pages", &mut |c, _, v| {
        if let (Some(page), Some(icon)) = (
            get(v, c.at("page_id")).and_then(Value::as_int),
            get(v, c.at("icon_id")).and_then(Value::as_int),
        ) {
            icon_of.entry(page).or_insert(icon);
        }
        icon_of.len() < MAX_SMALL
    })?;
    let mut rows = Vec::new();
    each_row(input, "moz_pages_w_icons", &mut |c, rowid, v| {
        let g = |n: &str| get(v, c.at(n));
        let Some(page) = text(g("page_url")) else {
            return true;
        };
        let id = g("id").and_then(Value::as_int).or(rowid);
        let mut row = small_row("browsers.favicons", b, p);
        row.title = Some(page.clone());
        put(&mut row, "url", Some(page));
        put(
            &mut row,
            "icon_url",
            id.and_then(|i| icon_of.get(&i))
                .and_then(|i| icons.get(i).cloned()),
        );
        rows.push(row);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}
