//! What the user's session keeps of its use: the Dock, the recent items and
//! favourites (`.sfl2`/`.sfl3`, `com.apple.recentitems.plist`), the Finder's
//! recent folders and the volumes it showed, the applications installed
//! (`Info.plist` of each `.app`) and what is launched by itself (agents and
//! daemons), what was typed in Spotlight and what starts with the session.

use super::*;
use crate::keyed_archive::KeyedArchive as Archive;
use crate::viewer::plist::Bookmark;

/// Seconds between 1904 (the Mac OS epoch of the Dock's dates) and 1970.
const HFS: i64 = 2_082_844_800;

/// What an Apple bookmark says (`path`, `volume_name`, `created`...), by name;
/// empty when the bytes are none or no bookmark.
fn bookmark_fields(bytes: Option<&[u8]>) -> BTreeMap<String, String> {
    bytes
        .and_then(Bookmark::parse)
        .map(|b| b.describe().into_iter().collect())
        .unwrap_or_default()
}

/// A `file://` URL as the path it names (`%20` undone), anything else as is.
fn file_url_path(url: &str) -> String {
    let rest = url.strip_prefix("file://").unwrap_or(url);
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    crate::util::percent_decode(rest, false)
}

/// A date of the Dock: seconds since 1904, kept when it falls in a believable
/// range (the system's own applications carry 2020-01-01 exactly).
fn hfs_date(v: Option<&Plist>) -> Option<String> {
    let secs = match v? {
        Plist::Integer(i) => i.as_signed()?,
        Plist::Real(r) => *r as i64,
        _ => return None,
    };
    let unix = secs.checked_sub(HFS)?;
    (631_152_000..4_102_444_800)
        .contains(&unix)
        .then(|| unix_text(unix))?
}

// --- Dock ---------------------------------------------------------------------

/// `com.apple.dock.plist`: the applications and folders kept in the Dock and the
/// recent applications it showed.
pub(super) fn dock(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for (section, key) in [
        ("applications", "persistent-apps"),
        ("others", "persistent-others"),
        ("recent", "recent-apps"),
    ] {
        let tiles = root
            .get(key)
            .and_then(Plist::as_array)
            .into_iter()
            .flatten();
        for (i, tile) in tiles.filter_map(Plist::as_dictionary).enumerate() {
            let Some(data) = tile.get("tile-data").and_then(Plist::as_dictionary) else {
                continue;
            };
            let mut a = row("macos.dock");
            let label = show(data.get("file-label")).or_else(|| show(data.get("label")));
            let path = data
                .get("file-data")
                .and_then(Plist::as_dictionary)
                .and_then(|f| show(f.get("_CFURLString")))
                .map(|u| file_url_path(&u).trim_end_matches('/').to_string());
            a.title = label.clone();
            put(&mut a, "section", Some(section.into()));
            put_number(&mut a, "position", Some(i as i64 + 1));
            put(&mut a, "label", label);
            put(&mut a, "bundle", show(data.get("bundle-identifier")));
            put(&mut a, "target", path);
            put(&mut a, "tile_type", show(tile.get("tile-type")));
            put(&mut a, "file_modified", hfs_date(data.get("file-mod-date")));
            rows.push(a);
        }
    }
    Ok(rows)
}

// --- recent items, favourites ----------------------------------------------------

/// What a shared list's file name says it is (`...LSSharedFileList.RecentDocuments.sfl3`).
fn list_name(path: &str) -> (String, Option<String>) {
    let file = path.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    let lower = path.to_lowercase().replace('\\', "/");
    if lower.contains("applicationrecentdocuments/") {
        // `<bundle id>.<hash>.<hash>` (macOS 10.13+) or just the bundle id.
        let mut parts: Vec<&str> = stem.split('.').collect();
        while parts.len() > 1
            && parts
                .last()
                .is_some_and(|p| p.len() == 32 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            parts.pop();
        }
        return ("ApplicationRecentDocuments".into(), Some(parts.join(".")));
    }
    let name = stem
        .strip_prefix("com.apple.LSSharedFileList.")
        .unwrap_or(stem);
    (name.to_string(), None)
}

/// A shared list's item: what it names, from its bookmark when it has one.
fn shared_item(
    ar: &Archive,
    item: &Plist,
    list: &str,
    app: Option<&str>,
    pos: usize,
) -> NewArtifact {
    let mut a = row("macos.recent_items");
    let name = ar.string(ar.field(item, "Name"));
    let url = ar.string(ar.field(item, "URL"));
    let described = bookmark_fields(ar.data(ar.field(item, "Bookmark")));
    let path = described
        .get("path")
        .cloned()
        .or_else(|| url.as_deref().map(file_url_path));
    a.title = name.clone().or_else(|| path.clone());
    put(&mut a, "list", Some(list.into()));
    put(&mut a, "application", app.map(String::from));
    put_number(&mut a, "position", Some(pos as i64 + 1));
    put(&mut a, "name", name);
    put(&mut a, "target", path);
    put(&mut a, "url", url.filter(|u| !u.starts_with("file:")));
    put(&mut a, "volume", described.get("volume_name").cloned());
    put(&mut a, "volume_uuid", described.get("volume_uuid").cloned());
    put(&mut a, "created", described.get("created").cloned());
    put(&mut a, "owner", described.get("user").cloned());
    a
}

/// `*.sfl2`, `*.sfl3` (an archived shared list: its `items`) and the older
/// `com.apple.recentitems.plist` (`CustomListItems` of each list).
pub(super) fn shared_list(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let (list, app) = list_name(input.path);
    let mut rows = Vec::new();
    if let Some(ar) = Archive::new(&doc) {
        // The root is a dictionary whose `items` are the entries.
        let items = ar
            .root()
            .and_then(|r| ar.field(r, "items"))
            .map(|v| ar.list(v));
        for (i, item) in first(items.into_iter().flatten(), MAX_ROWS, "items").enumerate() {
            rows.push(shared_item(&ar, item, &list, app.as_deref(), i));
        }
        return Ok(rows);
    }
    // `com.apple.recentitems.plist`: `Applications`, `Documents`, `Servers`, each
    // with `CustomListItems` (a name and an alias or a bookmark).
    let Some(root) = doc.as_dictionary() else {
        return Ok(rows);
    };
    for (kind, group) in root
        .iter()
        .filter_map(|(k, v)| Some((k, v.as_dictionary()?)))
    {
        let items = group
            .get("CustomListItems")
            .and_then(Plist::as_array)
            .into_iter()
            .flatten();
        for (i, item) in items.filter_map(Plist::as_dictionary).enumerate() {
            let mut a = row("macos.recent_items");
            let name = show(item.get("Name"));
            let described = bookmark_fields(item.get("Bookmark").and_then(Plist::as_data));
            a.title = name.clone();
            put(&mut a, "list", Some(format!("recentitems.{kind}")));
            put_number(&mut a, "position", Some(i as i64 + 1));
            put(&mut a, "name", name);
            put(&mut a, "target", described.get("path").cloned());
            put(&mut a, "volume", described.get("volume_name").cloned());
            put(&mut a, "created", described.get("created").cloned());
            rows.push(a);
        }
    }
    Ok(rows)
}

// --- Finder ----------------------------------------------------------------------

/// The date a Finder volume key carries: `<name>_0x1.e36ca22p+28`, seconds since
/// 2001 as a C hexadecimal float (the volume's creation).
fn volume_key(key: &str) -> (String, Option<String>) {
    let Some((name, hex)) = key.rsplit_once("_0x").or_else(|| key.rsplit_once("_-0x")) else {
        return (key.to_string(), None);
    };
    let negative = key[name.len()..].starts_with("_-");
    (
        name.to_string(),
        hex_float(hex).and_then(|v| cocoa(if negative { -v } else { v })),
    )
}

/// `1.e36ca22p+28`: mantissa (hexadecimal, one digit before the point) and a
/// binary exponent.
fn hex_float(s: &str) -> Option<f64> {
    let (mantissa, exponent) = s.split_once('p')?;
    let exponent: i32 = exponent.parse().ok()?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut v = u64::from_str_radix(whole, 16).ok()? as f64;
    let mut scale = 1.0 / 16.0;
    for c in fraction.chars() {
        v += c.to_digit(16)? as f64 * scale;
        scale /= 16.0;
    }
    (-1100..1100)
        .contains(&exponent)
        .then(|| v * 2f64.powi(exponent))
}

/// `com.apple.finder.plist`: the folders last visited, the places files were
/// moved or copied to, the paths typed in "Go to the folder" and the volumes
/// the Finder showed on the desktop.
pub(super) fn finder(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let mut add = |category: &str, i: usize, value: Option<String>, extra: Option<String>| {
        let mut a = row("macos.finder");
        a.title = value.clone();
        a.occurred = extra.clone().filter(|_| category == "volume");
        put(&mut a, "category", Some(category.into()));
        put_number(&mut a, "position", Some(i as i64 + 1));
        put(&mut a, "value", value);
        if category == "volume" {
            let when = a.occurred.clone();
            put(&mut a, "date", when);
        } else {
            put(&mut a, "volume", extra);
        }
        rows.push(a);
    };
    for (i, f) in root
        .get("FXRecentFolders")
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(Plist::as_dictionary)
        .enumerate()
    {
        let described = bookmark_fields(f.get("file-bookmark").and_then(Plist::as_data));
        let value = described
            .get("path")
            .cloned()
            .or_else(|| show(f.get("name")));
        add(
            "recent_folder",
            i,
            value,
            described.get("volume_name").cloned(),
        );
    }
    for (key, category) in [
        ("RecentMoveAndCopyDestinations", "move_copy_destination"),
        ("GoToFieldHistory", "go_to_folder"),
    ] {
        for (i, v) in root
            .get(key)
            .and_then(Plist::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            add(category, i, show(Some(v)).map(|s| file_url_path(&s)), None);
        }
    }
    if let Some(url) = show(root.get("FXConnectToLastURL")) {
        add("last_server", 0, Some(url), None);
    }
    for (i, key) in root
        .get("FXDesktopVolumePositions")
        .and_then(Plist::as_dictionary)
        .into_iter()
        .flat_map(|d| d.keys())
        .enumerate()
    {
        let (name, date) = volume_key(key);
        add("volume", i, Some(name), date);
    }
    Ok(rows)
}

// --- installed applications -------------------------------------------------------

/// The `Info.plist` of an application of `/Applications`, `/Applications/Utilities`
/// or a user's `Applications` (not the bundles nested inside one).
pub(super) fn is_application_info(lower: &str) -> bool {
    let Some(prefix) = lower.strip_suffix(".app/contents/info.plist") else {
        return false;
    };
    let Some((parent, name)) = prefix.rsplit_once('/') else {
        return false;
    };
    !name.contains(".app")
        && !parent.contains(".app/")
        && (parent.ends_with("/applications") || parent.ends_with("/applications/utilities"))
}

pub(super) fn application(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(info) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut a = row("macos.applications");
    // Found on the bytes, ASCII case folded: `to_lowercase` can change a
    // character's length (`İ`, the Kelvin sign) and shift the offset.
    let app_path = input
        .path
        .as_bytes()
        .windows(5)
        .rposition(|w| w.eq_ignore_ascii_case(b".app/"))
        .map(|i| input.path[..i + 4].to_string());
    let name = show(info.get("CFBundleDisplayName")).or_else(|| show(info.get("CFBundleName")));
    a.title = name.clone();
    put(&mut a, "name", name);
    put(&mut a, "bundle", show(info.get("CFBundleIdentifier")));
    put(
        &mut a,
        "version",
        show(info.get("CFBundleShortVersionString")),
    );
    put(&mut a, "build", show(info.get("CFBundleVersion")));
    put(&mut a, "executable", show(info.get("CFBundleExecutable")));
    put(
        &mut a,
        "minimum_os",
        show(info.get("LSMinimumSystemVersion")),
    );
    put(
        &mut a,
        "category",
        show(info.get("LSApplicationCategoryType")),
    );
    put(&mut a, "sdk", show(info.get("DTSDKName")));
    put(&mut a, "path", app_path);
    Ok(vec![a])
}

// --- launch agents and daemons -------------------------------------------------------

/// A property list of an agents' or daemons' folder.
pub(super) fn is_launch_item(lower: &str) -> bool {
    lower.ends_with(".plist")
        && (lower.contains("/launchagents/") || lower.contains("/launchdaemons/"))
}

pub(super) fn launch_item(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(job) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let lower = input.path.to_lowercase().replace('\\', "/");
    let scope = match (
        lower.contains("/launchdaemons/"),
        lower.contains("/users/"),
        lower.contains("/system/"),
    ) {
        (true, _, true) => "system daemon (Apple)",
        (true, ..) => "daemon",
        (false, _, true) => "system agent (Apple)",
        (false, true, _) => "user agent",
        _ => "agent",
    };
    let mut a = row("macos.launch_items");
    let label = show(job.get("Label"));
    a.title = label.clone();
    put(&mut a, "scope", Some(scope.into()));
    put(&mut a, "label", label);
    put(&mut a, "program", show(job.get("Program")));
    if let Some(args) = job.get("ProgramArguments").and_then(Plist::as_array) {
        let list: Vec<String> = args.iter().filter_map(|x| show(Some(x))).collect();
        if !list.is_empty() {
            a.data.insert("arguments".into(), list.into());
        }
    }
    put(&mut a, "run_at_load", show(job.get("RunAtLoad")));
    put(&mut a, "keep_alive", show(job.get("KeepAlive")));
    put(&mut a, "interval", show(job.get("StartInterval")));
    put(&mut a, "user_name", show(job.get("UserName")));
    put(&mut a, "disabled", show(job.get("Disabled")));
    put(&mut a, "plist", Some(input.path.to_string()));
    Ok(vec![a])
}

// --- Spotlight shortcuts -------------------------------------------------------

/// `com.apple.spotlight.Shortcuts.v3`: what the user typed in Spotlight, as the key
/// (the text typed when the result was chosen), with what it opened and when it was
/// last used.
pub(super) fn spotlight_shortcuts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let shortcuts = doc.as_dictionary().into_iter().flatten();
    let shortcuts = shortcuts.filter_map(|(k, v)| Some((k, v.as_dictionary()?)));
    for (typed, v) in first(shortcuts, MAX_ROWS, "shortcuts") {
        let mut a = row("macos.spotlight_shortcuts");
        let last_used = plist_date(v.get("LAST_USED"));
        let name = show(v.get("DISPLAY_NAME"));
        a.occurred = last_used.clone();
        a.title = name.clone();
        put(&mut a, "typed", Some(typed.clone()));
        put(&mut a, "name", name);
        put(&mut a, "target", show(v.get("URL")));
        put(&mut a, "last_used", last_used);
        rows.push(a);
    }
    Ok(rows)
}

// --- Login items ---------------------------------------------------------------

/// What an alias record (`alis`, the older way to point at a file) names: the path
/// (its volume's mount point and the POSIX path under it), the file's name and the
/// volume's name. Its variable part is a run of `(tag, length, data)`, big-endian,
/// ended by tag `0xFFFF`; where it starts depends on the version, so it is searched.
pub(super) fn alias_target(
    data: &[u8],
) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let utf16 = |b: &[u8]| {
        let n = u16::from_be_bytes(b.get(..2)?.try_into().ok()?) as usize;
        let units: Vec<u16> = b
            .get(2..2 + 2 * n)?
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
    };
    let text = |b: &[u8]| Some(String::from_utf8_lossy(b).into_owned());
    for start in (8..data.len().min(0x100)).step_by(2) {
        let mut at = start;
        let (mut path, mut mount, mut name, mut volume): (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = Default::default();
        let mut tags = 0;
        while let (Some(tag), Some(len)) = (
            data.get(at..at + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]])),
            data.get(at + 2..at + 4)
                .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize),
        ) {
            if tag == 0xFFFF {
                if tags >= 2 && (path.is_some() || name.is_some()) {
                    let full = path.map(|p| {
                        let root = mount.as_deref().unwrap_or("").trim_end_matches('/');
                        format!("{root}/{p}")
                    });
                    return Some((full, name, volume));
                }
                break;
            }
            let Some(body) = data.get(at + 4..at + 4 + len) else {
                break;
            };
            if tag > 0x20 {
                break;
            }
            match tag {
                0x0e => name = utf16(body),
                0x0f => volume = utf16(body),
                0x12 => path = text(body),
                0x13 => mount = text(body),
                _ => {}
            }
            tags += 1;
            at += 4 + len + len % 2;
        }
    }
    None
}

/// An `NSUUID` object as `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
fn uuid_text(bytes: &[u8]) -> Option<String> {
    Some(crate::util::uuid_upper(bytes.try_into().ok()?))
}

/// `backgrounditems.btm` (macOS 10.13 to 12): the items that start with the session,
/// an archive of containers, each with the items (login item, agent, daemon...) it
/// holds, an item being a bookmark of what is started.
pub(super) fn login_items(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(ar) = Archive::new(&doc) else {
        return Ok(Vec::new());
    };
    let containers = ar
        .root()
        .and_then(|r| ar.field(r, "backgroundItems"))
        .and_then(|b| ar.field(b, "allContainers"))
        .map(|v| ar.list(v));
    let number = |v: Option<&Plist>| v.and_then(Plist::as_signed_integer);
    let mut rows = Vec::new();
    for container in containers.into_iter().flatten() {
        let election = number(ar.field(container, "userElection"));
        let items = ar.field(container, "internalItems").map(|v| ar.list(v));
        for item in items.into_iter().flatten() {
            let mut a = row("macos.login_items");
            let bookmark = ar.field(item, "bookmark");
            let bytes = bookmark.and_then(|b| ar.data(ar.field(b, "data")));
            let mut described = bookmark_fields(bytes);
            // A login item points at its target with an alias, not a bookmark.
            let alias = bytes
                .filter(|b| b.starts_with(b"alis"))
                .and_then(alias_target);
            if let Some((path, _, volume)) = &alias {
                if let Some(p) = path {
                    described.entry("path".into()).or_insert_with(|| p.clone());
                }
                if let Some(v) = volume {
                    described
                        .entry("volume_name".into())
                        .or_insert_with(|| v.clone());
                }
            }
            let target = described.get("path").cloned();
            let name = alias.as_ref().and_then(|(_, n, _)| n.clone()).or_else(|| {
                target
                    .as_deref()
                    .and_then(|t| t.trim_end_matches('/').rsplit('/').next())
                    .map(String::from)
            });
            a.title = name.clone().or_else(|| target.clone());
            put(&mut a, "name", name);
            put(&mut a, "target", target);
            put(
                &mut a,
                "identifier",
                bookmark
                    .and_then(|b| ar.field(b, "identifier"))
                    .and_then(|i| ar.data(ar.field(i, "NS.uuidbytes").or(Some(i))))
                    .and_then(uuid_text),
            );
            put(&mut a, "kind", ar.class_name(item).map(String::from));
            put(
                &mut a,
                "hidden",
                ar.field(item, "hidden")
                    .and_then(Plist::as_boolean)
                    .filter(|h| *h)
                    .map(|_| "yes".into()),
            );
            put(&mut a, "created", described.get("created").cloned());
            put(&mut a, "volume", described.get("volume_name").cloned());
            put_number(&mut a, "election", election);
            put_number(&mut a, "item_type", number(ar.field(item, "type")));
            rows.push(a);
        }
    }
    Ok(rows)
}

// --- Saved application state, VLC ------------------------------------------------------

/// `~/Library/Saved Application State/<bundle id>.savedState/windows.plist`: the
/// windows an application had open when it was last quit (it reopens them), with
/// their titles -- often a document's or a folder's name.
pub(super) fn saved_state(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let norm = input.path.replace('\\', "/");
    let application = norm
        .rsplit('/')
        .nth(1)
        .and_then(|d| d.strip_suffix(".savedState"))
        .map(String::from);
    let mut windows = 0i64;
    let mut titles: Vec<String> = Vec::new();
    for w in doc
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Plist::as_dictionary)
        .filter(|w| w.get("NSIsMainMenuBar").is_none())
    {
        windows += 1;
        titles.extend(show(w.get("NSTitle")));
    }
    let mut a = row("macos.saved_state");
    a.title = application.clone();
    put(&mut a, "application", application);
    put_number(&mut a, "windows", Some(windows));
    if !titles.is_empty() {
        a.data.insert("titles".into(), titles.into());
    }
    Ok(vec![a])
}

/// `org.videolan.vlc.plist`: the media VLC played last, the most recent first, with
/// the position where it would resume (`recentlyPlayedMedia`).
pub(super) fn vlc(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let resume = d.get("recentlyPlayedMedia").and_then(Plist::as_dictionary);
    let mut rows = Vec::new();
    let played = d.get("recentlyPlayedMediaList").and_then(Plist::as_array);
    let played = played.into_iter().flatten().filter_map(Plist::as_string);
    for (i, url) in first(played, MAX_ROWS, "media").enumerate() {
        let mut a = row("macos.vlc");
        let target = file_url_path(url);
        a.title = target.rsplit('/').next().map(String::from);
        put_number(&mut a, "position", Some(i as i64 + 1));
        put(&mut a, "target", Some(target));
        put(
            &mut a,
            "url",
            Some(url.to_string()).filter(|u| !u.starts_with("file:")),
        );
        put_number(
            &mut a,
            "resume_at",
            resume.and_then(|r| r.get(url)).and_then(|v| {
                v.as_signed_integer()
                    .or_else(|| v.as_real().map(|r| r as i64))
            }),
        );
        rows.push(a);
    }
    Ok(rows)
}
