//! `NTUSER.DAT`, one per user: the programs Explorer launched (UserAssist),
//! the commands typed in Run, the documents opened recently, what starts at
//! logon, and the associations and default browser the user chose.

use super::{put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le32, le64};
use crate::registry::Key;

const EXPLORER: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// UserAssist: what Explorer launched, with run counts and focus time. Value
/// names are ROT13; Windows 7 and later keep 72 bytes per entry (run count
/// at 4, focus count at 8, focus time in ms at 12, last run at 60), Windows
/// XP 16.
pub(super) fn userassist(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{EXPLORER}\\UserAssist");
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for guid in c.hive.subkeys(&root) {
        let Some(count) = c.hive.subkey(&guid, "Count") else {
            continue;
        };
        let kind = match guid.name.to_ascii_uppercase().as_str() {
            "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}" => "executable",
            "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}" => "shortcut",
            _ => "other",
        };
        let path = format!("{base}\\{}\\Count", guid.name);
        for v in c.hive.values(&count) {
            let name = rot13(&v.name);
            // Session counters (`UEME_CTLSESSION`, `UEME_CTLCUACount:ctor`...)
            // and the totals (`UEME_RUNPATH`, `UEME_UISCUT`: no `:`) are
            // bookkeeping, not applications. XP names its entries
            // `UEME_RUNPATH:<path>` (a program) and `UEME_RUNPIDL:<link>`.
            let (name, xp_type) = match name.split_once(':') {
                Some(("UEME_RUNPATH", rest)) => (rest.to_string(), Some("executable")),
                Some(("UEME_RUNPIDL", rest)) => (rest.to_string(), Some("shortcut")),
                _ => (name, None),
            };
            if name.starts_with("UEME_") {
                continue;
            }
            let d = &v.data;
            let (run, focus_count, focus_ms, last) = match d.len() {
                72.. => (
                    le32(d, 4),
                    le32(d, 8),
                    le32(d, 12),
                    le64(d, 60).and_then(filetime_utc),
                ),
                16 => (
                    le32(d, 4).map(|n| n.saturating_sub(5)),
                    None,
                    None,
                    le64(d, 8).and_then(filetime_utc),
                ),
                _ => continue,
            };
            let mut row = c.row("userassist", &path, &count);
            row.occurred = last.clone();
            row.origin_locator = Some(format!("{}\\{path}\\{}", c.name, v.name));
            row.title = Some(name.clone());
            put(&mut row, "name", Some(name));
            put(&mut row, "run_count", run.map(u64::from));
            put(&mut row, "focus_count", focus_count.map(u64::from));
            put(&mut row, "focus_time", focus_ms.map(u64::from));
            put(&mut row, "last_run", last);
            put(&mut row, "entry_type", Some(xp_type.unwrap_or(kind)));
            rows.push(row);
        }
    }
    rows
}

/// The recent files of Windows' own applications (Paint, WordPad: `Applets\<app>\Recent File List`,
/// `File1` the most recent; Windows Media Player: `MediaPlayer\Player\RecentFileList` and `RecentURLList`,
/// `File0` / `URL0` first). Only the most recent is dated: the key's last write.
pub(super) fn applet_recent(c: &Ctx, kind: &str) -> Vec<NewArtifact> {
    let lists: &[(&str, &str, u32)] = match kind {
        "apps.paint" => &[(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Paint\\Recent File List",
            "File",
            1,
        )],
        "apps.wordpad" => &[(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Wordpad\\Recent File List",
            "File",
            1,
        )],
        "apps.media_player" => &[
            (
                "Software\\Microsoft\\MediaPlayer\\Player\\RecentFileList",
                "File",
                0,
            ),
            (
                "Software\\Microsoft\\MediaPlayer\\Player\\RecentURLList",
                "URL",
                0,
            ),
        ],
        _ => &[],
    };
    let mut rows = Vec::new();
    for (path, prefix, first) in lists {
        let Some(key) = c.hive.key(path) else {
            continue;
        };
        // `File1`, `File2`... in order, up to the first missing.
        for (i, n) in (*first..*first + 1000).enumerate() {
            let Some(file) = c.text(&key, &format!("{prefix}{n}")) else {
                break;
            };
            let mut row = c.row(kind, path, &key);
            if i > 0 {
                row.occurred = None;
            }
            row.title = Some(file.clone());
            put(&mut row, "file", Some(file));
            put(&mut row, "position", Some(i as u64 + 1));
            rows.push(row);
        }
    }
    rows
}

/// The Registry Editor: the last key it showed (`Applets\\Regedit\\LastKey`, the key's last write the time
/// it was left there) and the keys the user put in its favourites (`Regedit\\Favorites`: a name, a key).
pub(super) fn regedit(c: &Ctx) -> Vec<NewArtifact> {
    const REGEDIT: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit";
    let mut rows = Vec::new();
    if let Some(key) = c.hive.key(REGEDIT) {
        if let Some(last) = c.text(&key, "LastKey") {
            let mut row = c.row("apps.regedit", REGEDIT, &key);
            row.title = Some(last.clone());
            put(&mut row, "entry_type", Some("last key shown"));
            put(&mut row, "registry_key", Some(last));
            rows.push(row);
        }
    }
    let path = format!("{REGEDIT}\\Favorites");
    if let Some(key) = c.hive.key(&path) {
        for v in c.hive.values(&key) {
            let Some(target) = v.as_string().filter(|t| !t.is_empty()) else {
                continue;
            };
            let mut row = c.row("apps.regedit", &path, &key);
            // The list's last write is not this favourite's.
            row.occurred = None;
            row.title = Some(v.name.clone());
            put(&mut row, "entry_type", Some("favourite"));
            put(&mut row, "name", Some(v.name.clone()));
            put(&mut row, "registry_key", Some(target));
            rows.push(row);
        }
    }
    rows
}

/// Commands typed in the Run dialog, most recent first (`MRUList` is the
/// order of the letters).
pub(super) fn run_mru(c: &Ctx) -> Vec<NewArtifact> {
    let path = format!("{EXPLORER}\\RunMRU");
    let Some(key) = c.hive.key(&path) else {
        return Vec::new();
    };
    let order = c.text(&key, "MRUList").unwrap_or_default();
    let mut rows = Vec::new();
    for (i, letter) in order.chars().enumerate() {
        let Some(v) = c.hive.value(&key, &letter.to_string()) else {
            continue;
        };
        let Some(cmd) = v.as_string() else { continue };
        // Stored with a trailing `\1`.
        let cmd = cmd.strip_suffix("\\1").unwrap_or(&cmd).to_string();
        let mut row = c.row("mru.run_commands", &path, &key);
        // Only the most recent is dated: the key's last write.
        if i > 0 {
            row.occurred = None;
        }
        row.title = Some(cmd.clone());
        put(&mut row, "command", Some(cmd));
        put(&mut row, "position", Some(i as u64 + 1));
        rows.push(row);
    }
    rows
}

/// A `RecentDocs` entry: the file name in UTF-16, then the shell item.
fn recent_name(data: &[u8]) -> Option<String> {
    let end = data
        .chunks_exact(2)
        .position(|c| c == [0, 0])
        .unwrap_or(data.len() / 2);
    let name = String::from_utf16_lossy(
        &data[..end * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    (!name.is_empty()).then_some(name)
}

/// Recently opened files and folders (`RecentDocs`, and one subkey per
/// extension), most recent first (`MRUListEx`).
pub(super) fn recent_docs(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{EXPLORER}\\RecentDocs");
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let mut groups = vec![(String::new(), base.clone(), root.clone())];
    for k in c.hive.subkeys(&root) {
        let p = format!("{base}\\{}", k.name);
        groups.push((k.name.clone(), p, k));
    }
    let mut rows = Vec::new();
    for (ext, path, key) in groups {
        let Some(list) = c.hive.value(&key, "MRUListEx") else {
            continue;
        };
        for (i, chunk) in list.data.chunks_exact(4).enumerate() {
            let n = u32::from_le_bytes(chunk.try_into().unwrap());
            if n == 0xFFFF_FFFF {
                break;
            }
            let Some(name) = c
                .hive
                .value(&key, &n.to_string())
                .and_then(|v| recent_name(&v.data))
            else {
                continue;
            };
            let mut row = c.row("mru.recent", &path, &key);
            if i > 0 {
                row.occurred = None;
            }
            row.title = Some(name.clone());
            put(&mut row, "name", Some(name));
            put(
                &mut row,
                "extension",
                Some(if ext.is_empty() {
                    "(all)".to_string()
                } else {
                    ext.clone()
                }),
            );
            put(&mut row, "position", Some(i as u64 + 1));
            rows.push(row);
        }
    }
    rows
}

/// What Task Manager's Startup tab recorded for the entries of a `Run` key
/// (`...\\Explorer\\StartupApproved\\Run`, `Run32` for the 32-bit key): by
/// lower-case value name, whether the entry is enabled and, when disabled,
/// since when. Twelve bytes: a flag (odd = disabled), then a FILETIME.
fn startup_approved(
    c: &Ctx,
    base: &str,
) -> std::collections::HashMap<String, (bool, Option<String>)> {
    let lower = base.to_ascii_lowercase();
    // Only the plain `...\CurrentVersion\Run` keys have a counterpart.
    let Some(at) = lower.strip_suffix("\\currentversion\\run") else {
        return Default::default();
    };
    let twin = if at.starts_with("wow6432node") {
        "Run32"
    } else {
        "Run"
    };
    let root = &base[..at.len() + "\\currentversion\\".len()];
    let root = root.strip_prefix("WOW6432Node\\").unwrap_or(root);
    let Some(key) = c
        .hive
        .key(&format!("{root}Explorer\\StartupApproved\\{twin}"))
    else {
        return Default::default();
    };
    c.hive
        .values(&key)
        .into_iter()
        .filter_map(|v| {
            let flag = *v.data.first()?;
            let disabled = flag & 1 == 1;
            let since = le64(&v.data, 4)
                .filter(|t| disabled && *t > 0)
                .and_then(filetime_utc);
            Some((v.name.to_ascii_lowercase(), (!disabled, since)))
        })
        .collect()
}

/// The values of a `Run`-style key as rows: name and command.
pub(super) fn run_key_rows(c: &Ctx, base: &str, scope: &str) -> Vec<NewArtifact> {
    let Some(key) = c.hive.key(base) else {
        return Vec::new();
    };
    let approved = startup_approved(c, base);
    c.hive
        .values(&key)
        .into_iter()
        .map(|v| {
            let command = v.display();
            let mut row = c.row("autorun", base, &key);
            row.title = Some(v.name.clone());
            put(&mut row, "name", Some(v.name.clone()));
            put(&mut row, "command", Some(command));
            put(&mut row, "location", Some(format!("{}\\{base}", c.name)));
            put(&mut row, "scope", Some(scope.to_string()));
            put(&mut row, "trigger", Some(trigger_of(base)));
            if let Some((enabled, since)) = approved.get(&v.name.to_ascii_lowercase()) {
                put(
                    &mut row,
                    "startup_state",
                    Some(if *enabled { "enabled" } else { "disabled" }),
                );
                put(&mut row, "disabled_on", since.clone());
            }
            row
        })
        .collect()
}

/// What starts an entry of a `Run`-style key.
fn trigger_of(base: &str) -> String {
    let lower = base.to_ascii_lowercase();
    if lower.ends_with("runonce") {
        "next logon (once)".into()
    } else if lower.contains("\\run") {
        "logon".into()
    } else {
        "system event".into()
    }
}

/// Other places that start programs: Winlogon's shell and user init,
/// `AppInit_DLLs`, and Image File Execution Options debuggers (a program
/// "debugged" by another each time it starts). `scope` is `machine` for
/// SOFTWARE and `user` for NTUSER.
pub(super) fn persistence_keys(c: &Ctx, scope: &str) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    let mut add = |c: &Ctx, base: &str, key: &Key, name: &str, command: String, trigger: &str| {
        let mut row = c.row("autorun", base, key);
        row.title = Some(name.to_string());
        put(&mut row, "name", Some(name.to_string()));
        put(&mut row, "command", Some(command));
        put(&mut row, "location", Some(format!("{}\\{base}", c.name)));
        put(&mut row, "scope", Some(scope.to_string()));
        put(&mut row, "trigger", Some(trigger.to_string()));
        rows.push(row);
    };
    for (base, names, trigger) in [
        (
            "Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            &["Shell", "Userinit", "Taskman", "AppSetup"][..],
            "logon",
        ),
        (
            "Microsoft\\Windows NT\\CurrentVersion\\Windows",
            &["AppInit_DLLs"][..],
            "every program that loads user32",
        ),
    ] {
        let Some(key) = c.hive.key(base) else {
            continue;
        };
        for n in names {
            if let Some(v) = c.text(&key, n).filter(|v| !v.trim().is_empty()) {
                add(c, base, &key, n, v, trigger);
            }
        }
    }
    let ifeo = "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    if let Some(root) = c.hive.key(ifeo) {
        for k in c.hive.subkeys(&root) {
            if let Some(dbg) = c.text(&k, "Debugger") {
                add(
                    c,
                    &format!("{ifeo}\\{}", k.name),
                    &k,
                    &k.name,
                    dbg,
                    "program start (debugger)",
                );
            }
        }
    }
    rows
}

pub(super) fn autorun(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    // A user's hive can carry the same kind of keys (Winlogon of the user,
    // a per-user debugger): looked for under `Software\\`.
    rows.extend(persistence_keys_user(c));
    for base in [
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
    ] {
        let mut part = run_key_rows(c, base, "user");
        // `Windows` holds `Load`/`Run` among many settings: only those.
        if base.ends_with("\\Windows") {
            part.retain(|r| {
                r.title.as_deref().is_some_and(|n| {
                    n.eq_ignore_ascii_case("load") || n.eq_ignore_ascii_case("run")
                })
            });
        }
        rows.extend(part);
    }
    rows
}

/// What the user chose to open web links with (`UrlAssociations`).
pub(super) fn default_browser(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for protocol in ["http", "https"] {
        let path = format!(
            "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\{protocol}\\UserChoice"
        );
        let Some(key) = c.hive.key(&path) else {
            continue;
        };
        let Some(prog) = c.text(&key, "ProgId") else {
            continue;
        };
        let mut row = c.row("default_browser", &path, &key);
        row.title = Some(prog.clone());
        put(&mut row, "browser", Some(prog));
        put(&mut row, "protocol", Some(protocol));
        put(&mut row, "scope", Some("user"));
        put(&mut row, "last_changed", key.last_written.clone());
        rows.push(row);
    }
    rows
}

/// The program the user chose for each extension (`FileExts\.ext\UserChoice`).
pub(super) fn file_associations(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{EXPLORER}\\FileExts");
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for ext in c.hive.subkeys(&root) {
        let Some(choice) = c.hive.subkey(&ext, "UserChoice") else {
            continue;
        };
        let Some(prog) = c.text(&choice, "ProgId") else {
            continue;
        };
        let path = format!("{base}\\{}\\UserChoice", ext.name);
        let mut row = c.row("file_associations", &path, &choice);
        row.title = Some(ext.name.clone());
        put(&mut row, "extension", Some(ext.name.clone()));
        put(&mut row, "prog_id", Some(prog));
        put(&mut row, "last_changed", choice.last_written.clone());
        rows.push(row);
    }
    rows
}

/// The volumes and network shares the user's Explorer saw (`MountPoints2`,
/// `MountPoints` on older systems): a volume GUID, or `##server#share` for
/// a share. The key's last write is when it was last mounted for this user.
pub(super) fn mount_points(c: &Ctx, mounted: &super::mounted::Mounted) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for source in ["MountPoints2", "MountPoints"] {
        let base = format!("{EXPLORER}\\{source}");
        let Some(root) = c.hive.key(&base) else {
            continue;
        };
        for mount in c.hive.subkeys(&root) {
            // `CPC` holds the volumes' own bookkeeping, not a mount.
            if mount.name == "CPC" {
                continue;
            }
            let (kind, name) = if mount.name.starts_with("##") {
                ("network share", mount.name.replace('#', "\\"))
            } else if mount.name.starts_with('{') {
                ("volume", mount.name.clone())
            } else {
                ("other", mount.name.clone())
            };
            let path = format!("{base}\\{}", mount.name);
            let mut row = c.row("mount_points", &path, &mount);
            row.title = Some(name.clone());
            // The system's record of the volume: its letter and what it is.
            if kind == "volume" {
                if let Some(v) = mounted.get(&name) {
                    put(&mut row, "drive_letter", v.letter.clone());
                    put(&mut row, "description", Some(v.description.clone()));
                    put(&mut row, "volume_label", v.label.clone());
                    row.title = Some(match &v.letter {
                        Some(l) => format!("{l} {}", v.description),
                        None => v.description.clone(),
                    });
                }
            } else if kind == "network share" {
                put(&mut row, "description", Some("network share"));
            }
            put(&mut row, "volume_kind", Some(kind));
            put(&mut row, "volume_name", Some(name));
            put(
                &mut row,
                "volume_label",
                c.text(&mount, "_LabelFromDesktopINI")
                    .or_else(|| c.text(&mount, "_CommentFromDesktopINI"))
                    .or_else(|| c.text(&mount, "_LabelFromReg")),
            );
            put(&mut row, "mount_key", Some(source));
            put(&mut row, "last_seen", mount.last_written.clone());
            rows.push(row);
        }
    }
    rows
}

/// `persistence_keys`, under `Software\` (a user's hive).
fn persistence_keys_user(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    let base = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    if let Some(key) = c.hive.key(base) {
        for n in ["Shell", "Userinit"] {
            if let Some(v) = c.text(&key, n).filter(|v| !v.trim().is_empty()) {
                let mut row = c.row("autorun", base, &key);
                row.title = Some(n.to_string());
                put(&mut row, "name", Some(n.to_string()));
                put(&mut row, "command", Some(v));
                put(&mut row, "location", Some(format!("{}\\{base}", c.name)));
                put(&mut row, "scope", Some("user".to_string()));
                put(&mut row, "trigger", Some("logon".to_string()));
                rows.push(row);
            }
        }
    }
    rows
}

const FEATURE_USAGE: [(&str, &str); 5] = [
    ("AppLaunch", "app_launch_count"),
    ("AppSwitched", "app_switch_count"),
    ("ShowJumpView", "jump_view_count"),
    ("AppBadgeUpdated", "badge_update_count"),
    ("TrayButtonClicked", "click_count"),
];

/// Application usage of a user: the taskbar counters of `FeatureUsage`
/// (Windows 10 1903+: launches, switches, jump list views, badge updates,
/// tray clicks, per application) and the installed programs of the user.
pub(super) fn application_usage(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{EXPLORER}\\FeatureUsage");
    let mut per_app: std::collections::BTreeMap<String, (NewArtifact, Option<String>)> =
        Default::default();
    for (sub, col) in FEATURE_USAGE {
        let path = format!("{base}\\{sub}");
        let Some(key) = c.hive.key(&path) else {
            continue;
        };
        for v in c.hive.values(&key) {
            let Some(n) = v.as_u64() else { continue };
            let entry = per_app.entry(v.name.clone()).or_insert_with(|| {
                let mut row = c.row("application_usage", &path, &key);
                row.title = Some(v.name.clone());
                put(&mut row, "entry_type", Some("taskbar usage"));
                put(&mut row, "name", Some(v.name.clone()));
                (row, key.last_written.clone())
            });
            put(&mut entry.0, col, Some(n));
            // The newest write among the counters it appears in.
            if key.last_written > entry.1 {
                entry.1 = key.last_written.clone();
            }
        }
    }
    let mut rows: Vec<NewArtifact> = per_app
        .into_values()
        .map(|(mut row, written)| {
            put(&mut row, "key_written", written.clone());
            row.occurred = written;
            row
        })
        .collect();
    rows.extend(super::software::installed_programs(
        c,
        &["Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"],
    ));
    rows
}

/// The paths typed in Explorer's address bar (`TypedPaths`: `url1` is the
/// latest). Only the latest is dated: the key's last write.
pub(super) fn typed_paths(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{EXPLORER}\\TypedPaths");
    let Some(key) = c.hive.key(&base) else {
        return Vec::new();
    };
    let mut entries: Vec<(u64, String)> = c
        .hive
        .values(&key)
        .into_iter()
        .filter_map(|v| {
            let n = v.name.strip_prefix("url")?.parse().ok()?;
            Some((n, v.as_string().filter(|s| !s.is_empty())?))
        })
        .collect();
    entries.sort();
    entries
        .into_iter()
        .enumerate()
        .map(|(i, (_, typed))| {
            let mut row = c.row("mru.typed_paths", &base, &key);
            if i > 0 {
                row.occurred = None;
            }
            row.title = Some(typed.clone());
            put(&mut row, "path", Some(typed));
            put(&mut row, "position", Some(i as u64 + 1));
            row
        })
        .collect()
}

/// The addresses typed in Internet Explorer's address bar (`TypedURLs`: `url1`
/// is the latest). Windows 8 and later date each one in `TypedURLsTime` (a
/// FILETIME under the same value name); earlier systems date none, and the
/// key's last write then dates the latest only.
pub(super) fn typed_urls(c: &Ctx) -> Vec<NewArtifact> {
    let base = "Software\\Microsoft\\Internet Explorer\\TypedURLs";
    let Some(key) = c.hive.key(base) else {
        return Vec::new();
    };
    let times = c
        .hive
        .key("Software\\Microsoft\\Internet Explorer\\TypedURLsTime")
        .map(|k| c.hive.values(&k))
        .unwrap_or_default();
    let mut entries: Vec<(u64, String, String)> = c
        .hive
        .values(&key)
        .into_iter()
        .filter_map(|v| {
            let n = v.name.strip_prefix("url")?.parse().ok()?;
            Some((n, v.name.clone(), v.as_string().filter(|s| !s.is_empty())?))
        })
        .collect();
    entries.sort();
    entries
        .into_iter()
        .enumerate()
        .map(|(i, (_, name, typed))| {
            let mut row = c.row("mru.typed_urls", base, &key);
            let at = times
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(&name))
                .and_then(super::filetime_value);
            if at.is_some() {
                row.occurred = at.clone();
            } else if i > 0 {
                row.occurred = None;
            }
            row.title = Some(typed.clone());
            put(&mut row, "url", Some(typed));
            put(&mut row, "typed_at", at);
            put(&mut row, "position", Some(i as u64 + 1));
            row
        })
        .collect()
}

/// What was typed in Explorer's search box (`WordWheelQuery`, Windows 7 and
/// later), most recent first (`MRUListEx`). Only the latest is dated.
pub(super) fn searches(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{EXPLORER}\\WordWheelQuery");
    let Some(key) = c.hive.key(&base) else {
        return Vec::new();
    };
    let Some(list) = c.hive.value(&key, "MRUListEx") else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (i, chunk) in list.data.chunks_exact(4).enumerate() {
        let n = u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4]));
        if n == 0xFFFF_FFFF {
            break;
        }
        let Some(text) = c
            .hive
            .value(&key, &n.to_string())
            .and_then(|v| recent_name(&v.data))
        else {
            continue;
        };
        let mut row = c.row("mru.searches", &base, &key);
        if i > 0 {
            row.occurred = None;
        }
        row.title = Some(text.clone());
        put(&mut row, "query", Some(text));
        put(&mut row, "position", Some(i as u64 + 1));
        rows.push(row);
    }
    rows
}

/// MUICache: the name and publisher Windows shows for each program a user
/// ran, cached the first time (`<path>.FriendlyAppName`,
/// `<path>.ApplicationCompany`; Windows XP: `<path>` or `@<dll>,-<id>`
/// holding the text). Proof a program ran for this user, even when deleted
/// since; no date but the key's last write, so none is given.
/// `UsrClass.dat` (Windows 7 and later) and `NTUSER.DAT` (XP) keep it.
pub(super) fn muicache(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for base in [
        "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "Software\\Microsoft\\Windows\\ShellNoRoam\\MUICache",
    ] {
        let Some(key) = c.hive.key(base) else {
            continue;
        };
        let mut apps: std::collections::BTreeMap<String, (Option<String>, Option<String>)> =
            Default::default();
        for v in c.hive.values(&key) {
            let Some(text) = v.as_string().filter(|s| !s.is_empty()) else {
                continue;
            };
            let lower = v.name.to_ascii_lowercase();
            if let Some(at) = lower.strip_suffix(".friendlyappname") {
                apps.entry(v.name[..at.len()].to_string()).or_default().0 = Some(text);
            } else if let Some(at) = lower.strip_suffix(".applicationcompany") {
                apps.entry(v.name[..at.len()].to_string()).or_default().1 = Some(text);
            } else if v.name != "LangID" {
                apps.entry(v.name.clone()).or_default().0 = Some(text);
            }
        }
        for (path, (friendly, company)) in apps {
            let mut row = c.row("muicache", base, &key);
            row.occurred = None;
            row.origin_locator = Some(format!("{}\\{base}\\{path}", c.name));
            row.title = Some(path.clone());
            put(&mut row, "path", Some(path));
            put(&mut row, "friendly_name", friendly);
            put(&mut row, "company", company);
            rows.push(row);
        }
    }
    rows
}

/// The network drives a user mapped and kept (`HKCU\Network\<letter>`): the
/// share, the account it was mapped with, the provider, and when the mapping
/// was last written.
pub(super) fn network_shares(c: &Ctx) -> Vec<NewArtifact> {
    let base = "Network";
    let Some(root) = c.hive.key(base) else {
        return Vec::new();
    };
    c.hive
        .subkeys(&root)
        .into_iter()
        .filter_map(|k| {
            let share = c.text(&k, "RemotePath")?;
            let path = format!("{base}\\{}", k.name);
            let mut row = c.row("network_shares", &path, &k);
            row.title = Some(share.clone());
            put(&mut row, "network_name", Some(share));
            put(&mut row, "drive_letter", Some(format!("{}:", k.name)));
            put(&mut row, "account", c.text(&k, "UserName"));
            put(&mut row, "provider", c.text(&k, "ProviderName"));
            put(
                &mut row,
                "connection_type",
                c.number(&k, "ConnectionType").map(|n| match n {
                    1 => "disk".to_string(),
                    2 => "printer".to_string(),
                    other => other.to_string(),
                }),
            );
            put(&mut row, "last_modified", k.last_written.clone());
            Some(row)
        })
        .collect()
}

/// One Remote Desktop server of `rdp`.
struct Server {
    name: String,
    position: Option<u64>,
    username_hint: Option<String>,
    last_connection: Option<String>,
}

impl Server {
    fn named(name: String) -> Self {
        Server {
            name,
            position: None,
            username_hint: None,
            last_connection: None,
        }
    }
}

/// Remote Desktop connections made from this account (`Terminal Server
/// Client`): the servers typed in the client (`Default\MRU0`, the latest) and
/// each server's key (`Servers\<name>`: the user name offered, and its last
/// write is when the connection was last made).
pub(super) fn rdp(c: &Ctx) -> Vec<NewArtifact> {
    let base = "Software\\Microsoft\\Terminal Server Client";
    let Some(root) = c.hive.key(base) else {
        return Vec::new();
    };
    // By lower-case server name.
    let mut servers: std::collections::BTreeMap<String, Server> = Default::default();
    if let Some(list) = c.hive.subkey(&root, "Default") {
        for v in c.hive.values(&list) {
            let Some(n) = v
                .name
                .strip_prefix("MRU")
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            let Some(name) = v.as_string().filter(|s| !s.is_empty()) else {
                continue;
            };
            servers
                .entry(name.to_lowercase())
                .or_insert_with(|| Server::named(name))
                .position = Some(n + 1);
        }
    }
    if let Some(list) = c.hive.subkey(&root, "Servers") {
        for k in c.hive.subkeys(&list) {
            let e = servers
                .entry(k.name.to_lowercase())
                .or_insert_with(|| Server::named(k.name.clone()));
            e.username_hint = c.text(&k, "UsernameHint");
            e.last_connection = k.last_written.clone();
        }
    }
    servers
        .into_values()
        .map(|s| {
            let mut row = c.row("rdp", base, &root);
            row.occurred = s.last_connection.clone();
            row.title = Some(s.name.clone());
            put(&mut row, "server", Some(s.name));
            put(&mut row, "position", s.position);
            put(&mut row, "username_hint", s.username_hint);
            put(&mut row, "last_connection", s.last_connection);
            row
        })
        .collect()
}
