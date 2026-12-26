//! `SOFTWARE`: the Windows version and install date, the networks the
//! machine joined, programs started at boot (`Run` keys), user profiles and
//! the default browser.

use super::{put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

/// A `SYSTEMTIME` (eight 16-bit fields) as naive UTC (the `NetworkList`
/// dates are local time of the machine: marked by the caller's column).
fn systemtime(b: &[u8]) -> Option<String> {
    let f = |i: usize| le16(b, i * 2);
    let (y, mo, d, h, mi, s) = (f(0)?, f(1)?, f(3)?, f(4)?, f(5)?, f(6)?);
    (y > 1600 && (1..=12).contains(&mo) && (1..=31).contains(&d))
        .then(|| format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"))
}

fn unix_date(t: u64) -> Option<String> {
    crate::dates::text_after_1970(t as i64)
}

/// The feature release of a Windows 10 / 11 client build (`CurrentBuild`).
fn release_of(build: u32) -> Option<&'static str> {
    Some(match build {
        10240 => "1507",
        10586 => "1511",
        14393 => "1607",
        15063 => "1703",
        16299 => "1709",
        17134 => "1803",
        17763 => "1809",
        18362 => "1903",
        18363 => "1909",
        19041 => "2004",
        19042 => "20H2",
        19043 => "21H1",
        19044 => "21H2",
        19045 => "22H2",
        22000 => "21H2",
        22621 => "22H2",
        22631 => "23H2",
        26100 => "24H2",
        26200 => "25H2",
        _ => return None,
    })
}

/// `ProductName` still says "Windows 10" on every Windows 11 (build 22000
/// and later): the real name first, the registry's own in parentheses.
fn real_product(product: &str, build: Option<u32>) -> String {
    match (product.strip_prefix("Windows 10"), build) {
        (Some(rest), Some(b)) if b >= 22000 => format!("Windows 11{rest} ({product})"),
        _ => product.to_string(),
    }
}

/// The release a build stands for, the registry's own value (`DisplayVersion`,
/// else `ReleaseId`) in parentheses when it says something else.
fn real_version(registry: Option<String>, build: Option<u32>) -> Option<String> {
    match (build.and_then(release_of), registry) {
        (Some(r), Some(v)) if v != r => Some(format!("{r} ({v})")),
        (Some(r), _) => Some(r.to_string()),
        (None, v) => v,
    }
}

pub(super) fn os_info(c: &Ctx) -> Vec<NewArtifact> {
    let path = "Microsoft\\Windows NT\\CurrentVersion";
    let Some(key) = c.hive.key(path) else {
        return Vec::new();
    };
    let mut row = c.row("os_info", path, &key);
    let build = c
        .text(&key, "CurrentBuild")
        .or_else(|| c.text(&key, "CurrentBuildNumber"));
    let number = build.as_deref().and_then(|b| b.trim().parse::<u32>().ok());
    let product = c
        .text(&key, "ProductName")
        .map(|p| real_product(&p, number));
    row.title = product.clone();
    put(&mut row, "product_name", product);
    put(
        &mut row,
        "version",
        real_version(
            c.text(&key, "DisplayVersion")
                .or_else(|| c.text(&key, "ReleaseId")),
            number,
        ),
    );
    put(
        &mut row,
        "build",
        build.map(|b| match c.number(&key, "UBR") {
            Some(u) => format!("{b}.{u}"),
            None => b,
        }),
    );
    put(&mut row, "edition", c.text(&key, "EditionID"));
    let installed = c
        .hive
        .value(&key, "InstallTime")
        .and_then(|v| v.as_u64())
        .and_then(filetime_utc)
        .or_else(|| c.number(&key, "InstallDate").and_then(unix_date));
    row.occurred = installed.clone().or(row.occurred);
    put(&mut row, "install_date", installed);
    put(
        &mut row,
        "registered_owner",
        c.text(&key, "RegisteredOwner"),
    );
    put(
        &mut row,
        "registered_organization",
        c.text(&key, "RegisteredOrganization"),
    );
    put(&mut row, "product_id", c.text(&key, "ProductId"));
    put(&mut row, "system_root", c.text(&key, "SystemRoot"));
    vec![row]
}

/// Networks the machine connected to (`NetworkList\Profiles`): name, type,
/// when first and last connected (local time).
pub(super) fn network_profiles(c: &Ctx) -> Vec<NewArtifact> {
    let base = "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles";
    let Some(root) = c.hive.key(base) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for p in c.hive.subkeys(&root) {
        let path = format!("{base}\\{}", p.name);
        let mut row = c.row("networking", &path, &p);
        let date = |n: &str| c.hive.value(&p, n).and_then(|v| systemtime(&v.data));
        let name = c.text(&p, "ProfileName");
        let last = date("DateLastConnected");
        row.title = name.clone();
        row.occurred = last.clone().or(row.occurred);
        put(&mut row, "net_type", Some("profile"));
        put(&mut row, "name", name);
        put(&mut row, "description", c.text(&p, "Description"));
        put(&mut row, "first_connected", date("DateCreated"));
        put(&mut row, "last_connected", last);
        put(
            &mut row,
            "connection_type",
            c.number(&p, "NameType").map(|t| match t {
                6 => "wired".to_string(),
                23 => "VPN".to_string(),
                71 => "wireless".to_string(),
                243 => "mobile broadband".to_string(),
                n => n.to_string(),
            }),
        );
        put(
            &mut row,
            "category",
            c.number(&p, "Category").map(|t| match t {
                0 => "public".to_string(),
                1 => "private".to_string(),
                2 => "domain".to_string(),
                n => n.to_string(),
            }),
        );
        rows.push(row);
    }
    rows
}

/// Programs started with Windows or at logon (`Run`, `RunOnce`), for every
/// user, and their 32-bit twins.
pub(super) fn autorun(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for base in [
        "Microsoft\\Windows\\CurrentVersion\\Run",
        "Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
        "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    ] {
        rows.extend(super::ntuser::run_key_rows(c, base, "machine"));
    }
    rows.extend(super::ntuser::persistence_keys(c, "machine"));
    rows
}

/// User profiles (`ProfileList`): SID, folder, when last loaded.
pub(super) fn profiles(c: &Ctx) -> Vec<NewArtifact> {
    let base = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    let Some(root) = c.hive.key(base) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for p in c.hive.subkeys(&root) {
        let Some(folder) = c.text(&p, "ProfileImagePath") else {
            continue;
        };
        let path = format!("{base}\\{}", p.name);
        let mut row = c.row("user_accounts", &path, &p);
        let loaded = match (
            c.number(&p, "LocalProfileLoadTimeHigh"),
            c.number(&p, "LocalProfileLoadTimeLow"),
        ) {
            (Some(h), Some(l)) => filetime_utc((h << 32) | l),
            _ => None,
        };
        let user = folder.rsplit(['\\', '/']).next().unwrap_or("").to_string();
        row.title = Some(user.clone());
        row.occurred = loaded.clone().or(row.occurred);
        put(&mut row, "username", Some(user));
        put(&mut row, "sid", Some(p.name.clone()));
        put(&mut row, "profile_path", Some(folder));
        put(&mut row, "profile_loaded", loaded);
        rows.push(row);
    }
    rows
}

/// The text a user must accept before they can log on (a group policy or set by
/// hand): the caption and the text, from the policy key, else from `Winlogon`
/// (where Windows 2000 and XP kept it). A row only where one of the two is not
/// empty.
pub(super) fn logon_banner(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for base in [
        "Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
    ] {
        let Some(key) = c.hive.key(base) else {
            continue;
        };
        let (caption, text) = (
            c.text(&key, "legalnoticecaption"),
            c.text(&key, "legalnoticetext"),
        );
        if caption.is_none() && text.is_none() {
            continue;
        }
        let mut row = c.row("logon_banner", base, &key);
        row.title = caption.clone().or_else(|| text.clone());
        put(&mut row, "caption", caption);
        put(&mut row, "text", text);
        put(&mut row, "key_modified", key.last_written.clone());
        rows.push(row);
    }
    rows
}

/// The machine's default browser (`Clients\StartMenuInternet`).
pub(super) fn default_browser(c: &Ctx) -> Vec<NewArtifact> {
    let path = "Clients\\StartMenuInternet";
    let Some(key) = c.hive.key(path) else {
        return Vec::new();
    };
    let Some(browser) = c.text(&key, "") else {
        return Vec::new();
    };
    let mut row = c.row("default_browser", path, &key);
    row.title = Some(browser.clone());
    put(&mut row, "browser", Some(browser));
    put(&mut row, "scope", Some("machine"));
    put(&mut row, "last_changed", key.last_written.clone());
    vec![row]
}

/// An `Uninstall` date `20231114` as `2023-11-14`.
fn yyyymmdd(s: &str) -> Option<String> {
    (s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()))
        .then(|| format!("{}-{}-{} 00:00:00", &s[..4], &s[4..6], &s[6..]))
}

/// Installed programs (`Uninstall` keys, 32-bit twin included): name,
/// publisher, version, install date, size, location.
pub(super) fn installed_programs(c: &Ctx, bases: &[&str]) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for base in bases {
        let Some(root) = c.hive.key(base) else {
            continue;
        };
        for k in c.hive.subkeys(&root) {
            let Some(name) = c.text(&k, "DisplayName") else {
                continue;
            };
            let path = format!("{base}\\{}", k.name);
            let mut row = c.row("application_usage", &path, &k);
            row.title = Some(name.clone());
            put(&mut row, "entry_type", Some("installed program"));
            put(&mut row, "name", Some(name));
            put(&mut row, "publisher", c.text(&k, "Publisher"));
            put(&mut row, "version", c.text(&k, "DisplayVersion"));
            put(
                &mut row,
                "install_date",
                c.text(&k, "InstallDate")
                    .and_then(|d| yyyymmdd(&d))
                    .or_else(|| c.text(&k, "InstallDate")),
            );
            put(&mut row, "install_location", c.text(&k, "InstallLocation"));
            // `EstimatedSize` is in KiB.
            put(
                &mut row,
                "size",
                c.number(&k, "EstimatedSize").map(|kb| kb * 1024),
            );
            put(&mut row, "key_written", k.last_written.clone());
            rows.push(row);
        }
    }
    rows
}

pub(super) fn application_usage(c: &Ctx) -> Vec<NewArtifact> {
    installed_programs(
        c,
        &[
            "Microsoft\\Windows\\CurrentVersion\\Uninstall",
            "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ],
    )
}

/// The scheduled tasks' registry side (`Schedule\TaskCache`): each task of
/// the `Tree` points at a `Tasks\{GUID}` key whose `DynamicInfo` records
/// when it was registered, last ran, last succeeded and how it ended --
/// what the XML definitions in `System32\Tasks` don't say.
pub(super) fn task_cache(c: &Ctx) -> Vec<NewArtifact> {
    let base = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache";
    let (Some(tree), Some(tasks)) = (
        c.hive.key(&format!("{base}\\Tree")),
        c.hive.key(&format!("{base}\\Tasks")),
    ) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    // The tree nests folders; a task is a key with an `Id`.
    let mut stack = vec![(tree, String::new(), 0usize)];
    while let Some((key, path, depth)) = stack.pop() {
        if let Some(id) = c.text(&key, "Id") {
            if let Some(task) = c.hive.subkey(&tasks, &id) {
                let mut row = c.row("scheduled_tasks", &format!("{base}\\Tasks\\{id}"), &task);
                row.title = Some(path.clone());
                put(&mut row, "name", Some(path.clone()));
                put(&mut row, "author", c.text(&task, "Author"));
                put(&mut row, "description", c.text(&task, "Description"));
                put(&mut row, "command", None::<String>);
                put(&mut row, "source", Some("registry (TaskCache)"));
                if let Some(d) = c.hive.value(&task, "DynamicInfo").map(|v| v.data) {
                    let ft = |at: usize| le64(&d, at).filter(|&t| t != 0).and_then(filetime_utc);
                    put(&mut row, "registered", ft(4));
                    put(&mut row, "last_run", ft(12));
                    put(&mut row, "last_success", ft(28));
                    put(
                        &mut row,
                        "last_result",
                        le32(&d, 24).map(|e| format!("{e:#010x}")),
                    );
                    row.occurred = ft(12).or(ft(4)).or(row.occurred);
                }
                rows.push(row);
            }
        }
        if depth < 32 {
            for k in c.hive.subkeys(&key) {
                let p = if path.is_empty() {
                    format!("\\{}", k.name)
                } else {
                    format!("{path}\\{}", k.name)
                };
                stack.push((k, p, depth + 1));
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_11_is_named_from_its_build() {
        assert_eq!(
            real_product("Windows 10 Pro", Some(22631)),
            "Windows 11 Pro (Windows 10 Pro)"
        );
        assert_eq!(
            real_product("Windows 10 Pro", Some(19045)),
            "Windows 10 Pro"
        );
        assert_eq!(real_product("Windows 7 Home", None), "Windows 7 Home");
    }

    #[test]
    fn release_comes_from_the_build_keeping_the_registry_value() {
        assert_eq!(
            real_version(Some("23H2".into()), Some(22631)).as_deref(),
            Some("23H2")
        );
        assert_eq!(
            real_version(Some("2009".into()), Some(19042)).as_deref(),
            Some("20H2 (2009)")
        );
        assert_eq!(
            real_version(Some("6.1".into()), Some(7601)).as_deref(),
            Some("6.1")
        );
        assert_eq!(real_version(None, Some(22000)).as_deref(), Some("21H2"));
    }
}
