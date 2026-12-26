//! The Linux catalogue: what a Linux system and its users leave in files
//! (accounts, packages, network connections, logins, logs, shell history,
//! recent files, the trash). A file is told by its place in the system
//! (`/etc/passwd`, `/var/log/auth.log`, `/home/<user>/.bash_history`), so
//! another platform's rules never take its name -- the Linux rules run before
//! macOS's, whose shell history has the same file names.
//!
//! Formats are those of Debian and Ubuntu (dpkg, apt, rsyslog, NetworkManager,
//! GNOME); the rest of the files here (passwd, shadow, utmp, cron, the
//! freedesktop trash and recent-files specifications) are common to every
//! distribution.

use std::collections::{BTreeMap, HashMap};

use super::{put, put_number, row, whole_file, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::dates;
use crate::sqlite::rows::{int, table_rows_up_to, text};
use crate::util::{percent_decode, unix_seconds_text as seconds};
use crate::viewer::xml;

/// Bytes of a text file read at most (logs, package database).
const MAX_TEXT: u64 = 512 << 20;
/// Rows a file gives at most (a log of a busy server).
const MAX_ROWS: usize = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    System,
    Accounts,
    Packages,
    PackageLog,
    Network,
    Cron,
    Logins,
    Auth,
    Usb,
    Journal,
    ShellHistory,
    RecentFiles,
    Trash,
    Thumbnails,
    Torrents,
    FileActivity,
    Cleaners,
    NetworkHistory,
    Startup,
    Ssh,
    Crypttab,
    Docker,
    DockerImages,
    DockerLogs,
    Snap,
}

impl Kind {
    /// Every artefact of the catalogue.
    #[cfg(test)]
    pub fn kinds_all() -> &'static [&'static str] {
        &[
            "linux.system",
            "linux.accounts",
            "linux.packages",
            "linux.package_log",
            "linux.network",
            "linux.cron",
            "linux.logins",
            "linux.auth",
            "linux.usb",
            "linux.shell_history",
            "linux.recent_files",
            "linux.trash",
            "linux.thumbnails",
            "linux.torrents",
            "linux.file_activity",
            "linux.cleaners",
            "linux.network_history",
            "linux.startup",
            "linux.ssh",
            "linux.docker",
            "linux.docker_images",
            "linux.docker_logs",
        ]
    }

    /// The artefacts the file feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Kind::System => &["linux.system"],
            Kind::Accounts => &["linux.accounts"],
            Kind::Packages => &["linux.packages"],
            Kind::PackageLog => &["linux.package_log"],
            Kind::Network => &["linux.network"],
            Kind::Cron => &["linux.cron"],
            Kind::Logins => &["linux.logins"],
            Kind::Auth => &["linux.auth"],
            Kind::Usb => &["linux.usb"],
            Kind::Journal => &["linux.auth", "linux.usb"],
            Kind::ShellHistory => &["linux.shell_history"],
            Kind::RecentFiles => &["linux.recent_files"],
            Kind::Trash => &["linux.trash"],
            Kind::Thumbnails => &["linux.thumbnails"],
            Kind::Torrents => &["linux.torrents"],
            Kind::FileActivity => &["linux.file_activity"],
            Kind::Cleaners => &["linux.cleaners"],
            Kind::NetworkHistory => &["linux.network_history"],
            Kind::Startup => &["linux.startup"],
            Kind::Ssh => &["linux.ssh"],
            Kind::Crypttab => &["linux.crypttab"],
            Kind::Docker => &["linux.docker"],
            Kind::DockerImages => &["linux.docker_images"],
            Kind::DockerLogs => &["linux.docker_logs"],
            Kind::Snap => &["linux.packages", "linux.package_log"],
        }
    }
}

/// Which Linux file `path` is, if any (the content is checked by the reader).
pub fn identify(path: &str) -> Option<Kind> {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    let ends = |tail: &str| lower.ends_with(tail);
    let has = |part: &str| lower.contains(part);
    // A file of a user's home: `/home/<user>/` or `/root/`.
    let in_home = has("/home/") || lower.starts_with("/root/") || has("/root/.");
    Some(match name {
        "os-release" | "lsb-release" | "hostname" | "machine-id" | "timezone"
            if ends(&format!("/etc/{name}"))
                || (name == "os-release" && ends("/usr/lib/os-release"))
                || (name == "machine-id" && ends("/var/lib/dbus/machine-id")) =>
        {
            Kind::System
        }
        "passwd" if ends("/etc/passwd") => Kind::Accounts,
        "status" if ends("/var/lib/dpkg/status") => Kind::Packages,
        // Arch's pacman (one `desc` per package) and Alpine's apk (one database).
        "desc" if has("/var/lib/pacman/local/") => Kind::Packages,
        "installed" if ends("/lib/apk/db/installed") => Kind::Packages,
        n if n.starts_with("pacman.log") && has("/var/log/") => Kind::PackageLog,
        // The rpm database: a Berkeley DB (`Packages`) or SQLite file.
        "packages" if ends("/var/lib/rpm/packages") || ends("/usr/lib/sysimage/rpm/packages") => {
            Kind::Packages
        }
        "rpmdb.sqlite"
            if ends("/var/lib/rpm/rpmdb.sqlite") || ends("/usr/lib/sysimage/rpm/rpmdb.sqlite") =>
        {
            Kind::Packages
        }
        "crontab" if ends("/etc/crontab") => Kind::Cron,
        "crypttab" if ends("/etc/crypttab") => Kind::Crypttab,
        "lastlog" if ends("/var/log/lastlog") => Kind::Logins,
        ".bash_history" | ".zsh_history" | ".sh_history" | "fish_history" if in_home => {
            Kind::ShellHistory
        }
        n if n.starts_with("dpkg.log") && has("/var/log/") => Kind::PackageLog,
        n if (n.starts_with("dnf.rpm.log") || n.starts_with("yum.log")) && has("/var/log/") => {
            Kind::PackageLog
        }
        "history.sqlite" if ends("/var/lib/dnf/history.sqlite") => Kind::PackageLog,
        n if n.starts_with("history.log") && has("/var/log/apt/") => Kind::PackageLog,
        n if (n.starts_with("wtmp") || n.starts_with("btmp")) && has("/var/log/") => Kind::Logins,
        n if (n.starts_with("auth.log") || n.starts_with("secure")) && has("/var/log/") => {
            Kind::Auth
        }
        n if n.starts_with("kern.log") && has("/var/log/") => Kind::Usb,
        n if (n.ends_with(".journal") || n.ends_with(".journal~")) && has("/log/journal/") => {
            Kind::Journal
        }
        n if n.starts_with("recently-used.xbel") && in_home => Kind::RecentFiles,
        // KDE's `RecentDocuments/<file>.desktop`.
        n if n.ends_with(".desktop") && has("/recentdocuments/") => Kind::RecentFiles,
        // The freedesktop thumbnail cache: `~/.cache/thumbnails/<normal|large|fail>/<md5>.png`.
        n if n.ends_with(".png")
            && (has("/.cache/thumbnails/") || has("/.thumbnails/"))
            && in_home =>
        {
            Kind::Thumbnails
        }
        n if (n.ends_with(".resume") && has("/resume/")
            || n.ends_with(".torrent") && has("/torrents/"))
            && has("/transmission") =>
        {
            Kind::Torrents
        }
        "activity.sqlite" if has("/zeitgeist/") => Kind::FileActivity,
        "database" if has("/kactivitymanagerd/resources/") => Kind::FileActivity,
        // The user's `~/.ssh` (known hosts, authorized and private keys) and the
        // system's known hosts.
        _ if (in_home && has("/.ssh/")) || ends("/etc/ssh/ssh_known_hosts") => Kind::Ssh,
        "bleachbit.ini" if has("/bleachbit/") => Kind::Cleaners,
        // NetworkManager's memory of its connections and the DHCP leases it kept.
        n if (n.starts_with("timestamps")
            || n.starts_with("seen-bssids")
            || (n.starts_with("dhclient")
                && (n.ends_with(".lease") || n.ends_with(".leases"))))
            && has("/var/lib/networkmanager/") =>
        {
            Kind::NetworkHistory
        }
        n if n.ends_with(".leases") && (has("/var/lib/dhcp/") || has("/var/lib/dhclient/")) => {
            Kind::NetworkHistory
        }
        // What starts by itself: autostart entries, units of the administrator or the
        // user, `rc.local`.
        n if n.ends_with(".desktop") && has("/autostart/") => Kind::Startup,
        n if (n.ends_with(".service") || n.ends_with(".timer"))
            && (has("/etc/systemd/system/") || has("/.config/systemd/user/")) =>
        {
            Kind::Startup
        }
        // The links `systemctl enable` makes: `multi-user.target.wants/foo.service`
        // -> the unit (their date is when it was enabled).
        _ if (has("/etc/systemd/system/") || has("/.config/systemd/user/"))
            && (has(".target.wants/") || has(".target.requires/") || has(".timer.wants/")) =>
        {
            Kind::Startup
        }
        "rc.local" if ends("/etc/rc.local") => Kind::Startup,
        // Docker: a container's configuration, an image's.
        "config.v2.json" if has("/containers/") && has("docker") => Kind::Docker,
        "state.json" if ends("/var/lib/snapd/state.json") => Kind::Snap,
        n if (n.ends_with("-json.log") || n.contains("-json.log.")) && has("/containers/") => {
            Kind::DockerLogs
        }
        _ if has("/imagedb/content/sha256/") && !name.contains('.') => Kind::DockerImages,
        n if n.ends_with(".trashinfo")
            && (has("/trash/info/") || (has("/.trash-") && has("/info/"))) =>
        {
            Kind::Trash
        }
        _ if has("/etc/networkmanager/system-connections/")
            && !name.is_empty()
            && !name.starts_with('.') =>
        {
            Kind::Network
        }
        // wpa_supplicant's networks (also Raspberry Pi's `/boot/wpa_supplicant.conf`)
        // and iwd's (`/var/lib/iwd/<ssid>.psk`).
        n if n.ends_with(".conf")
            && (has("/etc/wpa_supplicant/")
                || ends("/etc/wpa_supplicant.conf")
                || ends("/boot/wpa_supplicant.conf")
                || ends("/boot/firmware/wpa_supplicant.conf")) =>
        {
            Kind::Network
        }
        n if (n.ends_with(".psk") || n.ends_with(".open") || n.ends_with(".8021x"))
            && has("/var/lib/iwd/") =>
        {
            Kind::Network
        }
        _ if (has("/etc/cron.d/") && !name.starts_with('.'))
            || has("/var/spool/cron/crontabs/")
            || (has("/var/spool/cron/") && !has("/atjobs/") && !has("/atspool/")) =>
        {
            Kind::Cron
        }
        _ => return None,
    })
}

/// The user a file belongs to: the home folder it is in, `root` for `/root/`,
/// and the crontab's owner.
pub fn user_of(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    if let Some(rest) = norm.split("/home/").nth(1) {
        return rest
            .split('/')
            .next()
            .filter(|u| !u.is_empty())
            .map(String::from);
    }
    if norm.starts_with("/root/") || norm.contains("/root/.") {
        return Some("root".into());
    }
    None
}

/// The rows of one file, all at once.
#[cfg(test)]
pub fn read(kind: Kind, input: &Input) -> Result<Vec<NewArtifact>, String> {
    read_parts(kind, input, &kind.kinds().iter().copied().collect())
}

/// The rows of one file whose kind is in `wanted`: a journal feeds `linux.auth`
/// and `linux.usb`, a snap `linux.packages` and `linux.package_log`, and the
/// ones not asked for are dropped before the cap on rows.
pub fn read_parts(
    kind: Kind,
    input: &Input,
    wanted: &std::collections::HashSet<&str>,
) -> Result<Vec<NewArtifact>, String> {
    let mut rows = match kind {
        Kind::System => system(input),
        Kind::Accounts => accounts(input),
        Kind::Packages => packages(input),
        Kind::PackageLog => package_log(input),
        Kind::Network => network(input),
        Kind::Cron => cron(input),
        Kind::Crypttab => crypttab(input),
        Kind::Logins => logins(input),
        Kind::Auth => auth(input),
        Kind::Usb => usb(input),
        Kind::Journal => journal_rows(input),
        Kind::ShellHistory => shell_history(input),
        Kind::RecentFiles => recent_files(input),
        Kind::Thumbnails => thumbnails(input),
        Kind::Trash => trash(input),
        Kind::Torrents => torrents(input),
        Kind::FileActivity => file_activity(input),
        Kind::Cleaners => cleaners(input),
        Kind::NetworkHistory => network_history(input),
        Kind::Startup => startup(input),
        Kind::Docker => docker::container(input),
        Kind::DockerImages => docker::image(input),
        Kind::DockerLogs => docker::logs(input),
        Kind::Snap => snap::read(input),
        Kind::Ssh => super::ssh::read(input).map(|mut rows| {
            for r in &mut rows {
                r.kind = "linux.ssh".into();
            }
            rows
        })?,
    };
    rows.retain(|r| wanted.contains(r.kind.as_str()));
    rows.truncate(MAX_ROWS);
    Ok(rows)
}

/// The file as text (a gzip rotated log is read through), lossily.
fn text_of(input: &Input) -> Option<String> {
    let bytes = whole_file(input, MAX_TEXT)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn file_name<'a>(input: &Input<'a>) -> &'a str {
    input.path.rsplit(['/', '\\']).next().unwrap_or("")
}

fn yes(b: bool) -> Option<String> {
    b.then(|| "yes".into())
}

/// `key=value` lines (os-release, lsb-release, NetworkManager's keyfiles),
/// quotes taken off a value.
fn key_values(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with('[') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(v);
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

// --- system ---------------------------------------------------------------------

/// `/etc/os-release`, `lsb-release`, `hostname`, `machine-id`, `timezone`: one
/// row per fact.
fn system(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let name = file_name(input).to_string();
    let facts: Vec<(String, String)> = match name.as_str() {
        "os-release" => key_values(&text)
            .into_iter()
            .filter(|(k, _)| {
                matches!(
                    k.as_str(),
                    "PRETTY_NAME" | "VERSION" | "ID" | "ID_LIKE" | "VERSION_CODENAME"
                )
            })
            .collect(),
        "lsb-release" => key_values(&text),
        _ => {
            let value = text.trim().to_string();
            if value.is_empty() {
                Vec::new()
            } else {
                vec![(name.clone(), value)]
            }
        }
    };
    facts
        .into_iter()
        .map(|(k, v)| {
            let mut a = row("linux.system");
            a.title = Some(k.clone());
            put(&mut a, "item", Some(k));
            put(&mut a, "value", Some(v));
            put(&mut a, "file", Some(input.path.to_string()));
            a
        })
        .collect()
}

// --- accounts --------------------------------------------------------------------

/// A day count since 1970 as a date.
fn day(days: &str) -> Option<String> {
    let d: i64 = days.parse().ok()?;
    if d <= 0 {
        return None;
    }
    seconds(d.checked_mul(86_400)?)
}

/// What the hash field of `/etc/shadow` says of the password.
fn password_state(hash: &str) -> (&'static str, Option<&'static str>) {
    let (locked, h) = match hash.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, hash),
    };
    if h.is_empty() {
        return (
            if locked {
                "locked, no password"
            } else {
                "no password"
            },
            None,
        );
    }
    if h.starts_with('*') {
        return ("login disabled", None);
    }
    let algorithm = match h.split('$').nth(1) {
        Some("1") => "MD5",
        Some("2a" | "2b" | "2y") => "bcrypt",
        Some("5") => "SHA-256",
        Some("6") => "SHA-512",
        Some("y") => "yescrypt",
        Some("7") => "scrypt",
        Some("md5") => "Sun MD5",
        _ => "unknown",
    };
    (if locked { "locked" } else { "set" }, Some(algorithm))
}

/// `/etc/passwd`, with the `shadow` and `group` files beside it.
fn accounts(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let side = |name: &str| {
        (input.sibling)(name).and_then(|s| {
            let len = s.len().min(MAX_TEXT);
            s.read_range(0..len)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        })
    };
    // user -> (hash, last change, expiry)
    let mut shadow: HashMap<String, Vec<String>> = HashMap::new();
    for l in side("shadow").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 8 {
            shadow.insert(f[0].to_string(), f.iter().map(|s| s.to_string()).collect());
        }
    }
    // group name by gid, and the members of each
    let mut group_names: HashMap<String, String> = HashMap::new();
    let mut member_of: HashMap<String, Vec<String>> = HashMap::new();
    for l in side("group").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 {
            group_names.insert(f[2].to_string(), f[0].to_string());
            for m in f[3].split(',').filter(|m| !m.is_empty()) {
                member_of
                    .entry(m.to_string())
                    .or_default()
                    .push(f[0].to_string());
            }
        }
    }
    let mut rows = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 || f[0].is_empty() || l.starts_with('#') {
            continue;
        }
        let mut a = row("linux.accounts");
        a.title = Some(f[0].to_string());
        put(&mut a, "username", Some(f[0].to_string()));
        put_number(&mut a, "uid", f[2].parse().ok());
        put_number(&mut a, "gid", f[3].parse().ok());
        // GECOS: the full name is its first comma-separated part.
        put(
            &mut a,
            "full_name",
            f[4].split(',').next().map(String::from),
        );
        put(&mut a, "home", Some(f[5].to_string()));
        put(&mut a, "shell", Some(f[6].to_string()));
        let mut groups = member_of.get(f[0]).cloned().unwrap_or_default();
        if let Some(primary) = group_names.get(f[3]) {
            if !groups.contains(primary) {
                groups.insert(0, primary.clone());
            }
        }
        put(&mut a, "groups", Some(groups.join(", ")));
        if let Some(s) = shadow.get(f[0]) {
            let (state, algorithm) = password_state(&s[1]);
            put(&mut a, "password_state", Some(state.to_string()));
            put(&mut a, "password_algorithm", algorithm.map(String::from));
            put(&mut a, "password_changed", day(&s[2]));
            a.occurred = day(&s[2]);
            put(&mut a, "account_expires", day(&s[7]));
            // The hash itself: it is evidence, and what an offline attack needs.
            put(
                &mut a,
                "password_hash",
                (s[1].starts_with('$') || s[1].starts_with("!$"))
                    .then(|| s[1].trim_start_matches('!').to_string()),
            );
        }
        rows.push(a);
    }
    rows
}

// --- packages --------------------------------------------------------------------

/// `/var/lib/dpkg/status`: one paragraph per package known to dpkg, installed
/// or not (a package removed keeps its configuration: `config-files`).
fn packages(input: &Input) -> Vec<NewArtifact> {
    let path = input.path.to_lowercase();
    if path.contains("/var/lib/pacman/local/") {
        return rpm::pacman_package(input);
    }
    if path.ends_with("/lib/apk/db/installed") {
        return rpm::apk_installed(input);
    }
    if path.ends_with("/rpmdb.sqlite") {
        return rpm::read_sqlite(input);
    }
    if path.ends_with("/rpm/packages") {
        return rpm::read_bdb(input);
    }
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for paragraph in text.split("\n\n") {
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        for l in paragraph.lines() {
            // A continuation line (the long description) starts with a blank.
            if l.starts_with([' ', '\t']) {
                continue;
            }
            if let Some((k, v)) = l.split_once(':') {
                fields.entry(k).or_insert(v.trim());
            }
        }
        let Some(name) = fields.get("Package") else {
            continue;
        };
        let mut a = row("linux.packages");
        a.title = Some((*name).to_string());
        put(&mut a, "package", Some((*name).to_string()));
        put(
            &mut a,
            "package_version",
            fields.get("Version").map(|s| s.to_string()),
        );
        put(
            &mut a,
            "architecture",
            fields.get("Architecture").map(|s| s.to_string()),
        );
        // `install ok installed`: the last word is the state.
        put(
            &mut a,
            "status",
            fields
                .get("Status")
                .and_then(|s| s.split_whitespace().last())
                .map(String::from),
        );
        put_number(
            &mut a,
            "installed_size_kb",
            fields.get("Installed-Size").and_then(|s| s.parse().ok()),
        );
        put(
            &mut a,
            "maintainer",
            fields.get("Maintainer").map(|s| s.to_string()),
        );
        put(
            &mut a,
            "section",
            fields.get("Section").map(|s| s.to_string()),
        );
        put(
            &mut a,
            "description",
            fields.get("Description").map(|s| s.to_string()),
        );
        rows.push(a);
    }
    rows
}

/// A logged date: the writer's wall clock, and the instant in UTC when the text
/// says its offset. `2026-07-14T10:00:00+02:00`: both (10:00 local, 08:00
/// UTC); `…Z` or `+00:00`: UTC only (the machine's own zone is not said); no
/// offset: local only.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Stamp {
    pub(crate) local: Option<String>,
    pub(crate) utc: Option<String>,
}

impl Stamp {
    /// What a row sorts by: its local time, else its UTC one.
    pub(crate) fn either(&self) -> Option<String> {
        self.local.clone().or_else(|| self.utc.clone())
    }
}

/// [`Stamp`] of `YYYY-MM-DD[ T]HH:MM:SS[.fraction][Z|±HH:MM|±HHMM]`.
pub(crate) fn stamp(s: &str) -> Option<Stamp> {
    if let Some((at, ahead)) = dates::read(s).and_then(|r| Some((r.at.ts, r.ahead?))) {
        return Some(Stamp {
            local: (ahead != 0).then(|| dates::text(at + ahead)).flatten(),
            utc: dates::text(at),
        });
    }
    Some(Stamp {
        local: Some(local_time(s)?),
        utc: None,
    })
}

/// A local date and time from `YYYY-MM-DD HH:MM:SS` or the ISO form (whatever
/// follows the seconds -- a fraction, `Z`, an offset of either sign -- dropped).
fn local_time(s: &str) -> Option<String> {
    let s = s.trim().replace('T', " ");
    let s = s.get(..19)?;
    dates::secs_of(s).and_then(dates::text)
}

/// `dpkg.log` (one line per action: `2021-03-04 10:11:12 install foo:amd64
/// <none> 1.0`) and apt's `history.log` (one block per command).
fn package_log(input: &Input) -> Vec<NewArtifact> {
    if input.path.to_lowercase().ends_with("/dnf/history.sqlite") {
        return rpm::dnf_history(input);
    }
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    if file_name(input).starts_with("dnf.rpm.log") {
        return rpm::dnf_rpm_log(&text);
    }
    if file_name(input).starts_with("pacman.log") {
        return rpm::pacman_log(&text);
    }
    if file_name(input).starts_with("yum.log") {
        return rpm::yum_log(&text, input);
    }
    let mut rows = Vec::new();
    if file_name(input).starts_with("history.log") {
        // Blocks separated by a blank line: Start-Date, Commandline,
        // Requested-By, Install/Upgrade/Remove/Purge, End-Date.
        for block in text.split("\n\n") {
            let mut start = None;
            let mut a = row("linux.package_log");
            let mut lists = Vec::new();
            let mut actions = Vec::new();
            for l in block.lines() {
                let Some((k, v)) = l.split_once(": ") else {
                    continue;
                };
                match k {
                    "Start-Date" => {
                        start = local_time(&v.split_whitespace().collect::<Vec<_>>().join(" "))
                    }
                    "Commandline" => put(&mut a, "command", Some(v.to_string())),
                    "Requested-By" => put(&mut a, "requested_by", Some(v.to_string())),
                    "Install" | "Upgrade" | "Remove" | "Purge" | "Downgrade" | "Reinstall" => {
                        actions.push(k.to_lowercase());
                        lists.push(format!("{k}: {v}"));
                    }
                    _ => {}
                }
            }
            let Some(start) = start else {
                continue;
            };
            a.occurred = Some(start.clone());
            a.title = a
                .data
                .get("command")
                .and_then(|c| c.as_str())
                .map(String::from);
            put(&mut a, "time_local", Some(start));
            put(&mut a, "action", Some(actions.join(", ")));
            put(&mut a, "packages", Some(lists.join("\n")));
            put(&mut a, "log", Some("apt".into()));
            rows.push(a);
        }
        return rows;
    }
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        // date time action package old new
        if f.len() < 5 || !matches!(f[2], "install" | "upgrade" | "remove" | "purge") {
            continue;
        }
        let Some(when) = local_time(&format!("{} {}", f[0], f[1])) else {
            continue;
        };
        let none = |s: &str| (s != "<none>").then(|| s.to_string());
        let mut a = row("linux.package_log");
        a.occurred = Some(when.clone());
        a.title = Some(format!("{} {}", f[2], f[3]));
        put(&mut a, "time_local", Some(when));
        put(&mut a, "action", Some(f[2].to_string()));
        put(&mut a, "package", Some(f[3].to_string()));
        put(&mut a, "old_version", none(f[4]));
        put(&mut a, "package_version", f.get(5).and_then(|v| none(v)));
        put(&mut a, "log", Some("dpkg".into()));
        rows.push(a);
    }
    rows
}

// --- network ---------------------------------------------------------------------

/// A NetworkManager connection (`/etc/NetworkManager/system-connections/*`):
/// the Wi-Fi networks the machine joined, with the pass phrase it keeps in the
/// clear.
fn network(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let name = file_name(input);
    if [".psk", ".open", ".8021x"]
        .iter()
        .any(|e| name.ends_with(e))
        && input.path.to_lowercase().contains("/var/lib/iwd/")
    {
        return iwd_network(input, &text);
    }
    if name.ends_with(".conf") && (text.contains("network={") || text.contains("network = {")) {
        return wpa_networks(input, &text);
    }
    // Sections: [connection], [wifi], [wifi-security], [ipv4]...
    let mut section = String::new();
    let mut values: HashMap<(String, String), String> = HashMap::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_string();
        } else if let Some((k, v)) = l.split_once('=') {
            values.insert(
                (section.clone(), k.trim().to_string()),
                v.trim().to_string(),
            );
        }
    }
    let get = |s: &str, k: &str| values.get(&(s.to_string(), k.to_string())).cloned();
    let Some(id) = get("connection", "id") else {
        return Vec::new();
    };
    let kind = get("connection", "type");
    // A Wi-Fi network is `802-11-wireless` in the file, `wifi` in newer ones.
    let wifi = |k: &str| get("wifi", k).or_else(|| get("802-11-wireless", k));
    let secure = |k: &str| get("wifi-security", k).or_else(|| get("802-11-wireless-security", k));
    let mut a = row("linux.network");
    let last = get("connection", "timestamp")
        .and_then(|t| t.parse::<i64>().ok())
        .and_then(seconds);
    a.occurred = last.clone();
    a.title = Some(id.clone());
    put(&mut a, "connection", Some(id));
    put(&mut a, "type", kind);
    put(&mut a, "ssid", wifi("ssid"));
    put(&mut a, "security", secure("key-mgmt"));
    put(
        &mut a,
        "password",
        secure("psk").or_else(|| secure("wep-key0")),
    );
    put(&mut a, "last_activation", last);
    put(&mut a, "mac_address", wifi("mac-address"));
    put(&mut a, "uuid", get("connection", "uuid"));
    put(
        &mut a,
        "autoconnect",
        get("connection", "autoconnect").or_else(|| Some("yes".into())),
    );
    put(&mut a, "interface", get("connection", "interface-name"));
    put(&mut a, "ip_method", get("ipv4", "method"));
    vec![a]
}

/// wpa_supplicant's text: `"quoted"` is a string, bare hex is bytes.
fn wpa_text(v: &str) -> String {
    let v = v.trim();
    if let Some(q) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        return q.to_string();
    }
    if v.len().is_multiple_of(2) && !v.is_empty() && v.bytes().all(|c| c.is_ascii_hexdigit()) {
        let bytes: Vec<u8> = (0..v.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok())
            .collect();
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    v.to_string()
}

/// `wpa_supplicant.conf`: one `network={ ... }` block per network, the pass phrase
/// in the clear when it is quoted (`psk="..."`; a bare 64-digit `psk` is the key
/// derived from it, kept apart), 802.1X's `identity` and `password`.
fn wpa_networks(input: &Input, text: &str) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    let mut block: Option<Vec<(String, String)>> = None;
    for l in text.lines() {
        let l = l.trim();
        // `wpa_passphrase` writes the pass phrase as a comment (`#psk="..."`) above
        // the derived key: the clear text is there, in a comment.
        if let (Some(b), true) = (block.as_mut(), l.starts_with("#psk=")) {
            b.push(("#psk".to_string(), l[5..].trim().to_string()));
            continue;
        }
        if l.starts_with('#') {
            continue;
        }
        if block.is_none() {
            if l.replace(' ', "").starts_with("network={") {
                block = Some(Vec::new());
            }
            continue;
        }
        if l == "}" {
            let fields = block.take().unwrap_or_default();
            let get = |k: &str| {
                fields
                    .iter()
                    .find(|(key, _)| key == k)
                    .map(|(_, v)| v.as_str())
            };
            let quoted = |k: &str| {
                get(k)
                    .filter(|v| v.starts_with('"'))
                    .map(|v| v.trim_matches('"').to_string())
            };
            let ssid = get("ssid").map(wpa_text);
            let mut a = row("linux.network");
            a.occurred = modified_of(input);
            let connection = get("id_str").map(wpa_text).or_else(|| ssid.clone());
            a.title = connection.clone();
            put(&mut a, "connection", connection);
            put(&mut a, "type", Some("wifi (wpa_supplicant)".into()));
            put(&mut a, "ssid", ssid);
            put(
                &mut a,
                "security",
                Some(get("key_mgmt").unwrap_or("WPA-PSK WPA-EAP").to_string()),
            );
            put(
                &mut a,
                "password",
                quoted("psk")
                    .or_else(|| quoted("#psk"))
                    .or_else(|| quoted("wep_key0"))
                    .or_else(|| quoted("password")),
            );
            put(
                &mut a,
                "derived_key",
                get("psk")
                    .filter(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
                    .map(str::to_string),
            );
            put(&mut a, "identity", quoted("identity"));
            put(&mut a, "bssid", get("bssid").map(str::to_string));
            put(
                &mut a,
                "autoconnect",
                Some(
                    if get("disabled") == Some("1") {
                        "no"
                    } else {
                        "yes"
                    }
                    .into(),
                ),
            );
            put(&mut a, "file", Some(input.path.to_string()));
            rows.push(a);
            continue;
        }
        if let (Some(b), Some((k, v))) = (block.as_mut(), l.split_once('=')) {
            b.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    rows
}

/// iwd's `/var/lib/iwd/<ssid>.psk|.open|.8021x` (an SSID that is not plain text
/// is `=` and its hex): `[Security] Passphrase` in the clear, `PreSharedKey` the
/// derived key, `EAP-Identity`. The file's last write is the last time iwd saved it.
fn iwd_network(input: &Input, text: &str) -> Vec<NewArtifact> {
    let name = file_name(input);
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let ssid = match stem.strip_prefix('=') {
        Some(hex) => wpa_text(hex),
        None => stem.to_string(),
    };
    let mut section = String::new();
    let mut values: HashMap<(String, String), String> = HashMap::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_string();
        } else if let Some((k, v)) = l.split_once('=') {
            values.insert(
                (section.clone(), k.trim().to_string()),
                v.trim().to_string(),
            );
        }
    }
    let get = |s: &str, k: &str| values.get(&(s.to_string(), k.to_string())).cloned();
    let mut a = row("linux.network");
    a.occurred = modified_of(input);
    a.title = Some(ssid.clone());
    put(&mut a, "connection", Some(ssid.clone()));
    put(&mut a, "type", Some("wifi (iwd)".into()));
    put(&mut a, "ssid", Some(ssid));
    put(&mut a, "security", Some(ext.to_string()));
    put(
        &mut a,
        "password",
        get("Security", "Passphrase").or_else(|| get("Security", "EAP-Password")),
    );
    put(&mut a, "derived_key", get("Security", "PreSharedKey"));
    put(&mut a, "identity", get("Security", "EAP-Identity"));
    put(
        &mut a,
        "autoconnect",
        Some(
            if get("Settings", "AutoConnect").is_some_and(|v| v == "false") {
                "no"
            } else {
                "yes"
            }
            .into(),
        ),
    );
    put(&mut a, "file", Some(input.path.to_string()));
    vec![a]
}

// --- scheduled commands ------------------------------------------------------------

/// A crontab: `/etc/crontab` and `/etc/cron.d/*` carry the user in the sixth
/// field, a user's own (`/var/spool/cron/crontabs/<user>`) does not.
/// A key file larger than this is not kept (cryptsetup's own default limit is 8 MiB;
/// real ones are a few KiB).
const MAX_KEYFILE: u64 = 1 << 20;

/// `/etc/crypttab`: the encrypted volumes the system opens at start-up, a line each --
/// the name it maps, the device (`UUID=...`, a path), the key file (`none` or `-`: a
/// pass phrase asked) and the options. A key file found on the same volume is kept
/// with the row (`keyfile_content`, hex): the treatment adds it to the case's secrets,
/// which then open the volume (`crypto::luks::unlock_key`).
fn crypttab(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = l.split_whitespace().collect();
        if words.len() < 2 {
            continue;
        }
        let keyfile = words
            .get(2)
            .filter(|k| !matches!(**k, "none" | "-" | ""))
            .map(|k| k.to_string());
        let mut a = row("linux.crypttab");
        a.title = Some(words[0].to_string());
        put(&mut a, "mapped_name", Some(words[0].to_string()));
        put(&mut a, "crypt_device", Some(words[1].to_string()));
        put(&mut a, "keyfile", keyfile.clone());
        put(&mut a, "crypt_options", words.get(3).map(|o| o.to_string()));
        // The key file, when it is a file of this volume (not a device, nor a
        // `/dev/...` read at start-up).
        if let Some(path) = keyfile.filter(|k| k.starts_with('/') && !k.starts_with("/dev/")) {
            let content = (input.sibling)(&path)
                .filter(|f| !f.is_empty() && f.len() <= MAX_KEYFILE)
                .and_then(|f| f.read_range(0..f.len()).ok());
            match content {
                Some(bytes) => put(
                    &mut a,
                    "keyfile_content",
                    Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
                ),
                None => put(&mut a, "keyfile_content", Some("(absent)".into())),
            }
        }
        put(&mut a, "file", Some(input.path.to_string()));
        rows.push(a);
    }
    rows
}

fn cron(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let lower = input.path.to_lowercase().replace('\\', "/");
    let system = lower.ends_with("/etc/crontab") || lower.contains("/etc/cron.d/");
    let owner = (!system).then(|| file_name(input).to_string());
    let mut rows = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = l.split_whitespace().collect();
        // `@reboot`, `@daily`... take one word for the schedule, the rest five.
        let (schedule, rest) = if words[0].starts_with('@') {
            (words[0].to_string(), &words[1..])
        } else if words.len() > 5 && words[..5].iter().all(|w| is_cron_field(w)) {
            (words[..5].join(" "), &words[5..])
        } else {
            continue; // an assignment (`PATH=...`), or not a job
        };
        let (user, command) = match (&owner, rest) {
            (Some(o), cmd) => (Some(o.clone()), cmd.join(" ")),
            (None, [u, cmd @ ..]) => (Some((*u).to_string()), cmd.join(" ")),
            (None, []) => continue,
        };
        let mut a = row("linux.cron");
        a.title = Some(command.clone());
        put(&mut a, "schedule", Some(schedule));
        put(&mut a, "user", user);
        put(&mut a, "command", Some(command));
        put(&mut a, "file", Some(input.path.to_string()));
        rows.push(a);
    }
    rows
}

fn is_cron_field(w: &str) -> bool {
    !w.is_empty()
        && w.bytes()
            .all(|b| b.is_ascii_digit() || b"*/,-?LW#".contains(&b) || b.is_ascii_alphabetic())
}

// --- logins --------------------------------------------------------------------------

/// A C string out of a fixed field.
fn c_string(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// An IPv4 or IPv6 address of a login record (four words, zero when none).
fn utmp_address(b: &[u8]) -> Option<String> {
    let words: Vec<u32> = (0..4).filter_map(|i| le32(b, i * 4)).collect();
    if words.len() < 4 || words.iter().all(|&w| w == 0) {
        return None;
    }
    if words[1..].iter().all(|&w| w == 0) {
        return Some(std::net::Ipv4Addr::from(words[0].to_le_bytes()).to_string());
    }
    let mut octets = [0u8; 16];
    for (i, w) in words.iter().enumerate() {
        octets[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    Some(std::net::Ipv6Addr::from(octets).to_string())
}

/// `wtmp` (logins, logouts, boots), `btmp` (failed logins): `struct utmp`, 384
/// bytes per record on a 64-bit system; `lastlog`: 292 bytes per user id.
fn logins(input: &Input) -> Vec<NewArtifact> {
    let Some(bytes) = whole_file(input, MAX_TEXT) else {
        return Vec::new();
    };
    let name = file_name(input).to_string();
    let mut rows = Vec::new();
    if name.starts_with("lastlog") {
        for (uid, r) in bytes.chunks_exact(292).enumerate() {
            let time = le32(r, 0)
                .filter(|&t| t != 0)
                .and_then(|t| seconds(i64::from(t)));
            if time.is_none() {
                continue;
            }
            let mut a = row("linux.logins");
            a.occurred = time.clone();
            a.title = Some(format!("uid {uid}"));
            put(&mut a, "record", Some("last login".into()));
            put_number(&mut a, "uid", Some(uid as i64));
            put(&mut a, "time", time);
            put(&mut a, "terminal", Some(c_string(&r[4..36])));
            put(&mut a, "host", Some(c_string(&r[36..292])));
            put(&mut a, "log", Some(name.clone()));
            rows.push(a);
        }
        return rows;
    }
    let failed = name.starts_with("btmp");
    for r in bytes.chunks_exact(384) {
        let kind = i16::from_le_bytes([r[0], r[1]]);
        let record = match (kind, failed) {
            (_, true) if matches!(kind, 6 | 7) => "failed login",
            (1, _) => "run level",
            (2, _) => "boot",
            (3, _) | (4, _) => "clock change",
            (5, _) => "init process",
            (6, _) => "login process",
            (7, _) => "login",
            (8, _) => "logout",
            _ => continue,
        };
        let secs = le32(r, 340).map(|t| i64::from(t as i32));
        let when = secs.and_then(seconds);
        let user = c_string(&r[44..76]);
        let mut a = row("linux.logins");
        a.occurred = when.clone();
        a.title = Some(if user.is_empty() {
            record.to_string()
        } else {
            format!("{record}: {user}")
        });
        put(&mut a, "record", Some(record.to_string()));
        put(&mut a, "time", when);
        put(&mut a, "username", Some(user));
        put(&mut a, "terminal", Some(c_string(&r[8..40])));
        put(&mut a, "host", Some(c_string(&r[76..332])));
        put(&mut a, "address", utmp_address(&r[348..364]));
        put_number(&mut a, "pid", le32(r, 4).map(i64::from));
        put(&mut a, "log", Some(name.clone()));
        rows.push(a);
    }
    rows
}

// --- syslog-format logs ----------------------------------------------------------------

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// One line of a syslog file: its time, as far as it is known, the program, the
/// process id and the message.
struct SyslogLine<'a> {
    /// `(month, day, HH:MM:SS)` of the classic format, which has no year.
    month_day_time: Option<(u32, u32, &'a str)>,
    /// A complete time (rsyslog's ISO format, with its offset).
    full: Option<Stamp>,
    host: &'a str,
    program: &'a str,
    message: &'a str,
}

fn syslog_line(l: &str) -> Option<SyslogLine<'_>> {
    let mut words = l.splitn(2, ' ');
    let first = words.next()?;
    // `2021-03-04T10:11:12.123456+01:00 host program[pid]: message`
    if first.len() > 18 && first.as_bytes()[4] == b'-' && first.as_bytes()[10] == b'T' {
        let rest = words.next()?;
        let (host, rest) = rest.split_once(' ')?;
        let (program, message) = rest.split_once(": ").unwrap_or(("", rest));
        return Some(SyslogLine {
            month_day_time: None,
            full: stamp(first),
            host,
            program: program
                .split('[')
                .next()
                .unwrap_or(program)
                .trim_end_matches(']'),
            message,
        });
    }
    // `Mar  4 10:11:12 host program[pid]: message`
    let month = MONTHS.iter().position(|m| *m == first)? as u32 + 1;
    let rest = words.next()?.trim_start();
    let (day, rest) = rest.split_once(' ')?;
    let rest = rest.trim_start();
    let (time, rest) = rest.split_once(' ')?;
    if time.len() != 8 || time.as_bytes()[2] != b':' {
        return None;
    }
    let (host, rest) = rest.split_once(' ')?;
    let (program, message) = rest.split_once(": ").unwrap_or(("", rest));
    Some(SyslogLine {
        month_day_time: Some((month, day.parse().ok()?, time)),
        full: None,
        host,
        program: program
            .split('[')
            .next()
            .unwrap_or(program)
            .trim_end_matches(']'),
        message,
    })
}

/// The year of each line of a classic syslog file, which writes none: the file's
/// last write (the system noted it, read from the file's row in the volume) is
/// the end of the log, and each earlier month that is after the next line's
/// belongs to the year before.
fn syslog_years(months: &[Option<u32>], modified: Option<&str>) -> Vec<Option<i32>> {
    let mut years = vec![None; months.len()];
    let Some(m) = modified else {
        return years;
    };
    let (Some(year), Some(month)) = (
        m.get(0..4).and_then(|y| y.parse::<i32>().ok()),
        m.get(5..7).and_then(|y| y.parse::<u32>().ok()),
    ) else {
        return years;
    };
    let mut current = year;
    let mut next: Option<u32> = Some(month);
    for (i, mo) in months.iter().enumerate().rev() {
        let Some(mo) = *mo else {
            continue;
        };
        // A month after the one that follows it: the year turned in between.
        if next.is_some_and(|n| mo > n) {
            current -= 1;
        }
        years[i] = Some(current);
        next = Some(mo);
    }
    years
}

fn modified_of(input: &Input) -> Option<String> {
    input
        .source
        .metadata()
        .platform_attributes
        .get("modified")
        .cloned()
}

/// Each line of a syslog-format file with its local time (`YYYY-MM-DD
/// HH:MM:SS`), when the year can be told.
fn syslog_times<'a>(text: &'a str, input: &Input) -> Vec<(SyslogLine<'a>, Stamp)> {
    let parsed: Vec<Option<SyslogLine>> = text.lines().map(syslog_line).collect();
    let months: Vec<Option<u32>> = parsed
        .iter()
        .map(|p| p.as_ref().and_then(|l| l.month_day_time.map(|(m, ..)| m)))
        .collect();
    let years = syslog_years(&months, modified_of(input).as_deref());
    parsed
        .into_iter()
        .zip(years)
        .filter_map(|(p, year)| {
            let l = p?;
            let when = match (l.month_day_time, &l.full, year) {
                (_, Some(full), _) => full.clone(),
                (Some((m, d, t)), None, Some(y)) => Stamp {
                    local: Some(format!("{y:04}-{m:02}-{d:02} {t}")),
                    utc: None,
                },
                _ => Stamp::default(),
            };
            Some((l, when))
        })
        .collect()
}

/// `auth.log`: who logged in, with what, from where, who used `sudo` and for
/// what, which accounts were changed.
fn auth(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (line, when) in syslog_times(&text, input) {
        let Some((event, user, address)) = auth_event(line.program, line.message) else {
            continue;
        };
        let mut a = row("linux.auth");
        a.occurred = when.either();
        a.title = Some(format!("{}: {}", line.program, event));
        put(&mut a, "time_local", when.local);
        put(&mut a, "time", when.utc);
        put(&mut a, "service", Some(line.program.to_string()));
        put(&mut a, "event", Some(event.to_string()));
        put(&mut a, "username", user);
        put(&mut a, "source_address", address);
        put(&mut a, "details", Some(line.message.to_string()));
        put(&mut a, "host", Some(line.host.to_string()));
        put(&mut a, "log", Some(file_name(input).to_string()));
        rows.push(a);
    }
    rows
}

/// What a log message of the authentication log says: its kind, the user and the
/// address it concerns; `None` for the noise (cron sessions, daemons).
fn auth_event(
    program: &str,
    message: &str,
) -> Option<(&'static str, Option<String>, Option<String>)> {
    let after = |marker: &str| {
        message
            .split_once(marker)
            .map(|(_, r)| {
                r.split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == ',' || c == ':')
                    .to_string()
            })
            .filter(|s| !s.is_empty())
    };
    match program {
        "sshd" => {
            if message.starts_with("Accepted ") {
                return Some(("ssh login", after(" for "), after(" from ")));
            }
            if message.starts_with("Failed ") || message.contains("Invalid user") {
                let user = after("invalid user ")
                    .or_else(|| after(" for "))
                    .or_else(|| after("Invalid user "));
                return Some(("ssh failure", user, after(" from ")));
            }
            if message.contains("session opened") || message.contains("session closed") {
                return Some(("session", after(" for user "), None));
            }
            None
        }
        // `marc: Executing command [USER=root] [TTY=unknown] [CWD=...] [COMMAND=...]`
        "pkexec" if message.contains("Executing command") => {
            let user = message.split(": ").next().map(|u| u.trim().to_string());
            Some(("pkexec command", user, None))
        }
        "sudo" => {
            if message.contains("COMMAND=") {
                let user = message.split(" : ").next().map(|u| u.trim().to_string());
                return Some(("sudo command", user, None));
            }
            if message.contains("authentication failure") || message.contains("incorrect password")
            {
                return Some(("sudo failure", after("user="), None));
            }
            None
        }
        "su"
        | "login"
        | "gdm-password"
        | "lightdm"
        | "gdm-launch-environment"
        | "polkit-agent-helper-1"
        | "systemd-logind"
        | "passwd"
        | "chpasswd"
        | "useradd"
        | "userdel"
        | "usermod"
        | "groupadd"
        | "groupdel"
        | "gpasswd"
        | "chfn"
        | "chsh"
        | "newusers"
        | "pkexec" => {
            let event = if message.contains("authentication failure") || message.contains("FAILED")
            {
                "authentication failure"
            } else if message.contains("session opened") || message.contains("New session") {
                "session opened"
            } else if message.contains("session closed") || message.contains("Removed session") {
                "session closed"
            } else if matches!(
                program,
                "useradd"
                    | "userdel"
                    | "usermod"
                    | "groupadd"
                    | "groupdel"
                    | "gpasswd"
                    | "chpasswd"
                    | "newusers"
                    | "passwd"
                    | "chfn"
                    | "chsh"
            ) {
                "account change"
            } else {
                "other"
            };
            let user = after(" for user ")
                .or_else(|| after("user="))
                .or_else(|| after("name="))
                .or_else(|| after("Opened session for "))
                .or_else(|| after(" of user "));
            Some((event, user, None))
        }
        // `pam_unix(cron:session)`, daemons: the system's own routine.
        _ if program.starts_with("CRON") || program.starts_with("cron") => None,
        _ if message.contains("session opened") || message.contains("session closed") => {
            Some(("session", after(" for user "), None))
        }
        _ => None,
    }
}

// --- USB -------------------------------------------------------------------------------

/// A line about USB devices or volumes: where it comes from tells which clock
/// it was written by.
struct UsbLine {
    /// Its UTC time (the journal's).
    utc: Option<String>,
    /// Its local time (syslog's).
    local: Option<String>,
    /// `usb 1-1: New USB device found, ...`, or udisks's `Mounted ...`.
    message: String,
    /// The line is udisks's (a volume mounted or unmounted), not the kernel's.
    mount: bool,
}

/// The USB devices the kernel found and the volumes udisks mounted. A device is
/// announced by `usb 1-1: New USB device found, idVendor=..., idProduct=...`,
/// followed by its `Product:`, `Manufacturer:` and `SerialNumber:` lines.
fn usb_events(lines: Vec<UsbLine>) -> Vec<NewArtifact> {
    let mut rows: Vec<NewArtifact> = Vec::new();
    // The device last announced, by its `usb 1-1` label, and its row's index.
    let mut open: HashMap<String, usize> = HashMap::new();
    for l in lines {
        let when = l.utc.clone().or_else(|| l.local.clone());
        if l.mount {
            let mut a = row("linux.usb");
            a.occurred = when;
            a.title = Some(l.message.clone());
            put(&mut a, "time", l.utc);
            put(&mut a, "time_local", l.local);
            put(&mut a, "event", Some("volume".into()));
            put(&mut a, "details", Some(l.message));
            rows.push(a);
            continue;
        }
        let Some(rest) = l.message.strip_prefix("usb ") else {
            continue;
        };
        let Some((label, what)) = rest.split_once(": ") else {
            continue;
        };
        let label = label.to_string();
        if let Some(ids) = what.strip_prefix("New USB device found, ") {
            let field = |k: &str| {
                ids.split(", ")
                    .find_map(|p| p.strip_prefix(k))
                    .map(|v| v.trim().to_string())
            };
            // The kernel's own root hubs (the Linux Foundation, 1d6b) are not
            // devices anyone plugged.
            if field("idVendor=").as_deref() == Some("1d6b") {
                continue;
            }
            let mut a = row("linux.usb");
            a.occurred = when;
            a.title = Some(format!("usb {label}"));
            put(&mut a, "time", l.utc);
            put(&mut a, "time_local", l.local);
            put(&mut a, "event", Some("device".into()));
            put(&mut a, "port", Some(label.clone()));
            put(&mut a, "vendor_id", field("idVendor="));
            put(&mut a, "product_id", field("idProduct="));
            open.insert(label, rows.len());
            rows.push(a);
        } else if let Some(&i) = open.get(&label) {
            let (key, value) = match what.split_once(": ") {
                Some((k @ ("Product" | "Manufacturer" | "SerialNumber"), v)) => (k, v.trim()),
                _ => continue,
            };
            let column = match key {
                "Product" => "product",
                "Manufacturer" => "vendor_name",
                _ => "serial",
            };
            put(&mut rows[i], column, Some(value.to_string()));
            if key == "Product" {
                rows[i].title = Some(value.to_string());
            }
        }
    }
    rows
}

/// `kern.log`: the kernel's lines, a `[  100.2]` clock before each message.
fn usb(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let log = file_name(input).to_string();
    let lines = syslog_times(&text, input)
        .into_iter()
        .map(|(line, when)| {
            let msg = line.message.trim_start();
            let msg = match msg.strip_prefix('[') {
                Some(rest) => rest.split_once(']').map_or(rest, |(_, r)| r).trim_start(),
                None => msg,
            };
            UsbLine {
                utc: when.utc,
                local: when.local,
                message: msg.to_string(),
                mount: false,
            }
        })
        .collect();
    let mut rows = usb_events(lines);
    for a in &mut rows {
        put(a, "log", Some(log.clone()));
    }
    rows
}

/// A systemd journal: the authentication and USB rows it holds.
fn journal_rows(input: &Input) -> Vec<NewArtifact> {
    let Some(bytes) = whole_file(input, MAX_TEXT) else {
        return Vec::new();
    };
    journal::read(&bytes, file_name(input))
}

// --- shell history -----------------------------------------------------------------------

/// `.bash_history` (dates only with `HISTTIMEFORMAT`: a `#<seconds>` line before
/// the command), `.zsh_history` (`: <seconds>:<duration>;<command>` when
/// extended) and fish's (`- cmd: ...` / `when: <seconds>`).
fn shell_history(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let name = file_name(input).to_string();
    let shell = if name.contains("zsh") {
        "zsh"
    } else if name.contains("fish") {
        "fish"
    } else {
        "bash"
    };
    let mut rows = Vec::new();
    let mut push = |command: String, when: Option<i64>, line: usize| {
        let when = when.and_then(seconds);
        let mut a = row("linux.shell_history");
        a.occurred = when.clone();
        a.title = Some(command.clone());
        put(&mut a, "shell", Some(shell.into()));
        put(&mut a, "command", Some(command));
        put(&mut a, "time", when);
        put_number(&mut a, "line", Some(line as i64));
        rows.push(a);
    };
    if shell == "fish" {
        let mut command: Option<(String, usize)> = None;
        for (n, l) in text.lines().enumerate() {
            if let Some(c) = l.strip_prefix("- cmd: ") {
                if let Some((prev, at)) = command.take() {
                    push(prev, None, at);
                }
                command = Some((c.to_string(), n + 1));
            } else if let Some(t) = l.trim().strip_prefix("when: ") {
                if let Some((c, at)) = command.take() {
                    push(c, t.parse().ok(), at);
                }
            }
        }
        if let Some((c, at)) = command {
            push(c, None, at);
        }
        return rows;
    }
    let mut pending: Option<i64> = None;
    for (n, l) in text.lines().enumerate() {
        if l.is_empty() {
            continue;
        }
        if let Some(t) = l
            .strip_prefix('#')
            .and_then(|t| t.trim().parse::<i64>().ok())
        {
            pending = Some(t);
            continue;
        }
        let (when, command) = match l.strip_prefix(": ").and_then(|r| r.split_once(';')) {
            Some((meta, cmd)) => (
                meta.split(':').next().and_then(|t| t.trim().parse().ok()),
                cmd,
            ),
            None => (pending.take(), l),
        };
        push(command.to_string(), when, n + 1);
    }
    rows
}

// --- recent files -------------------------------------------------------------------------

/// GNOME's `recently-used.xbel`: one `<bookmark>` per file opened, with the
/// application and how many times. GTK writes a temporary copy
/// (`recently-used.xbel.XXXXXX`) at each change, so an interrupted write leaves
/// an older list behind.
fn recent_files(input: &Input) -> Vec<NewArtifact> {
    if file_name(input).ends_with(".desktop") {
        return recent_document(input);
    }
    let Some(bytes) = whole_file(input, MAX_TEXT) else {
        return Vec::new();
    };
    let Ok(root) = xml::parse(&bytes) else {
        return Vec::new();
    };
    let mut marks = Vec::new();
    root.find_all("bookmark", &mut marks);
    let mut rows = Vec::new();
    for b in marks {
        let Some(href) = b.attr("href") else {
            continue;
        };
        let path = percent_decode(href.strip_prefix("file://").unwrap_or(href), false);
        let mime = b
            .find("mime-type")
            .and_then(|m| m.attr("type"))
            .map(String::from);
        // One entry per application that opened it; the file's row carries the
        // latest.
        let mut apps = Vec::new();
        b.find_all("application", &mut apps);
        let app = apps
            .iter()
            .max_by_key(|a| a.attr("modified").unwrap_or("").to_string());
        let visited = b.attr("visited").and_then(dates::utc);
        let modified = b.attr("modified").and_then(dates::utc);
        let mut a = row("linux.recent_files");
        a.occurred = app
            .and_then(|x| x.attr("modified").and_then(dates::utc))
            .or_else(|| visited.clone())
            .or_else(|| modified.clone());
        a.title = Some(path.clone());
        put(&mut a, "opened_path", Some(path));
        put(&mut a, "mime_type", mime);
        put(
            &mut a,
            "application",
            app.and_then(|x| x.attr("name")).map(String::from),
        );
        put_number(
            &mut a,
            "count",
            app.and_then(|x| x.attr("count"))
                .and_then(|c| c.parse().ok()),
        );
        put(&mut a, "added", b.attr("added").and_then(dates::utc));
        put(&mut a, "file_modified", modified);
        put(&mut a, "visited", visited);
        rows.push(a);
    }
    rows
}

// --- trash --------------------------------------------------------------------------------

/// A `.trashinfo` of the freedesktop trash: the file's original path and when it
/// was deleted (the user's local time).
fn trash(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let values = key_values(&text);
    let get = |k: &str| {
        values
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let Some(path) = get("Path") else {
        return Vec::new();
    };
    let path = percent_decode(&path, false);
    let when = get("DeletionDate").and_then(|d| local_time(&d));
    let mut a = row("linux.trash");
    a.occurred = when.clone();
    a.title = Some(path.clone());
    put(&mut a, "original_path", Some(path));
    put(&mut a, "deleted_local", when);
    put(
        &mut a,
        "trashed_as",
        Some(file_name(input).trim_end_matches(".trashinfo").to_string()),
    );
    put(
        &mut a,
        "on_a_removable_volume",
        yes(input.path.contains("/.Trash-")),
    );
    vec![a]
}

mod bencode;
mod docker;
mod journal;
mod rpm;
mod snap;

/// KDE's `RecentDocuments/<name>.desktop`: a link to the file, and the application
/// that opened it last. (The file's own last write is the time it was opened;
/// it is the file row's.)
fn recent_document(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let values = key_values(&text);
    let get = |k: &str| {
        values
            .iter()
            .find(|(key, _)| key == k || key.starts_with(&format!("{k}[")))
            .map(|(_, v)| v.clone())
    };
    let Some(url) = get("URL") else {
        return Vec::new();
    };
    let path = percent_decode(
        url.strip_prefix("file:")
            .unwrap_or(&url)
            .trim_start_matches("//"),
        false,
    );
    let mut a = row("linux.recent_files");
    a.title = Some(path.clone());
    put(&mut a, "opened_path", Some(path));
    put(&mut a, "application", get("X-KDE-LastOpenedWith"));
    vec![a]
}

// --- BitTorrent -------------------------------------------------------------------------

/// A time in seconds since 1970, none when zero.
fn epoch(t: Option<i64>) -> Option<String> {
    t.filter(|&t| t > 0).and_then(seconds)
}

/// Transmission's files: `resume/<name>.<hash>.resume` (the state of a download:
/// where it goes, when it was added and finished, how much moved) and
/// `torrents/<name>.<hash>.torrent` (what it is: size, trackers, creator).
fn torrents(input: &Input) -> Vec<NewArtifact> {
    let Some(bytes) = whole_file(input, 64 << 20) else {
        return Vec::new();
    };
    let Some((doc, info_span)) = bencode::parse(&bytes) else {
        return Vec::new();
    };
    let mut a = row("linux.torrents");
    put(&mut a, "file", Some(input.path.to_string()));
    if file_name(input).ends_with(".resume") {
        let name = doc.text("name");
        a.title = name.clone();
        let added = epoch(doc.int("added-date"));
        a.occurred = added.clone();
        put(&mut a, "torrent_name", name);
        put(&mut a, "destination", doc.text("destination"));
        put(&mut a, "added", added);
        put(&mut a, "torrent_completed", epoch(doc.int("done-date")));
        put(&mut a, "last_activity", epoch(doc.int("activity-date")));
        put_number(&mut a, "downloaded_bytes", doc.int("downloaded"));
        put_number(&mut a, "uploaded_bytes", doc.int("uploaded"));
        put(&mut a, "paused", yes(doc.int("paused") == Some(1)));
        // `have: all` when complete; else a bitfield of the blocks held.
        let progress = doc.get("progress");
        let complete = progress.and_then(|p| p.bytes("have")) == Some(b"all")
            || doc.int("done-date").is_some_and(|d| d > 0);
        let state = if complete {
            "complete".to_string()
        } else {
            match progress.and_then(|p| p.bytes("blocks")) {
                Some(bits) if !bits.is_empty() => {
                    let held: u64 = bits.iter().map(|b| u64::from(b.count_ones())).sum();
                    format!(
                        "{:.1} % (blocks held)",
                        held as f64 * 100.0 / (bits.len() as f64 * 8.0)
                    )
                }
                _ => "not started".to_string(),
            }
        };
        put(&mut a, "progress", Some(state));
        return vec![a];
    }
    // The torrent file itself.
    let info = doc.get("info");
    let name = info.and_then(|i| i.text("name"));
    a.title = name.clone();
    let created = epoch(doc.int("creation date"));
    a.occurred = created.clone();
    put(&mut a, "torrent_name", name);
    let files = info.map(|i| i.list("files")).unwrap_or_default();
    let size = info.and_then(|i| i.int("length")).or_else(|| {
        (!files.is_empty()).then(|| files.iter().filter_map(|f| f.int("length")).sum())
    });
    put_number(&mut a, "torrent_size", size);
    put_number(&mut a, "file_count", Some(files.len().max(1) as i64));
    let mut trackers: Vec<String> = Vec::new();
    for t in doc
        .text("announce")
        .into_iter()
        .chain(doc.list("announce-list").iter().flat_map(|tier| {
            match tier {
                bencode::Value::List(l) => l
                    .iter()
                    .filter_map(|v| match v {
                        bencode::Value::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            }
        }))
    {
        if !trackers.contains(&t) {
            trackers.push(t);
        }
    }
    put(&mut a, "trackers", Some(trackers.join("\n")));
    put(&mut a, "torrent_created", created);
    put(&mut a, "created_by", doc.text("created by"));
    put(&mut a, "comment", doc.text("comment"));
    // Transmission keeps the hash in `magnet-info`; any other client's torrent has
    // it as the SHA-1 of the `info` dictionary's own bytes.
    let hash = doc
        .get("magnet-info")
        .and_then(|m| m.bytes("info_hash"))
        .map(<[u8]>::to_vec)
        .or_else(|| {
            use sha1::{Digest, Sha1};
            info_span.map(|(s, e)| Sha1::digest(&bytes[s..e]).to_vec())
        });
    put(&mut a, "info_hash", hash.map(|h| hex_of(&h)));
    vec![a]
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// --- files opened -----------------------------------------------------------------------------

/// The path a Zeitgeist or KDE URI names, decoded.
fn uri_path(uri: &str) -> String {
    match uri.strip_prefix("file://") {
        Some(p) => percent_decode(p, false),
        None => uri.to_string(),
    }
}

/// Zeitgeist's `activity.sqlite` (GNOME's activity log: the files created,
/// deleted, moved and opened, with the program that did it) and KDE's activity
/// manager (`kactivitymanagerd/resources/database`: the files programs opened
/// and for how long).
fn file_activity(input: &Input) -> Vec<NewArtifact> {
    let Ok(db) = super::open_sqlite(input) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    // KDE
    if let Ok(Some(_)) = db.table("ResourceEvent") {
        for r in table_rows_up_to(&db, "ResourceEvent", None, MAX_ROWS) {
            let (Some(path), Some(start)) = (text(&r, "targettedResource"), int(&r, "start"))
            else {
                continue;
            };
            let when = epoch(Some(start));
            let mut a = row("linux.file_activity");
            a.occurred = when.clone();
            a.title = Some(uri_path(&path));
            put(&mut a, "time", when);
            put(&mut a, "source", Some("KDE activities".into()));
            put(&mut a, "event", Some("opened".into()));
            put(&mut a, "file_path", Some(uri_path(&path)));
            put(&mut a, "application", text(&r, "initiatingAgent"));
            put_number(
                &mut a,
                "duration_s",
                int(&r, "end").map(|e| e - start).filter(|d| *d >= 0),
            );
            rows.push(a);
        }
        return rows;
    }
    // Zeitgeist: the strings are in lookup tables.
    let lookup = |table: &str| -> HashMap<i64, String> {
        table_rows_up_to(&db, table, Some("id"), MAX_ROWS)
            .iter()
            .filter_map(|r| Some((int(r, "id")?, text(r, "value")?)))
            .collect()
    };
    let (uris, kinds, actors, mimes) = (
        lookup("uri"),
        lookup("interpretation"),
        lookup("actor"),
        lookup("mimetype"),
    );
    for r in table_rows_up_to(&db, "event", Some("id"), MAX_ROWS) {
        let Some(ms) = int(&r, "timestamp") else {
            continue;
        };
        let get =
            |col: &str, map: &HashMap<i64, String>| int(&r, col).and_then(|i| map.get(&i)).cloned();
        let when = crate::util::unix_millis_text(ms);
        let event =
            get("interpretation", &kinds).map(|k| match k.rsplit('#').next().unwrap_or(&k) {
                "AccessEvent" => "access".to_string(),
                "CreateEvent" => "create".to_string(),
                "DeleteEvent" => "delete".to_string(),
                "ModifyEvent" => "modify".to_string(),
                "MoveEvent" => "move".to_string(),
                "LeaveEvent" => "leave".to_string(),
                other => other.trim_end_matches("Event").to_lowercase(),
            });
        let path = get("subj_id", &uris).map(|u| uri_path(&u));
        let current = get("subj_id_current", &uris)
            .map(|u| uri_path(&u))
            .filter(|c| Some(c) != path.as_ref());
        let mut a = row("linux.file_activity");
        a.occurred = when.clone();
        a.title = path.clone();
        put(&mut a, "time", when);
        put(&mut a, "source", Some("Zeitgeist".into()));
        put(&mut a, "event", event);
        put(&mut a, "file_path", path);
        put(&mut a, "current_path", current);
        put(
            &mut a,
            "application",
            get("actor", &actors).map(|u| {
                u.trim_start_matches("application://")
                    .trim_end_matches(".desktop")
                    .to_string()
            }),
        );
        put(&mut a, "mime_type", get("subj_mimetype", &mimes));
        put(
            &mut a,
            "origin_folder",
            get("subj_origin", &uris).map(|u| uri_path(&u)),
        );
        rows.push(a);
    }
    rows
}

// --- network history -----------------------------------------------------------------------

/// A connection's identifier out of a lease file name:
/// `dhclient-<uuid>-<interface>.lease`.
fn uuid_in(name: &str) -> Option<String> {
    let rest = name
        .strip_prefix("dhclient6-")
        .or_else(|| name.strip_prefix("dhclient-"))?;
    let u = rest.get(..36)?;
    let ok = u.bytes().enumerate().all(|(i, b)| {
        if [8, 13, 18, 23].contains(&i) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    });
    ok.then(|| u.to_string())
}

/// `2021/08/07 02:01:59` (dhclient writes UTC) as text.
fn lease_time(words: &[&str]) -> Option<String> {
    // `renew 6 2021/08/07 02:01:59` : weekday, date, time.
    let (date, time) = (words.get(2)?, words.get(3)?);
    dates::secs_of(&format!("{date} {time}")).and_then(dates::text)
}

/// What NetworkManager and the DHCP client remember of the networks the machine
/// joined: `timestamps` (when each connection was last used), `seen-bssids` (the
/// access points seen under each: a place), and the leases (the address given, by
/// which server, until when -- a phone's hotspot says `server-name "iPhone"`).
/// A connection is told by its uuid, the one of the NetworkManager connection
/// (`linux.network`).
fn network_history(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let name = file_name(input).to_string();
    let mut rows = Vec::new();
    if name.starts_with("timestamps") || name.starts_with("seen-bssids") {
        for (uuid, value) in key_values(&text) {
            if name.starts_with("timestamps") {
                let Some(when) = value
                    .parse::<i64>()
                    .ok()
                    .filter(|t| *t > 0)
                    .and_then(seconds)
                else {
                    continue;
                };
                let mut a = row("linux.network_history");
                a.occurred = Some(when.clone());
                a.title = Some(uuid.clone());
                put(&mut a, "record", Some("connection used".into()));
                put(&mut a, "connection_uuid", Some(uuid));
                put(&mut a, "time", Some(when));
                put(&mut a, "file", Some(input.path.to_string()));
                rows.push(a);
            } else {
                for bssid in value
                    .split([',', ';'])
                    .map(str::trim)
                    .filter(|b| !b.is_empty())
                {
                    let mut a = row("linux.network_history");
                    a.title = Some(bssid.to_string());
                    put(&mut a, "record", Some("access point seen".into()));
                    put(&mut a, "connection_uuid", Some(uuid.clone()));
                    put(&mut a, "bssid", Some(bssid.to_string()));
                    put(&mut a, "file", Some(input.path.to_string()));
                    rows.push(a);
                }
            }
        }
        return rows;
    }
    // Leases: `lease { interface "wlo1"; fixed-address ...; renew 6 2021/08/07 02:01:59; }`.
    let uuid = uuid_in(&name);
    let mut block: Option<HashMap<&str, String>> = None;
    for line in text.lines() {
        let l = line.trim().trim_end_matches(';');
        if l == "lease {" {
            block = Some(HashMap::new());
            continue;
        }
        if l == "}" {
            if let Some(b) = block.take() {
                let when = b.get("renew").or_else(|| b.get("expire")).cloned();
                let mut a = row("linux.network_history");
                a.occurred = when.clone();
                a.title = b.get("fixed-address").cloned();
                put(&mut a, "record", Some("DHCP lease".into()));
                put(&mut a, "connection_uuid", uuid.clone());
                put(&mut a, "time", when);
                put(&mut a, "interface", b.get("interface").cloned());
                put(&mut a, "ip_address", b.get("fixed-address").cloned());
                put(&mut a, "gateway", b.get("option routers").cloned());
                put(
                    &mut a,
                    "dns_servers",
                    b.get("option domain-name-servers").cloned(),
                );
                put(
                    &mut a,
                    "dhcp_server",
                    b.get("option dhcp-server-identifier").cloned(),
                );
                put(&mut a, "lease_expires", b.get("expire").cloned());
                put(&mut a, "lease_network", b.get("server-name").cloned());
                put(&mut a, "file", Some(input.path.to_string()));
                rows.push(a);
            }
            continue;
        }
        let Some(b) = block.as_mut() else {
            continue;
        };
        let words: Vec<&str> = l.split_whitespace().collect();
        match words.as_slice() {
            ["interface", v] | ["server-name", v] => {
                b.insert(
                    if words[0] == "interface" {
                        "interface"
                    } else {
                        "server-name"
                    },
                    v.trim_matches('"').to_string(),
                );
            }
            ["fixed-address", v] => {
                b.insert("fixed-address", (*v).to_string());
            }
            ["option", key @ ("routers" | "domain-name-servers" | "dhcp-server-identifier"), v] => {
                let k = match *key {
                    "routers" => "option routers",
                    "domain-name-servers" => "option domain-name-servers",
                    _ => "option dhcp-server-identifier",
                };
                b.insert(k, (*v).to_string());
            }
            ["renew", ..] | ["expire", ..] => {
                if let Some(t) = lease_time(&words) {
                    b.insert(
                        if words[0] == "renew" {
                            "renew"
                        } else {
                            "expire"
                        },
                        t,
                    );
                }
            }
            _ => {}
        }
    }
    rows
}

// --- what starts by itself ---------------------------------------------------------------------

/// Autostart entries (`/etc/xdg/autostart`, `~/.config/autostart`), the administrator's
/// and the user's systemd units, and `/etc/rc.local`: what runs without being
/// asked. A unit that is only a link to a package's (`/etc/systemd/system/x.service
/// -> /lib/...`) has no body here and is left to the package.
fn startup(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let name = file_name(input).to_string();
    let lower = input.path.to_lowercase();
    let user_unit = lower.contains("/.config/systemd/user/");
    // A link `systemctl enable` made (its text is the unit it points to; its date
    // is when it was enabled) or a unit masked by a link to /dev/null.
    let target = text.trim();
    let in_wants = lower.contains(".wants/") || lower.contains(".requires/");
    let masked = !in_wants
        && (name.ends_with(".service") || name.ends_with(".timer"))
        && target == "/dev/null";
    if in_wants || masked {
        let mut a = row("linux.startup");
        a.occurred = modified_of(input);
        a.title = Some(name.clone());
        put(&mut a, "name", Some(name.clone()));
        put(
            &mut a,
            "type",
            Some(
                match (masked, user_unit) {
                    (true, false) => "systemd unit masked",
                    (true, true) => "systemd unit masked (user)",
                    (false, false) => "systemd unit enabled",
                    (false, true) => "systemd unit enabled (user)",
                }
                .into(),
            ),
        );
        put(&mut a, "command", (!masked).then(|| target.to_string()));
        let wanted_by = input
            .path
            .rsplit('/')
            .nth(1)
            .map(|d| d.trim_end_matches(".wants").trim_end_matches(".requires"));
        put(
            &mut a,
            "description",
            if masked {
                Some("masked: the unit cannot be started".to_string())
            } else {
                wanted_by.map(|t| format!("enabled for {t}"))
            },
        );
        put(&mut a, "file", Some(input.path.to_string()));
        return vec![a];
    }
    if name == "rc.local" {
        return text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "exit 0")
            .map(|l| {
                let mut a = row("linux.startup");
                a.title = Some(l.to_string());
                put(&mut a, "type", Some("rc.local".into()));
                put(&mut a, "command", Some(l.to_string()));
                put(&mut a, "file", Some(input.path.to_string()));
                a
            })
            .collect();
    }
    let values = key_values(&text);
    let get = |k: &str| {
        values
            .iter()
            .find(|(key, _)| key == k || key.starts_with(&format!("{k}[")))
            .map(|(_, v)| v.clone())
    };
    if name.ends_with(".timer") {
        if !text.contains("[Timer]") {
            return Vec::new();
        }
        let mut a = row("linux.startup");
        a.title = get("Description").or_else(|| Some(name.clone()));
        put(&mut a, "name", Some(name.clone()));
        put(
            &mut a,
            "type",
            Some(
                if user_unit {
                    "systemd timer (user)"
                } else {
                    "systemd timer"
                }
                .into(),
            ),
        );
        // What it runs: `Unit=`, else the service of the same name.
        put(
            &mut a,
            "command",
            get("Unit").or_else(|| Some(name.replace(".timer", ".service"))),
        );
        let schedule: Vec<String> = values
            .iter()
            .filter(|(k, _)| k.starts_with("On") || k == "Persistent" || k == "RandomizedDelaySec")
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        put(
            &mut a,
            "schedule",
            Some(schedule.join("\n")).filter(|s| !s.is_empty()),
        );
        put(&mut a, "description", get("Description"));
        put(&mut a, "file", Some(input.path.to_string()));
        return vec![a];
    }
    let is_unit = name.ends_with(".service");
    if is_unit && !text.contains("[Service]") {
        return Vec::new();
    }
    let mut a = row("linux.startup");
    let command = get(if is_unit { "ExecStart" } else { "Exec" });
    a.title = get("Name")
        .or_else(|| get("Description"))
        .or_else(|| Some(name.clone()));
    let title = a.title.clone();
    put(&mut a, "name", title);
    put(&mut a, "command", command);
    put(
        &mut a,
        "description",
        get("Comment").or_else(|| get("Description")),
    );
    put(
        &mut a,
        "type",
        Some(
            if is_unit {
                if lower.contains("/.config/systemd/user/") {
                    "systemd unit (user)"
                } else {
                    "systemd unit"
                }
            } else if lower.contains("/etc/xdg/") {
                "system autostart"
            } else {
                "user autostart"
            }
            .into(),
        ),
    );
    put(&mut a, "user", get("User"));
    put(
        &mut a,
        "disabled",
        yes(
            get("Hidden").is_some_and(|v| v.eq_ignore_ascii_case("true"))
                || get("X-GNOME-Autostart-enabled")
                    .is_some_and(|v| v.eq_ignore_ascii_case("false")),
        ),
    );
    put(&mut a, "file", Some(input.path.to_string()));
    vec![a]
}

// --- thumbnails ------------------------------------------------------------------------------------

/// The size, and the text chunks, of a PNG (read up to its first image data).
fn png_info(b: &[u8]) -> Option<((u32, u32), HashMap<String, String>)> {
    if b.get(..8)? != [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a] {
        return None;
    }
    let mut at = 8usize;
    let mut size = (0, 0);
    let mut text = HashMap::new();
    while at + 12 <= b.len() {
        let len = u32::from_be_bytes(b[at..at + 4].try_into().ok()?) as usize;
        let kind = &b[at + 4..at + 8];
        let data = b.get(at + 8..at + 8 + len)?;
        match kind {
            b"IHDR" if len >= 8 => {
                size = (
                    u32::from_be_bytes(data[0..4].try_into().ok()?),
                    u32::from_be_bytes(data[4..8].try_into().ok()?),
                );
            }
            b"tEXt" => {
                if let Some(z) = data.iter().position(|&c| c == 0) {
                    // Latin-1.
                    let value: String = data[z + 1..].iter().map(|&c| char::from(c)).collect();
                    text.insert(String::from_utf8_lossy(&data[..z]).into_owned(), value);
                }
            }
            b"iTXt" => {
                // keyword NUL, compression flag, method, language NUL, translated NUL, text.
                if let Some(z) = data.iter().position(|&c| c == 0) {
                    let rest = data.get(z + 3..).unwrap_or_default();
                    let skip = rest
                        .iter()
                        .enumerate()
                        .filter(|(_, &c)| c == 0)
                        .nth(1)
                        .map(|(i, _)| i + 1);
                    if let (Some(skip), Some(0)) = (skip, data.get(z + 1)) {
                        text.insert(
                            String::from_utf8_lossy(&data[..z]).into_owned(),
                            String::from_utf8_lossy(&rest[skip..]).into_owned(),
                        );
                    }
                }
            }
            b"IDAT" | b"IEND" => break,
            _ => {}
        }
        at = at.checked_add(12)?.checked_add(len)?;
    }
    Some((size, text))
}

/// A thumbnail of the desktop's cache. The picture is not the evidence: its
/// text chunks are -- the file it shows (`Thumb::URI`), that file's date and size
/// when the thumbnail was made, and the thumbnail's own date (when a file manager
/// first showed the file). It outlives the file, and a `fail/` entry says the
/// file was shown and could not be turned into a picture.
fn thumbnails(input: &Input) -> Vec<NewArtifact> {
    let len = input.source.len().min(256 * 1024);
    let Ok(bytes) = input.source.read_range(0..len) else {
        return Vec::new();
    };
    let Some(((w, h), text)) = png_info(&bytes) else {
        return Vec::new();
    };
    let Some(uri) = text.get("Thumb::URI") else {
        return Vec::new();
    };
    let path = uri_path(uri);
    let lower = input.path.to_lowercase();
    let kind = ["xx-large", "x-large", "large", "normal", "fail"]
        .iter()
        .find(|k| lower.contains(&format!("/thumbnails/{k}/")))
        .map_or("legacy", |k| *k);
    let source_mtime = text
        .get("Thumb::MTime")
        .and_then(|m| m.trim().parse::<i64>().ok())
        .and_then(crate::util::unix_seconds_text);
    let generated = modified_of(input);
    let mut a = row("linux.thumbnails");
    a.occurred = generated.clone().or_else(|| source_mtime.clone());
    a.title = Some(path.clone());
    put(&mut a, "source_path", Some(path));
    put(&mut a, "file_modified", source_mtime);
    put_number(
        &mut a,
        "source_size",
        text.get("Thumb::Size").and_then(|v| v.trim().parse().ok()),
    );
    put(&mut a, "thumbnail_kind", Some(kind.to_string()));
    put(&mut a, "generated_at", generated);
    put(
        &mut a,
        "dimensions",
        Some(format!("{w} x {h}")).filter(|_| w > 0),
    );
    put(&mut a, "mime_type", text.get("Thumb::Mimetype").cloned());
    put(&mut a, "generator", text.get("Software").cloned());
    put(&mut a, "thumbnail_file", Some(input.path.to_string()));
    vec![a]
}

// --- cleaning tools --------------------------------------------------------------------------------

/// BleachBit's `bleachbit.ini`: which cleaners the user ticked (bash history,
/// the browsers' cookies and passwords, the thumbnails...), whether it shreds,
/// which folders it wipes the free space of. The file's last write is the last
/// time the tool saved its options.
fn cleaners(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let saved = modified_of(input);
    let mut rows = Vec::new();
    let mut section = String::new();
    for l in text.trim_start_matches('\u{feff}').lines() {
        let l = l.trim();
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_string();
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        let (cleaner, option, state) = match section.as_str() {
            // `firefox.passwords = True`: a box ticked.
            "tree" if v.eq_ignore_ascii_case("true") => {
                (k.split('.').next().unwrap_or(k), k, "enabled")
            }
            "list/shred_drives" => ("shred drives", v, "wiped free space"),
            "bleachbit" if k == "shred" => (
                "settings",
                "shred files",
                if v.eq_ignore_ascii_case("true") {
                    "yes"
                } else {
                    "no"
                },
            ),
            _ => continue,
        };
        let mut a = row("linux.cleaners");
        a.occurred = saved.clone();
        a.title = Some(option.to_string());
        put(&mut a, "cleaner", Some(cleaner.to_string()));
        put(&mut a, "option", Some(option.to_string()));
        put(&mut a, "state", Some(state.to_string()));
        put(&mut a, "file_saved", saved.clone());
        put(&mut a, "file", Some(input.path.to_string()));
        rows.push(a);
    }
    rows
}

#[cfg(test)]
mod tests;
