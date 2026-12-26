//! Mozilla Thunderbird, read the way Thunderbird keeps its data.
//!
//! A *profile* is a folder (`Profiles/<8 characters>.default-release` on
//! Windows and macOS, `~/.thunderbird/<...>` on Linux, also under snap and
//! Flatpak) listed in `profiles.ini`. Its `prefs.js` holds the accounts as
//! preferences (`mail.account.accountN.server = "serverM"`,
//! `mail.server.serverM.hostname`, `mail.identity.idK.useremail`...). Each
//! account's local storage is a folder under `Mail/` (POP3, local folders,
//! feeds) or `ImapMail/` (IMAP) named for its server; a folder of messages
//! is one **mbox** file named for the folder, next to its `.msf` summary,
//! and its sub-folders are in a `<name>.sbd` directory. With the Maildir
//! store (`storeContractID` ends in `maildirstore`) a folder is a
//! directory whose messages are the files of `cur/` and `new/`.
//!
//! Each message of an mbox starts with an `X-Mozilla-Status` header (the
//! low 16 bits of the client's flags: read, replied, starred, **expunged**)
//! and `X-Mozilla-Status2` (the high bits); a message marked expunged is
//! still in the file until the folder is compacted -- the deleted messages
//! this reader shows as such.

use std::collections::{BTreeMap, HashSet};

use super::{Located, MailClient, Role};

pub struct Thunderbird;

/// Flags of `X-Mozilla-Status` / `X-Mozilla-Status2` (nsMsgMessageFlags).
pub mod flags {
    pub const READ: u32 = 0x0000_0001;
    pub const REPLIED: u32 = 0x0000_0002;
    pub const MARKED: u32 = 0x0000_0004;
    pub const EXPUNGED: u32 = 0x0000_0008;
    pub const FORWARDED: u32 = 0x0000_1000;
    pub const NEW: u32 = 0x0001_0000;
    pub const IMAP_DELETED: u32 = 0x0020_0000;

    /// The flags' names, for the list's "status" column.
    pub fn names(f: u32) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (bit, name) in [
            (READ, "read"),
            (REPLIED, "replied"),
            (FORWARDED, "forwarded"),
            (MARKED, "starred"),
            (NEW, "new"),
            (IMAP_DELETED, "imap_deleted"),
            (EXPUNGED, "expunged"),
        ] {
            if f & bit != 0 {
                out.push(name);
            }
        }
        out
    }

    /// A message the client had deleted but whose bytes are still in the
    /// folder.
    pub fn is_deleted(f: u32) -> bool {
        f & (EXPUNGED | IMAP_DELETED) != 0
    }
}

/// Files of a folder's directory that are not messages.
const NOT_A_MAILBOX: &[&str] = &[
    ".msf", ".dat", ".html", ".json", ".txt", ".tmp", ".lock", ".sqlite", ".log", ".bak", ".sbd",
];

/// A copy Thunderbird keeps while rewriting a file (`Trash.sbd.copy0`,
/// `INBOX.copy1`): not a folder of its own.
fn is_backup_copy(name: &str) -> bool {
    name.rsplit_once(".copy")
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Mozilla's other applications keep profiles named exactly like
/// Thunderbird's (`0a1b2c3d.default-release`) with the same files
/// (`prefs.js`, `logins.json`, `key4.db`): a path that says it is a browser's is
/// not a mail profile -- unless it also says Thunderbird.
fn is_other_mozilla_app(comps: &[&str]) -> bool {
    const BROWSERS: &[&str] = &[
        "firefox",
        "torbrowser",
        "tor browser",
        "waterfox",
        "librewolf",
        "palemoon",
        "pale moon",
        "icecat",
        "floorp",
    ];
    let lower: Vec<String> = comps.iter().map(|c| c.to_ascii_lowercase()).collect();
    !lower.iter().any(|c| c.contains("thunderbird"))
        && lower.iter().any(|c| BROWSERS.iter().any(|b| c.contains(b)))
}

/// Whether a `prefs.js` is a browser's and not Thunderbird's: it has the
/// browser's own preferences and none of the mail ones. (A folder that no path
/// marker places is told apart by this.)
pub fn prefs_are_a_browsers(text: &str) -> bool {
    let mail = ["mail.account", "mail.server", "mail.identity", "mailnews."]
        .iter()
        .any(|k| text.contains(k));
    !mail && text.contains("user_pref(\"browser.")
}

fn is_profile_dir(comps: &[&str]) -> bool {
    let Some(last) = comps.last() else {
        return false;
    };
    // Under a Thunderbird folder (`Thunderbird`, `.thunderbird`,
    // `org.mozilla.Thunderbird`), or named like a profile made by the
    // application: eight letters or digits, a dot, a name.
    comps
        .iter()
        .any(|c| c.to_ascii_lowercase().contains("thunderbird"))
        || last.split_once('.').is_some_and(|(id, name)| {
            id.len() == 8 && id.bytes().all(|b| b.is_ascii_alphanumeric()) && !name.is_empty()
        })
}

/// A folder's path under its server folder: every directory above the
/// last component is a `<name>.sbd` container.
fn folder_path(comps: &[&str]) -> Option<String> {
    let mut out = Vec::new();
    for (i, c) in comps.iter().enumerate() {
        if i + 1 == comps.len() {
            out.push((*c).to_string());
        } else {
            if !c.to_ascii_lowercase().ends_with(".sbd") {
                return None;
            }
            out.push(c[..c.len() - 4].to_string());
        }
    }
    (!out.is_empty()).then(|| out.join("/"))
}

impl MailClient for Thunderbird {
    fn id(&self) -> &'static str {
        "thunderbird"
    }

    fn locate(&self, path: &str, roots: &HashSet<String>) -> Option<Located> {
        let norm = path.replace('\\', "/");
        let comps: Vec<&str> = norm.split('/').filter(|c| !c.is_empty()).collect();
        let name = comps.last()?.to_ascii_lowercase();
        let located = |role, profile: usize, server: &str, folder: String| Located {
            client: "thunderbird",
            role,
            profile_root: format!("/{}", comps[..profile].join("/")),
            server_dir: server.to_string(),
            folder,
        };
        if name == "profiles.ini" && comps.len() >= 2 {
            return comps[comps.len() - 2]
                .to_ascii_lowercase()
                .contains("thunderbird")
                .then(|| located(Role::ProfileList, comps.len() - 1, "", String::new()));
        }
        let is_root = |upto: usize| {
            !is_other_mozilla_app(&comps[..upto])
                && (is_profile_dir(&comps[..upto])
                    || roots.contains(&format!("/{}", comps[..upto].join("/"))))
        };
        if name == "logins.json" && is_root(comps.len() - 1) {
            return Some(located(Role::Logins, comps.len() - 1, "", String::new()));
        }
        // Before Firefox 58 / Thunderbird 58: the logins in `signons.sqlite`,
        // the key in `key3.db` (Berkeley DB).
        if name == "signons.sqlite" && is_root(comps.len() - 1) {
            return Some(located(Role::Logins, comps.len() - 1, "", String::new()));
        }
        if (name == "key4.db" || name == "key3.db") && is_root(comps.len() - 1) {
            return Some(located(Role::KeyDb, comps.len() - 1, "", String::new()));
        }
        // The calendar: `calendar-data/{local,cache}.sqlite` and the copies
        // Thunderbird keeps in `calendar-data/backup/`.
        if name.ends_with(".sqlite") {
            if let Some(i) = comps
                .iter()
                .position(|c| c.eq_ignore_ascii_case("calendar-data"))
            {
                let after = &comps[i + 1..];
                let copy = match after {
                    [_] if name == "local.sqlite" => Some("local"),
                    [_] if name == "cache.sqlite" => Some("cache"),
                    [_] if name == "deleted.sqlite" => Some("deleted"),
                    [dir, _] if dir.eq_ignore_ascii_case("backup") => Some("backup"),
                    _ => None,
                };
                if let Some(copy) = copy.filter(|_| is_root(i)) {
                    return Some(located(Role::Calendar, i, "", copy.to_string()));
                }
            }
        }
        // The OpenPGP keyrings of the profile (Thunderbird 78 and later, and
        // Enigmail's before): the keys it holds, secret and public.
        let keyring = match name.as_str() {
            "secring.gpg" | "secring.gpg.old" => Some("secret"),
            "pubring.gpg" | "pubring.gpg.old" => Some("public"),
            _ => None,
        };
        if let Some(kind) = keyring.filter(|_| is_root(comps.len() - 1)) {
            return Some(located(
                Role::PgpKeys,
                comps.len() - 1,
                "",
                kind.to_string(),
            ));
        }
        if name == "prefs.js" && is_root(comps.len() - 1) {
            return Some(located(Role::Settings, comps.len() - 1, "", String::new()));
        }
        // `<profile>/Mail/<server>/...` or `<profile>/ImapMail/<server>/...`.
        let store = comps.iter().enumerate().find_map(|(i, c)| {
            let l = c.to_ascii_lowercase();
            ((l == "mail" || l == "imapmail") && is_root(i)).then_some(i)
        })?;
        let rest = &comps[store + 1..];
        if rest.len() < 2 {
            return None;
        }
        // `Feeds.sbd` beside the account folder `Feeds` is that account's
        // own subfolder container (an older layout): the same account.
        let server = rest[0]
            .get(..rest[0].len().saturating_sub(4))
            .filter(|_| rest[0].to_ascii_lowercase().ends_with(".sbd"))
            .unwrap_or(rest[0]);
        let inside = &rest[1..];
        // Maildir: `<folder>/cur/<message>` and `<folder>/new/<message>`.
        if inside.len() >= 3 {
            let kind = inside[inside.len() - 2].to_ascii_lowercase();
            if kind == "cur" || kind == "new" {
                let folder = folder_path(&inside[..inside.len() - 2])?;
                return Some(located(Role::MaildirMessage, store, server, folder));
            }
        }
        if name.ends_with(".msf") {
            let mut inside = inside.to_vec();
            let last = inside.pop()?;
            let stem = &last[..last.len() - 4];
            if stem.is_empty() {
                return None;
            }
            inside.push(stem);
            let folder = folder_path(&inside)?;
            return Some(located(Role::FolderIndex, store, server, folder));
        }
        if NOT_A_MAILBOX.iter().any(|s| name.ends_with(s))
            || name.starts_with('.')
            || is_backup_copy(&name)
        {
            return None;
        }
        let folder = folder_path(inside)?;
        Some(located(Role::Mailbox, store, server, folder))
    }
}

/// A folder's special role, from its name (Thunderbird's own names and the
/// usual localized ones).
pub fn special_folder(name: &str) -> Option<&'static str> {
    Some(match name.to_lowercase().as_str() {
        "inbox" | "boîte de réception" | "boite de reception" => "inbox",
        "drafts" | "brouillons" | "draft" => "drafts",
        "sent" | "sent items" | "sent mail" | "envoyés" | "envoyes" | "éléments envoyés" => {
            "sent"
        }
        "trash" | "corbeille" | "deleted items" | "deleted messages" => "trash",
        "junk" | "spam" | "bulk mail" | "courrier indésirable" => "junk",
        "templates" | "modèles" | "modeles" => "templates",
        "archives" | "archive" => "archives",
        "unsent messages" | "outbox" => "outbox",
        _ => return None,
    })
}

// ---- prefs.js ----------------------------------------------------------------

/// The `user_pref("key", value);` lines of a `prefs.js`, values as text.
pub fn parse_prefs(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("user_pref(") else {
            continue;
        };
        let Some((key, after)) = quoted(rest) else {
            continue;
        };
        let after = after.trim_start().strip_prefix(',').unwrap_or(after).trim();
        let value = if let Some((v, _)) = quoted(after) {
            v
        } else {
            after
                .trim_end_matches(';')
                .trim_end_matches(')')
                .trim()
                .to_string()
        };
        out.insert(key, value);
    }
    out
}

/// A JavaScript string literal at the start of `s`, and what follows it.
fn quoted(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    let quote = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let mut out = String::new();
    let mut chars = s[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c == quote => return Some((out, &s[1 + i + 1..])),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                digits @ ('u' | 'x') => {
                    let n = if digits == 'u' { 4 } else { 2 };
                    let hex: String = (0..n).filter_map(|_| chars.next().map(|x| x.1)).collect();
                    out.push(
                        u32::from_str_radix(&hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or('\u{FFFD}'),
                    );
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Identity {
    pub key: String,
    pub email: String,
    pub name: String,
    pub reply_to: String,
    pub organization: String,
    /// The outgoing server (`hostname:port`), when named.
    pub smtp: String,
    /// Its `mail.smtpserver.<key>.*` preferences, as stored (the default
    /// outgoing server when the identity names none).
    pub smtp_key: String,
    pub smtp_settings: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Account {
    /// `account1`.
    pub key: String,
    pub server_key: String,
    /// The name shown in the folder pane.
    pub name: String,
    /// `imap`, `pop3`, `none` (local folders), `rss`, `nntp`, `movemail`.
    pub kind: String,
    pub hostname: String,
    pub port: Option<u16>,
    pub username: String,
    /// The folder under `Mail/` or `ImapMail/` holding its messages.
    pub server_dir: String,
    /// `mbox` or `maildir`.
    pub store: String,
    /// `none`, `starttls`, `ssl` (the connection security).
    pub security: String,
    /// Every other `mail.server.serverM.*` preference, as stored.
    pub settings: BTreeMap<String, String>,
    pub identities: Vec<Identity>,
}

fn base_name(p: &str) -> String {
    p.rsplit(['/', '\\']).next().unwrap_or_default().to_string()
}

/// The accounts a profile's preferences define.
pub fn accounts(prefs: &BTreeMap<String, String>) -> Vec<Account> {
    let get = |k: &str| prefs.get(k).cloned().unwrap_or_default();
    let list = |s: String| -> Vec<String> {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    };
    let mut keys = list(get("mail.accountmanager.accounts"));
    // An account whose key is missing from the list is still an account.
    for k in prefs.keys() {
        if let Some(rest) = k.strip_prefix("mail.account.") {
            if let Some((key, "server")) = rest.split_once('.') {
                if !keys.iter().any(|x| x == key) {
                    keys.push(key.to_string());
                }
            }
        }
    }
    let mut out = Vec::new();
    for key in keys {
        let server_key = get(&format!("mail.account.{key}.server"));
        if server_key.is_empty() {
            continue;
        }
        let sp = format!("mail.server.{server_key}.");
        let s = |name: &str| get(&format!("{sp}{name}"));
        let hostname = s("hostname");
        let kind = s("type");
        // `directory-rel` is `[ProfD]ImapMail/imap.example.org`.
        let server_dir = [s("directory-rel"), s("directory")]
            .iter()
            .find(|d| !d.is_empty())
            .map(|d| base_name(d))
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| match kind.as_str() {
                "none" => "Local Folders".to_string(),
                _ => hostname.clone(),
            });
        let security = match s("socketType").as_str() {
            "1" | "2" => "starttls",
            "3" => "ssl",
            "0" | "" => "none",
            other => other,
        }
        .to_string();
        let settings = prefs
            .iter()
            .filter_map(|(k, v)| k.strip_prefix(&sp).map(|n| (n.to_string(), v.clone())))
            .collect();
        let identities = list(get(&format!("mail.account.{key}.identities")))
            .into_iter()
            .map(|id| {
                let ip = format!("mail.identity.{id}.");
                let i = |n: &str| get(&format!("{ip}{n}"));
                let mut smtp_key = i("smtpServer");
                if smtp_key.is_empty() {
                    smtp_key = get("mail.smtp.defaultserver");
                }
                let smtp_prefix = format!("mail.smtpserver.{smtp_key}.");
                let smtp_settings: BTreeMap<String, String> = if smtp_key.is_empty() {
                    BTreeMap::new()
                } else {
                    prefs
                        .iter()
                        .filter_map(|(k, v)| {
                            k.strip_prefix(&smtp_prefix)
                                .map(|n| (n.to_string(), v.clone()))
                        })
                        .collect()
                };
                let smtp = if smtp_key.is_empty() {
                    String::new()
                } else {
                    let host = get(&format!("mail.smtpserver.{smtp_key}.hostname"));
                    let port = get(&format!("mail.smtpserver.{smtp_key}.port"));
                    if port.is_empty() {
                        host
                    } else {
                        format!("{host}:{port}")
                    }
                };
                Identity {
                    email: i("useremail"),
                    name: i("fullName"),
                    reply_to: i("reply_to"),
                    organization: i("organization"),
                    smtp,
                    smtp_key,
                    smtp_settings,
                    key: id,
                }
            })
            .collect();
        out.push(Account {
            name: s("name"),
            port: s("port").parse().ok(),
            username: s("userName"),
            store: if s("storeContractID")
                .to_ascii_lowercase()
                .contains("maildir")
            {
                "maildir".into()
            } else {
                "mbox".into()
            },
            kind,
            security,
            key,
            server_key,
            hostname,
            server_dir,
            settings,
            identities,
        });
    }
    out
}

// ---- profiles.ini ------------------------------------------------------------

/// A profile `profiles.ini` lists.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ListedProfile {
    pub name: String,
    /// Relative to `profiles.ini`'s folder, or absolute.
    pub path: String,
    pub is_default: bool,
}

pub fn parse_profiles_ini(text: &str) -> Vec<ListedProfile> {
    let mut out: Vec<ListedProfile> = Vec::new();
    let mut in_profile = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_profile = line.to_ascii_lowercase().starts_with("[profile");
            if in_profile {
                out.push(ListedProfile::default());
            }
        } else if in_profile {
            if let (Some((k, v)), Some(p)) = (line.split_once('='), out.last_mut()) {
                match k.trim().to_ascii_lowercase().as_str() {
                    "name" => p.name = v.trim().to_string(),
                    "path" => p.path = v.trim().replace('\\', "/"),
                    "default" => p.is_default = v.trim() == "1",
                    _ => {}
                }
            }
        }
    }
    out.retain(|p| !p.path.is_empty());
    out
}

/// A saved login of the profile (`logins.json`): where it is used and when.
/// The user name and the password are stored encrypted (`key4.db`, see
/// [`super::nss`]): kept as they are, decrypted on demand.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Login {
    /// `imap://imap.example.org`, `smtp://smtp.example.org`...
    pub hostname: String,
    /// UTC `YYYY-MM-DD HH:MM:SS`, from the milliseconds the file holds.
    pub created: Option<String>,
    pub last_used: Option<String>,
    pub password_changed: Option<String>,
    pub times_used: Option<u64>,
    /// `encryptedUsername` / `encryptedPassword`, base64 as the file has them.
    pub encrypted_username: Option<String>,
    pub encrypted_password: Option<String>,
}

/// The logins of a legacy `signons.sqlite` (`moz_logins`): the same fields
/// as `logins.json`, times in milliseconds too.
pub fn read_signons(db: &crate::sqlite::Database) -> Vec<Login> {
    use crate::sqlite::{table_columns, Value};
    let Ok(Some(table)) = db.table("moz_logins") else {
        return Vec::new();
    };
    let cols = table_columns(&table.sql);
    let col = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let (host, created, used, changed, times) = (
        col("hostname"),
        col("timeCreated"),
        col("timeLastUsed"),
        col("timePasswordChanged"),
        col("timesUsed"),
    );
    let (user, pass) = (col("encryptedUsername"), col("encryptedPassword"));
    let mut out = Vec::new();
    db.read(&table, &mut |_, values| {
        let at = |i: Option<usize>| i.and_then(|i| values.get(i));
        let when = |i: Option<usize>| {
            at(i)
                .and_then(Value::as_int)
                .filter(|ms| *ms > 0)
                .and_then(|ms| crate::dates::text(ms / 1000))
        };
        let text = |i: Option<usize>| {
            at(i)
                .and_then(Value::as_text)
                .filter(|s| !s.is_empty() && s.len() <= 64 * 1024)
                .map(str::to_string)
        };
        out.push(Login {
            hostname: at(host)
                .and_then(Value::as_text)
                .unwrap_or_default()
                .to_string(),
            created: when(created),
            last_used: when(used),
            password_changed: when(changed),
            times_used: at(times)
                .and_then(Value::as_int)
                .and_then(|n| u64::try_from(n).ok()),
            encrypted_username: text(user),
            encrypted_password: text(pass),
        });
        out.len() < 10_000
    });
    out
}

/// The logins a `logins.json` lists; a damaged file gives none.
pub fn parse_logins(text: &str) -> Vec<Login> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let when = |l: &serde_json::Value, k: &str| {
        l.get(k)
            .and_then(serde_json::Value::as_i64)
            .filter(|ms| *ms > 0)
            .and_then(|ms| crate::dates::text(ms / 1000))
    };
    let text = |l: &serde_json::Value, k: &str| {
        l.get(k)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 64 * 1024)
            .map(str::to_string)
    };
    v.get("logins")
        .and_then(serde_json::Value::as_array)
        .map(|all| {
            all.iter()
                .take(10_000)
                .map(|l| Login {
                    hostname: l
                        .get("hostname")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    created: when(l, "timeCreated"),
                    last_used: when(l, "timeLastUsed"),
                    password_changed: when(l, "timePasswordChanged"),
                    times_used: l.get("timesUsed").and_then(serde_json::Value::as_u64),
                    encrypted_username: text(l, "encryptedUsername"),
                    encrypted_password: text(l, "encryptedPassword"),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
