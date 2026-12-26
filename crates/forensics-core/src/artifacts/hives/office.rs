//! Microsoft Office, per user (`NTUSER.DAT\Software\Microsoft\Office\<version>\
//! <application>`): the files and folders each application opened -- with the
//! time of the opening -- and the documents the user agreed to edit or run
//! the content of, leaving Protected View.

use super::{put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le32, le64};
use crate::registry::Key;

const OFFICE: &str = "Software\\Microsoft\\Office";

/// The Office versions and applications of the hive: `(version key, application key)`
/// -- `16.0\Word`. A key that is not an application (`Common`, `Registration`,
/// `ClickToRun`...) simply has no `File MRU` below it.
fn applications(c: &Ctx) -> Vec<(Key, Key)> {
    let Some(root) = c.hive.key(OFFICE) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for version in c.hive.subkeys(&root) {
        // `16.0`, `15.0`, `12.0`... (`Common`, `ClickToRun` are not versions).
        if !version
            .name
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit())
        {
            continue;
        }
        for app in c.hive.subkeys(&version) {
            out.push((version.clone(), app));
        }
    }
    out
}

/// `[F00000000][T01DA1747C66D0000][O00000000]*C:\Users\a\x.docx`: the opening
/// time (a FILETIME in hexadecimal) and the path.
fn parse_item(text: &str) -> Option<(Option<String>, String)> {
    let rest = text.strip_prefix("[F")?;
    let (_, rest) = rest.split_once(']')?;
    let rest = rest.strip_prefix("[T")?;
    let (time, rest) = rest.split_once(']')?;
    let time = u64::from_str_radix(time, 16).ok().and_then(filetime_utc);
    let (_, path) = rest.split_once('*')?;
    Some((time, path.to_string()))
}

/// What Office remembers opening: `File MRU` (files) and `Place MRU`
/// (folders), in the application's key (Office 2010-2013, and local
/// accounts) and under each signed-in account (`User MRU\<id>`: Office 2013
/// and later), most recent first.
pub(super) fn recent(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for (version, app) in applications(c) {
        let base = format!("{OFFICE}\\{}\\{}", version.name, app.name);
        // (list key, account) pairs.
        let mut lists = vec![(app.clone(), String::new())];
        if let Some(users) = c.hive.subkey(&app, "User MRU") {
            for account in c.hive.subkeys(&users) {
                lists.push((account.clone(), account.name.clone()));
            }
        }
        for (parent, account) in lists {
            let parent_path = if account.is_empty() {
                base.clone()
            } else {
                format!("{base}\\User MRU\\{account}")
            };
            for (list, what) in [("File MRU", "file"), ("Place MRU", "folder")] {
                let Some(key) = c.hive.subkey(&parent, list) else {
                    continue;
                };
                let mut items: Vec<(u64, String, String)> = c
                    .hive
                    .values(&key)
                    .into_iter()
                    .filter_map(|v| {
                        let n: u64 = v.name.strip_prefix("Item ")?.trim().parse().ok()?;
                        Some((n, v.name.clone(), v.as_string()?))
                    })
                    .collect();
                items.sort();
                for (n, name, text) in items {
                    let Some((opened, path)) = parse_item(&text) else {
                        continue;
                    };
                    let mut row = c.row("office.recent", &format!("{parent_path}\\{list}"), &key);
                    row.occurred = opened.clone();
                    row.origin_locator = Some(format!("{}\\{parent_path}\\{list}\\{name}", c.name));
                    row.title = Some(path.clone());
                    put(&mut row, "application", Some(app.name.clone()));
                    put(&mut row, "version", Some(version.name.clone()));
                    put(&mut row, "entry_type", Some(what));
                    put(&mut row, "path", Some(path));
                    put(&mut row, "last_opened", opened);
                    put(&mut row, "position", Some(n));
                    put(
                        &mut row,
                        "account",
                        Some(account.clone()).filter(|a| !a.is_empty()),
                    );
                    rows.push(row);
                }
            }
        }
    }
    rows
}

/// Trust Records: a document opened from outside (the web, a mail) that the
/// user took out of Protected View -- by "Enable Editing" or "Enable
/// Content" (macros). 24 bytes: the FILETIME of the click, then flags whose
/// last dword says what was enabled (1: editing; `0x7FFFFFFF`: content too).
pub(super) fn trusted(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for (version, app) in applications(c) {
        let path = format!(
            "{OFFICE}\\{}\\{}\\Security\\Trusted Documents\\TrustRecords",
            version.name, app.name
        );
        let Some(key) = c.hive.key(&path) else {
            continue;
        };
        for v in c.hive.values(&key) {
            let Some(when) = le64(&v.data, 0).and_then(filetime_utc) else {
                continue;
            };
            let flags = v.data.len().checked_sub(4).and_then(|at| le32(&v.data, at));
            let trust = match flags {
                Some(1) => "editing enabled".to_string(),
                Some(0x7FFF_FFFF) => "editing and content enabled".to_string(),
                Some(f) => format!("flags 0x{f:08X}"),
                None => String::new(),
            };
            // `%20` and its kind, as the registry stores a path.
            let document = crate::util::percent_decode(&v.name, false);
            let mut row = c.row("office.trusted", &path, &key);
            row.occurred = Some(when.clone());
            row.origin_locator = Some(format!("{}\\{path}\\{}", c.name, v.name));
            row.title = Some(document.clone());
            put(&mut row, "application", Some(app.name.clone()));
            put(&mut row, "version", Some(version.name.clone()));
            put(&mut row, "path", Some(document));
            put(&mut row, "trusted_on", Some(when));
            put(&mut row, "trust", Some(trust).filter(|t| !t.is_empty()));
            rows.push(row);
        }
    }
    rows
}
