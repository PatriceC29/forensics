//! Proton Mail for iOS (`ch.protonmail.protonmail`): the messages of `ProtonMail.sqlite`, the Core Data store
//! of its app group -- **opened with the application's main key** from the phone's keychain
//! (`mail::proton`): the subjects, the people, the attachments' names, and the bodies (OpenPGP messages
//! to the account's address keys, which the app group's preferences hold with their passphrase).
//!
//! - `ZMESSAGE`: `ZTIME` (seconds since 2001 UTC), `ZFLAGS` (bit 0 received, bit 1 sent), `ZUNREAD`,
//!   `ZMESSAGEID`, `ZCONVERSATIONID`, `ZBODY` (armored), and, locked: `ZTITLE`, `ZSENDER` (JSON: `Name`,
//!   `Address`), `ZTOLIST`, `ZCCLIST`, `ZBCCLIST` (JSON arrays);
//! - `ZATTACHMENT`: `ZMESSAGE`, `ZFILESIZE`, locked `ZFILENAME`, `ZMIMETYPE`.
//!
//! The main key is found where the extraction keeps the keychain: Cellebrite's
//! `extra/KeychainDump/backup_keychain_v2.plist` beside `filesystem*/`, or an encrypted backup's (written out by
//! its volume). Without it -- or with a PIN, which wraps the key -- the rows say the messages are locked.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{open_sqlite, put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::DataSource;
use crate::mail::{pgp, proton};
use crate::sqlite::rows::{blob, int, real, table_rows_up_to, text};

/// Rows read at most.
const MAX_ROWS: usize = 500_000;
/// A body's characters kept.
const MAX_BODY: usize = 64_000;
/// A keychain read at most.
const MAX_KEYCHAIN: u64 = 64 << 20;
const COCOA: f64 = 978_307_200.0;

/// Whether `path` is Proton Mail's store.
pub fn is_store(lower: &str) -> bool {
    lower.ends_with("/protonmail.sqlite") && lower.contains("/containers/shared/appgroup/")
}

pub(super) fn whole(s: &Arc<dyn DataSource>, max: u64) -> Option<Vec<u8>> {
    (s.len() <= max)
        .then(|| s.read_range(0..s.len()).ok())
        .flatten()
}

/// The app group's folder (where the store is).
fn group_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Where the keychain may be, as paths of the volume.
pub(super) fn keychain_paths(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    // Cellebrite: `<extraction>/filesystem<n>/...`, the keychain in `<extraction>/extra/KeychainDump/`.
    let lower = path.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find("/filesystem") {
        let at = from + at;
        out.push(format!(
            "{}/extra/KeychainDump/backup_keychain_v2.plist",
            &path[..at]
        ));
        from = at + 1;
    }
    out.push("/_Backup/Keychain-backup (decrypted).json".into());
    out.push("/_Backup/keychain-backup (decrypted).json".into());
    // Whatever its name (GrayKey's has the phone's UDID).
    out.push(crate::messenger::ios_keychain::BESIDE.into());
    out
}

/// The main key of the application, from the keychain the extraction keeps.
fn main_key(input: &Input) -> Option<Vec<u8>> {
    keychain_paths(input.path).into_iter().find_map(|p| {
        let bytes = whole(&(input.sibling)(&p)?, MAX_KEYCHAIN)?;
        crate::messenger::ios_keychain::secret(
            &bytes,
            proton::KEYCHAIN_GROUP,
            proton::MAIN_KEY_ACCOUNT,
            Some(32),
        )
    })
}

/// A list of people (`[{"Address":…,"Name":…}]`), or one (`{"Address":…}`), as `name <address>`.
fn people(json: Option<String>) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&json?).ok()?;
    let one = |p: &serde_json::Value| -> Option<String> {
        let a = p.get("Address")?.as_str()?;
        let n = p
            .get("Name")
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty() && *n != a);
        Some(match n {
            Some(n) => format!("{n} <{a}>"),
            None => a.to_string(),
        })
    };
    let list: Vec<String> = match &v {
        serde_json::Value::Array(a) => a.iter().filter_map(one).collect(),
        p => one(p).into_iter().collect(),
    };
    (!list.is_empty()).then(|| list.join(", "))
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_sqlite(input)?;
    let key = main_key(input);
    let prefs = (input.sibling)(&format!(
        "{}/Library/Preferences/group.ch.protonmail.protonmail.plist",
        group_of(input.path)
    ))
    .and_then(|s| whole(&s, 16 << 20));
    let keys = key
        .as_ref()
        .zip(prefs.as_ref())
        .and_then(|(k, p)| proton::keys(p, k));
    let open =
        |cell: Option<&[u8]>| -> Option<String> { proton::unlock_string(cell?, key.as_deref()?) };
    let mut attachments: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for r in table_rows_up_to(&db, "ZATTACHMENT", Some("Z_PK"), MAX_ROWS) {
        let Some(m) = int(&r, "ZMESSAGE") else {
            continue;
        };
        let name = open(blob(&r, "ZFILENAME")).unwrap_or_else(|| "(locked)".into());
        let mime = open(blob(&r, "ZMIMETYPE"));
        let size = int(&r, "ZFILESIZE")
            .map(|s| format!(", {s} bytes"))
            .unwrap_or_default();
        let mime = mime.map(|m| format!(", {m}")).unwrap_or_default();
        attachments
            .entry(m)
            .or_default()
            .push(format!("{name}{mime}{size}"));
    }
    let publics = pgp::PublicRing::default();
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "ZMESSAGE", Some("Z_PK"), MAX_ROWS) {
        let mut a = row("ios.proton_mail");
        let when = real(&r, "ZTIME")
            .filter(|t| t.is_finite() && *t > 0.0)
            .and_then(|t| crate::messenger::utc_millis(Some(((t + COCOA) * 1000.0) as i64)));
        a.occurred = when.clone();
        let subject = open(blob(&r, "ZTITLE"));
        a.title = subject.clone();
        put(&mut a, "subject", subject);
        put(&mut a, "mail_time", when);
        let flags = int(&r, "ZFLAGS").unwrap_or(0);
        let direction = match (flags & 1 != 0, flags & 2 != 0) {
            (_, true) => "sent",
            (true, false) => "received",
            _ => "unknown",
        };
        put(&mut a, "direction", Some(direction.into()));
        put(&mut a, "sender", people(open(blob(&r, "ZSENDER"))));
        put(&mut a, "recipients", people(open(blob(&r, "ZTOLIST"))));
        put(&mut a, "cc", people(open(blob(&r, "ZCCLIST"))));
        put(&mut a, "bcc", people(open(blob(&r, "ZBCCLIST"))));
        put(
            &mut a,
            "unread",
            (int(&r, "ZUNREAD") == Some(1)).then(|| "yes".into()),
        );
        put_number(&mut a, "size", int(&r, "ZSIZE"));
        if let Some(list) = int(&r, "Z_PK").and_then(|pk| attachments.get(&pk)) {
            put(&mut a, "attachments", Some(list.join("; ")));
        }
        let body = text(&r, "ZBODY").filter(|b| !b.is_empty());
        let (state, words) = match (&body, &keys) {
            (None, _) => ("not downloaded to the phone".to_string(), None),
            (Some(b), _) if !b.contains("BEGIN PGP MESSAGE") => ("as kept".into(), Some(b.clone())),
            (Some(_), None) if key.is_none() => (
                "OpenPGP message: the application's main key is not in the case's keychain (or a PIN protects it)".into(),
                None,
            ),
            (Some(_), None) => ("OpenPGP message: the account's keys were not found".into(), None),
            (Some(b), Some(k)) => match k.ring.decrypt(b.as_bytes(), &[], &publics) {
                Ok(d) => (
                    "OpenPGP message, opened with the account's key".into(),
                    Some(String::from_utf8_lossy(&d.plaintext).into_owned()),
                ),
                Err(e) => (format!("OpenPGP message, not opened ({e:?})"), None),
            },
        };
        put(&mut a, "body_state", Some(state));
        let words = words.map(|w| {
            if w.contains("</") || w.contains("<br") {
                crate::messenger::truth_social::html_text(&w)
            } else {
                w
            }
        });
        put(
            &mut a,
            "body",
            words.map(|w| w.chars().take(MAX_BODY).collect()),
        );
        put(&mut a, "message_id", text(&r, "ZMESSAGEID"));
        rows.push(a);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
