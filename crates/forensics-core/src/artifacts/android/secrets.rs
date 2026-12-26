//! What Cellebrite took from the phone's protected storage, beside its files (`extra/Secrets/secrets.json`,
//! next to `Dump/`), and the store of the phone one of these secrets opens.
//!
//! The file is a list, an element for each script the tool ran on the phone: `app` (a package),
//! `script_title`, `user_id` (the Android user) and `script_output`, a list of `{payload}` whose values are
//! the secrets by name, some in a map of their own (`BackupKeys`: a package -> the key its backup at Google is
//! encrypted with). Those of the one real file seen are all keys, in hexadecimal; anything else is listed as it
//! is.
//!
//! **Samsung's network diagnostics** (`com.samsung.android.networkdiagnostic`) keep what the phone measured of
//! the network with its position in `NetworkDiagnostic_Database_Secure`: SQLCipher in the layout of its version
//! 3, 4 096-byte pages, whose passphrase is the secret's bytes (PBKDF2-HMAC-SHA-1, 4 000 rounds). Checked on a
//! real Samsung (Android 13), **whose tables of measurements were empty**: the columns read are those the
//! tables declare, no value of theirs has been seen.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::Value as Json;

use super::super::held;
use super::{millis, put, row, seconds, whole_file, Input, MAX_ROWS};
use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::{memory::BytesSource, DataSource};
use crate::sqlite::cipher::Cipher;
use crate::sqlite::rows::{each_row, int, real, text, Row};
use crate::sqlite::{Database, Value};

const MAX_FILE: u64 = 64 << 20;
const NETWORK: &str = "com.samsung.android.networkdiagnostic";
const ROUNDS: u32 = 4_000;
const PAGE_SIZE: usize = 4_096;
/// Keys tried on the database at most.
const MAX_KEYS: usize = 16;
/// Characters of a value kept (a measurement's cells are bytes).
const MAX_VALUE: usize = 4_096;
/// Secrets listed at most, and characters of the names each comes with: a file is as many secrets as it has values.
const MAX_SECRETS: usize = 200_000;
const MAX_NAME: usize = 512;

struct Secret {
    application: String,
    script: String,
    user: Option<i64>,
    name: String,
    value: String,
}

fn secrets_of(input: &Input) -> Option<Vec<Secret>> {
    let bytes = whole_file(input, MAX_FILE)?;
    let (mut out, mut more) = (Vec::new(), false);
    // The tool leaves an empty file when it took nothing.
    if bytes.trim_ascii().is_empty() {
        return Some(out);
    }
    let doc: Json = serde_json::from_slice(&bytes).ok()?;
    for script in doc.as_array()? {
        let said = |k: &str| held(script[k].as_str().unwrap_or_default(), MAX_NAME);
        let (application, title) = (said("app"), said("script_title"));
        let outputs = script["script_output"].as_array().into_iter().flatten();
        for payload in outputs.filter_map(|o| o.get("payload")) {
            named_values(payload, "", &mut |name, value| {
                if out.len() < MAX_SECRETS {
                    out.push(Secret {
                        application: application.clone(),
                        script: title.clone(),
                        user: script["user_id"].as_i64(),
                        name: name.to_string(),
                        value,
                    });
                } else {
                    more = true;
                }
            });
        }
    }
    if more {
        crate::job::left_out(format!("only its first {MAX_SECRETS} secrets were read"));
    }
    Some(out)
}

/// Hands `f` each plain value of `json` under the names that lead to it.
fn named_values(json: &Json, name: &str, f: &mut dyn FnMut(&str, String)) {
    match json {
        Json::Object(map) => {
            for (key, value) in map {
                let name = match name {
                    "" => held(key, MAX_NAME),
                    above => held(&format!("{above} / {key}"), MAX_NAME),
                };
                named_values(value, &name, f);
            }
        }
        Json::Array(values) => values.iter().for_each(|v| named_values(v, name, f)),
        Json::Null => {}
        Json::String(s) => f(name, s.clone()),
        other => f(name, other.to_string()),
    }
}

/// 16 bytes or more in hexadecimal.
fn is_hex(value: &str) -> bool {
    value.len() >= 32
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Secret {
    /// Whether it is a key, no password to try on something else: its names say so (`BackupKeys / …`), or its digits
    /// do when its own name does not call it a password.
    fn is_key(&self) -> bool {
        let name = self.name.to_lowercase();
        let own = name.rsplit(" / ").next().unwrap_or_default();
        let password = ["password", "passphrase", "passcode", "passwd"];
        !password.iter().any(|word| own.contains(word))
            && (name.contains("key") || is_hex(&self.value))
    }
}

pub(super) fn secrets(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let secrets = secrets_of(input).ok_or("not the secrets of an extraction")?;
    let mut seen: HashMap<String, usize> = HashMap::new();
    let rows = secrets.into_iter().map(|s| {
        let mut a = row("android.extraction_secrets");
        a.title = Some(s.name.clone());
        a.user = s.user.map(|u| u.to_string());
        // Two applications, two users have a secret of the same name.
        let user = a.user.as_deref().unwrap_or("-");
        let place = [user, &s.application, &s.script, &s.name].join(" / ");
        let nth = seen.entry(place.clone()).or_default();
        *nth += 1;
        a.origin_locator = Some(match nth {
            1 => place,
            n => format!("{place} [{n}]"),
        });
        let column = if s.is_key() { "secret_data" } else { "secret" };
        put(&mut a, "application", Some(s.application));
        put(&mut a, "name", Some(s.name));
        put(&mut a, column, Some(s.value));
        put(&mut a, "description", Some(s.script));
        a
    });
    Ok(rows.collect())
}

/// The database opened with a secret the extraction holds for its application.
fn open_network(input: &Input) -> Option<Database> {
    // The `Dump` nearest the file is the extraction's.
    let lower = input.path.to_ascii_lowercase();
    let (path, source) = lower.rmatch_indices("/dump/").find_map(|(at, _)| {
        let path = format!("{}/extra/Secrets/secrets.json", &input.path[..at]);
        let source = (input.sibling)(&path)?;
        Some((path, source))
    })?;
    let secrets = secrets_of(&Input {
        path: &path,
        source,
        sibling: input.sibling,
    })?;
    let mut keys: Vec<&Secret> = secrets
        .iter()
        .filter(|s| s.application == NETWORK && is_hex(&s.value))
        .collect();
    // Each once, the ones of the file's own user first.
    let user = super::user_of(input.path).and_then(|u| u.parse().ok());
    keys.sort_by_key(|s| s.user != user);
    let mut seen = HashSet::new();
    keys.retain(|s| seen.insert(&s.value));
    let file = input.path.rsplit('/').next().unwrap_or("");
    let wal = (input.sibling)(&format!("{file}-wal"));
    keys.into_iter().take(MAX_KEYS).find_map(|s| {
        let key = crate::search::parse_hex_pattern(&s.value).ok()?;
        let database = input.source.as_ref();
        let cipher = Cipher::open_passphrase_v3(database, &key, ROUNDS, PAGE_SIZE).ok()?;
        let wal = wal
            .as_deref()
            .and_then(|w| cipher.wal_source(w))
            .map(|w| Arc::new(BytesSource::new(w)) as Arc<dyn DataSource>);
        Database::open(cipher.source(Arc::clone(&input.source)), wal).ok()
    })
}

/// A moment in milliseconds or in seconds; `None` for a number that is neither (the modem's own clock).
fn moment(value: i64) -> Option<String> {
    match value {
        1_199_145_600_000..=4_102_444_800_000 => millis(value),
        1_199_145_600..=4_102_444_800 => seconds(value),
        _ => None,
    }
}

/// The columns of `r` that `shown` does not say, a line each.
fn other_columns(r: &Row, shown: &[&str]) -> Option<String> {
    let lines: Vec<String> = r
        .columns()
        .iter()
        .filter(|c| !shown.contains(&c.as_str()))
        .filter_map(|c| {
            let value = match r.get(c)? {
                Value::Blob(b) if std::str::from_utf8(b).is_err() => {
                    let shown = crate::crypto::x509::hex(&b[..b.len().min(MAX_VALUE / 2)]);
                    match b.len() > MAX_VALUE / 2 {
                        true => format!("{shown}… ({} bytes)", b.len()),
                        false => shown,
                    }
                }
                Value::Int(i) if c.to_ascii_lowercase().contains("time") => {
                    moment(*i).map_or(i.to_string(), |d| format!("{d} UTC"))
                }
                Value::Text(s) if !s.is_empty() => held(s, MAX_VALUE),
                _ => text(r, c)?,
            };
            Some(format!("{c}: {value}"))
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

pub(super) fn network(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_network(input).ok_or("encrypted: the extraction holds no key that opens it")?;
    // The networks and devices each measurement saw around the phone, by its table and its time.
    let mut around: HashMap<(&str, i64), Vec<String>> = HashMap::new();
    for (table, of) in [
        ("WifiBundleForWifiLocal", "WifiMeasurementBasicLocal"),
        ("WifiBundleForPlacesLocal", "PlacesMeasurementBasicLocal"),
        ("WifiBundleForSurveyLocal", "SurveyBasicLocal"),
        ("BleBundleLocal", "WifiMeasurementBasicLocal"),
    ] {
        each_row(&db, table, None, MAX_ROWS, &mut |r| {
            let name = |c: &str| text(&r, c).map(|s| held(&s, MAX_NAME));
            let said = [
                name("ssid").or_else(|| name("name")),
                name("macAddress"),
                int(&r, "rssi").map(|s| format!("{s} dBm")),
                (int(&r, "isConnected") == Some(1)).then(|| "connected".to_string()),
            ];
            let line = said.into_iter().flatten().collect::<Vec<_>>().join(", ");
            if let Some(at) = int(&r, "parentTimeStamp") {
                around.entry((of, at)).or_default().push(line);
            }
        });
    }
    let mut rows = Vec::new();
    for (table, time) in [
        ("CellMeasurementLocal", "timeStamp"),
        ("WifiMeasurementBasicLocal", "timeStamp"),
        ("PlacesMeasurementBasicLocal", "timeStamp"),
        ("SurveyBasicLocal", "timeStamp"),
        ("RadioHistoryLocal", "cpTimestamp"),
        ("CellHistoryLocal", "cpTimestamp"),
        ("CellInfoExtLocal", "time"),
        ("CellInfoSysLocal", "time"),
    ] {
        let mut nth = 0;
        each_row(&db, table, Some(time), MAX_ROWS, &mut |r| {
            nth += 1;
            let at = int(&r, time);
            let mut a = row("android.network_measurements");
            // Many have neither a date nor a position.
            a.origin_locator = Some(format!("{table}, row {nth}"));
            let when = at.and_then(moment);
            a.occurred = when.clone();
            let degrees = |c: &str| real(&r, c).map(|d| format!("{d:.6}"));
            let (latitude, longitude) = (degrees("latitude"), degrees("longitude"));
            a.title = Some(match latitude.as_ref().zip(longitude.as_ref()) {
                Some((lat, lng)) => format!("{lat}, {lng}"),
                None => table.to_string(),
            });
            // The modem's own clock is said as the number it is.
            let shown: &[&str] = match when {
                Some(_) => &[time, "latitude", "longitude"],
                None => &["latitude", "longitude"],
            };
            put(&mut a, "attributes", other_columns(&r, shown));
            put(&mut a, "time", when);
            put(&mut a, "source", Some(table.into()));
            put(&mut a, "latitude", latitude);
            put(&mut a, "longitude", longitude);
            let seen = at.and_then(|at| around.remove(&(table, at)));
            put(&mut a, "nearby", seen.map(|s| s.join("\n")));
            rows.push(a);
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
