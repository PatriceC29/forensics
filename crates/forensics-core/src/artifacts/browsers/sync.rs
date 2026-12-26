//! What a Chromium profile keeps of its sync account (`<profile>/Sync Data/LevelDB`,
//! read by name from its `CURRENT`): the store of each synced kind, a record a
//! key `<kind>-dt-<id>` (its data; `-md-` its sync metadata).
//!
//! - `browsers.sync_devices`: `device_info-dt-<cache GUID>`, a
//!   `DeviceInfoSpecifics` -- every device of the account (the machine itself
//!   among them): its name (2), type (3), user agent (4), Chrome version (5),
//!   last update (8, Unix milliseconds), model (11), maker (12).
//! - `browsers.sessions`: `sessions-dt-<tag>...`, a `SessionSpecifics` -- each
//!   device's open windows and tabs: a header (2: the device's name, 3) per
//!   device, a tab (3) per tab, its pages (7: address 2, referrer 3, title 4,
//!   transition 6, time 9 in Unix milliseconds), the page shown (4); the tag
//!   (1) is the device's cache GUID.
//!
//! Format: Chromium's `components/sync/protocol/device_info_specifics.proto`
//! and `session_specifics.proto` (described, not copied); checked on two real
//! stores (the numbers above are the ones they hold).

use std::collections::HashMap;

use super::{chromium_transition, put, small_row, Input, NewArtifact, MAX_SMALL};
use crate::protobuf::{bytes_of, int_of, wire, Wire};

const DEVICES: &str = "browsers.sync_devices";
const SESSIONS: &str = "browsers.sessions";

fn text(fields: &[(u64, Wire<'_>)], n: u64) -> Option<String> {
    bytes_of(fields, n)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .filter(|s| !s.is_empty())
}

fn unix_ms(fields: &[(u64, Wire<'_>)], n: u64) -> Option<String> {
    int_of(fields, n)
        .and_then(|ms| i64::try_from(ms).ok())
        .and_then(crate::util::unix_millis_text)
}

fn device_type(n: u64) -> &'static str {
    match n {
        1 => "Windows",
        2 => "Mac",
        3 => "Linux",
        4 => "ChromeOS",
        6 => "phone",
        7 => "tablet",
        _ => "other",
    }
}

/// The devices and the synced tabs of a profile's `Sync Data` store.
pub(super) fn chromium(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    Ok(crate::leveldb::read_named(input.sibling)
        .map(|records| rows_of(&records, b, p))
        .unwrap_or_default())
}

/// The rows of the store's records.
fn rows_of(
    records: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    b: &str,
    p: &str,
) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for (key, value) in records.range(b"device_info-dt-".to_vec()..b"device_info-dt.".to_vec()) {
        let Some(f) = wire(value) else { continue };
        let mut r = small_row(DEVICES, b, p);
        r.title = text(&f, 2);
        r.occurred = unix_ms(&f, 8);
        r.origin_locator = Some(String::from_utf8_lossy(key).into_owned());
        put(&mut r, "device", text(&f, 2));
        put(
            &mut r,
            "device_type",
            int_of(&f, 3).map(|t| device_type(t).to_string()),
        );
        put(&mut r, "manufacturer", text(&f, 12));
        put(&mut r, "model", text(&f, 11));
        put(&mut r, "browser_version", text(&f, 5));
        put(&mut r, "user_agent", text(&f, 4));
        put(&mut r, "last_updated", unix_ms(&f, 8));
        put(&mut r, "device_id", text(&f, 1));
        rows.push(r);
    }
    // The synced sessions: the devices' names from their headers, then the tabs.
    let sessions: Vec<(String, Vec<(u64, Wire<'_>)>)> = records
        .range(b"sessions-dt-".to_vec()..b"sessions-dt.".to_vec())
        .filter_map(|(k, v)| Some((String::from_utf8_lossy(k).into_owned(), wire(v)?)))
        .collect();
    let mut names: HashMap<String, String> = HashMap::new();
    for (_, f) in &sessions {
        if let (Some(tag), Some(header)) = (text(f, 1), bytes_of(f, 2).and_then(wire)) {
            if let Some(name) = text(&header, 3) {
                names.insert(tag, name);
            }
        }
    }
    'tabs: for (_, f) in &sessions {
        let Some(tab) = bytes_of(f, 3).and_then(wire) else {
            continue;
        };
        let tag = text(f, 1).unwrap_or_default();
        let device = names.get(&tag).cloned().unwrap_or_else(|| tag.clone());
        let current = int_of(&tab, 4);
        let pages = tab.iter().filter_map(|(n, w)| match w {
            Wire::Bytes(nav) if *n == 7 => wire(nav),
            _ => None,
        });
        for (i, nav) in pages.enumerate() {
            let Some(url) = text(&nav, 2) else { continue };
            let title = text(&nav, 4);
            let mut r = small_row(SESSIONS, b, p);
            r.title = title.clone().or_else(|| Some(url.clone()));
            r.occurred = unix_ms(&nav, 9);
            r.origin_locator = Some(format!(
                "Sync Data sessions {tag} tab {} entry {i}",
                int_of(&tab, 1).unwrap_or(0)
            ));
            put(&mut r, "url", Some(url));
            put(&mut r, "title", title);
            put(&mut r, "visit_time", unix_ms(&nav, 9));
            put(
                &mut r,
                "transition",
                int_of(&nav, 6).map(|t| chromium_transition(t as i64)),
            );
            put(&mut r, "device", Some(device.clone()));
            put(&mut r, "file", Some("Sync Data".into()));
            if let Some(t) = int_of(&tab, 1) {
                r.data.insert("session_tab".into(), t.into());
            }
            if let Some(w) = int_of(&tab, 2) {
                r.data.insert("session_window".into(), w.into());
            }
            r.data.insert("session_position".into(), (i + 1).into());
            if current == Some(i as u64) {
                put(&mut r, "session_current", Some("yes".into()));
            }
            if int_of(&tab, 5) == Some(1) {
                put(&mut r, "session_pinned", Some("yes".into()));
            }
            rows.push(r);
            if rows.len() >= MAX_SMALL {
                break 'tabs;
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests;
