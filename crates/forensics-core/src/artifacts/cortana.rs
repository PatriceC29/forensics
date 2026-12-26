//! Cortana / the search box (`Microsoft.Windows.Cortana_cw5n1h2txyewy`, then
//! `Microsoft.Windows.Search_...`). Three artefacts: the apps the search box
//! knows (`apps`), what was typed in it (`searches`), and the voice recordings
//! (`voice`).
//!
//! Apps: Cortana / Windows Search's app cache (`LocalState\DeviceSearchCache\
//! AppCache<ticks>.txt`, one per user): the applications the search box knows
//! of, with how many times each was launched from it and when last. A JSON
//! array, one object per application, each property `{"Value": ..., "Type": ...}`.
//! `SettingsCache.txt` beside it only lists Windows' settings pages and is
//! not read.

use serde_json::Value as Json;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::filetime_utc;

/// A cache file read at most (they are some 100 KB).
const MAX_BYTES: u64 = 32 << 20;

fn value<'a>(app: &'a Json, property: &str) -> Option<&'a Json> {
    app.get(format!("System.{property}"))?.get("Value")
}

/// A text property; Windows writes `N/A` for what an application lacks.
fn text(app: &Json, property: &str) -> Option<String> {
    let t = value(app, property)?.as_str()?;
    (!t.is_empty() && t != "N/A").then(|| t.to_string())
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    // Not a cache (empty, or something else under the name): no rows.
    let Ok(Json::Array(apps)) = serde_json::from_slice::<Json>(bytes) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::with_capacity(apps.len());
    for (i, app) in apps.iter().enumerate() {
        let Some(name) = text(app, "ItemNameDisplay").or_else(|| text(app, "ParsingName")) else {
            continue;
        };
        // A FILETIME, stored as a JSON number (often written as a float).
        let last_used = value(app, "DateAccessed")
            .and_then(Json::as_f64)
            .filter(|t| *t > 0.0)
            .and_then(|t| filetime_utc(t as u64));
        let mut row = NewArtifact {
            kind: "cortana.apps".into(),
            occurred: last_used.clone(),
            title: Some(name.clone()),
            origin_locator: Some(format!("application {}", i + 1)),
            ..Default::default()
        };
        let d = &mut row.data;
        d.insert("name".into(), name.into());
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                d.insert(k.into(), v.into());
            }
        };
        put("last_used", last_used);
        put("parsing_name", text(app, "ParsingName"));
        put("package", text(app, "AppUserModel.PackageFullName"));
        put("version", text(app, "Software.ProductVersion"));
        put("app_type", text(app, "ItemType"));
        put("target", text(app, "Tile.EncodedTargetPath"));
        if let Some(n) = value(app, "Software.TimesUsed").and_then(Json::as_u64) {
            row.data.insert("times_used".into(), n.into());
        }
        rows.push(row);
    }
    Ok(rows)
}

// ---- searches -----------------------------------------------------------

/// The suggestions the search box kept for what was typed (`AppData\Indexed
/// DB\IndexedDB.edb`, an ESE database that holds the web storage of the
/// Bing panel): the store `mruWithIndexStore` of `bing.com`, a row a typed
/// prefix, with when and what was chosen. Rows of other stores are not read.
pub fn searches(input: &Input) -> Result<Vec<NewArtifact>, String> {
    use crate::ese::{Database, Value};
    let db =
        Database::open_with_logs(input.source.clone(), input.sibling).map_err(|e| e.to_string())?;
    let Some(catalog) = db.table("DatabaseAndObjectStoreCatalog") else {
        return Ok(Vec::new());
    };
    let col = |t: &crate::ese::Table, n: &str| t.column(n);
    let (db_id, id, domain, db_name, store_name) = (
        col(catalog, "logicalDatabaseId"),
        col(catalog, "idDifferentiator"),
        col(catalog, "domainName"),
        col(catalog, "logicalDatabaseName"),
        col(catalog, "friendlyObjectStoreName"),
    );
    // Names are UTF-16 in binary columns.
    let name_of = |v: Option<&Value>| -> Option<String> {
        match v? {
            Value::Bytes(b) => utf16(b),
            Value::Text(t) => Some(t.clone()),
            _ => None,
        }
    };
    let mut origins = std::collections::HashMap::<i64, String>::new();
    let mut stores: Vec<(i64, i64, String)> = Vec::new();
    db.scan(catalog, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let (Some(database), Some(number)) = (
            get(db_id).and_then(Value::as_int),
            get(id).and_then(Value::as_int),
        ) else {
            return true;
        };
        if let Some(store) = name_of(get(store_name)) {
            stores.push((database, number, store));
        } else if let Some(site) = name_of(get(domain)) {
            let name = name_of(get(db_name)).unwrap_or_default();
            origins.insert(database, format!("{site} / {name}"));
        }
        stores.len() < 4096
    })
    .map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    for (database, number, store) in stores {
        if !store.to_ascii_lowercase().contains("mru") {
            continue;
        }
        let origin = origins.get(&database).cloned().unwrap_or_default();
        let Some(t) = db.table(&format!("T-{number}")) else {
            continue;
        };
        let (term, when, blob) = (
            col(t, "I-1-String"),
            col(t, "I-2-Number"),
            col(t, "dataBlob"),
        );
        db.scan(t, &mut |row| {
            let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            let engagement = match get(blob) {
                Some(Value::Bytes(b)) => engagement(b),
                _ => Engagement::default(),
            };
            let typed = name_of(get(term)).unwrap_or_default();
            // The row's own index holds seconds since 1970 (a JavaScript date).
            let updated = match get(when) {
                Some(Value::Real(r)) if *r > 0.0 => unix(*r as i64),
                _ => engagement.last_updated.and_then(|t| unix(t.into())),
            };
            let mut r = NewArtifact {
                kind: "cortana.searches".into(),
                occurred: updated.clone(),
                title: Some(if typed.is_empty() {
                    engagement.suggestion.clone().unwrap_or_default()
                } else {
                    typed.clone()
                }),
                ..Default::default()
            };
            let d = &mut r.data;
            let mut put = |k: &str, v: Option<String>| {
                if let Some(v) = v.filter(|v| !v.is_empty()) {
                    d.insert(k.into(), v.into());
                }
            };
            put("term", Some(typed));
            put("suggestion", engagement.suggestion);
            put("last_updated", updated);
            put(
                "last_launch",
                engagement.last_launch.and_then(|t| unix(t.into())),
            );
            put("store", Some(format!("{origin} / {store}")));
            if let Some(n) = engagement.launch_count {
                r.data.insert("launch_count".into(), n.into());
            }
            rows.push(r);
            rows.len() < 100_000
        })
        .map_err(|e| e.to_string())?;
    }
    super::mark_db_state(&mut rows, &super::ese_state(&db));
    Ok(rows)
}

fn unix(secs: i64) -> Option<String> {
    crate::dates::text_after_1970(secs)
}

fn utf16(b: &[u8]) -> Option<String> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let t = String::from_utf16(&units).ok()?;
    let t = t.trim_end_matches('\0').to_string();
    (!t.is_empty() && t.chars().all(|c| !c.is_control())).then_some(t)
}

/// What a serialised `SuggestionEngagementData` object says (the JavaScript
/// object the panel stores for a typed prefix).
#[derive(Default, Debug, PartialEq)]
struct Engagement {
    /// The app or item chosen for the prefix (`Microsoft.SkypeApp_..!App`).
    suggestion: Option<String>,
    launch_count: Option<u32>,
    /// Seconds since 1970.
    last_launch: Option<u32>,
    last_updated: Option<u32>,
}

/// Where `name` (UTF-16) ends in `blob`.
fn after_name(blob: &[u8], name: &str) -> Option<usize> {
    let needle: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    blob.windows(needle.len())
        .position(|w| w == needle.as_slice())
        .map(|at| at + needle.len())
}

/// An integer property: its name, a NUL, the tag `06 00 00 00` and 32 bits.
fn int_property(blob: &[u8], name: &str) -> Option<u32> {
    let at = after_name(blob, name)?;
    let rest = blob.get(at..at + 10)?;
    (rest[..6] == [0, 0, 6, 0, 0, 0])
        .then(|| u32::from_le_bytes([rest[6], rest[7], rest[8], rest[9]]))
}

fn engagement(blob: &[u8]) -> Engagement {
    // The suggestion: a string record after its name -- the tag `1b 00 00 00`,
    // a length, four bytes of its own, then the text in UTF-16.
    let suggestion = after_name(blob, "SuggestionEngagementData").and_then(|at| {
        let head = blob.get(at..at + 8)?;
        if head[..4] != [0x1b, 0, 0, 0] {
            return None;
        }
        let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let text = blob.get(at + 12..at + 8 + len.min(1024))?;
        utf16(text)
    });
    Engagement {
        suggestion,
        launch_count: int_property(blob, "prefixLaunchCount"),
        last_launch: int_property(blob, "lastLaunchTime"),
        last_updated: int_property(blob, "LastUpdated"),
    }
}

// ---- web searches -------------------------------------------------------

/// Bing searches the machine's browsers and the search box opened, from the
/// IE / Edge history (`AppData\Local\Microsoft\Windows\WebCache\
/// WebCacheV01.dat`, ESE: a `Container_<n>` table a cache, the address of each
/// page and when it was last reached). The search box and Cortana open their
/// results in Bing with `FORM=WNS...` and, for a spoken request, `input=2`:
/// the few requests so seen are spoken
/// sentences. That `input=2` means a voice request is an
/// observation, not documented.
pub fn web(input: &Input) -> Result<Vec<NewArtifact>, String> {
    use crate::ese::{Database, Value};
    let db =
        Database::open_with_logs(input.source.clone(), input.sibling).map_err(|e| e.to_string())?;
    // The caches: ContainerId to their name (`History`, `Content`, `Cookies`).
    let mut names = std::collections::HashMap::<i64, String>::new();
    if let Some(t) = db.table("Containers") {
        let (id, name) = (t.column("ContainerId"), t.column("Name"));
        db.read(t, &mut |row| {
            let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            if let (Some(Value::Int(i)), Some(Value::Text(n))) = (get(id), get(name)) {
                names.insert(*i, n.clone());
            }
            true
        });
    }
    // One row for a search seen in several caches or visited on the same day.
    let mut rows: Vec<NewArtifact> = Vec::new();
    let mut seen = std::collections::HashMap::<(String, String, String, String), usize>::new();
    let mut scanned = 0usize;
    for t in db.tables() {
        let Some(number) = t
            .name
            .strip_prefix("Container_")
            .and_then(|n| n.parse::<i64>().ok())
        else {
            continue;
        };
        let (url, accessed, count) = (
            t.column("Url"),
            t.column("AccessedTime"),
            t.column("AccessCount"),
        );
        let container = names.get(&number).cloned().unwrap_or_default();
        db.scan(t, &mut |row| {
            scanned += 1;
            let Some(Value::Text(address)) = url.and_then(|i| row.get(i)).and_then(Option::as_ref)
            else {
                return scanned < MAX_SCANNED;
            };
            let Some(search) = bing_search(address) else {
                return scanned < MAX_SCANNED;
            };
            let at = accessed
                .and_then(|i| row.get(i))
                .and_then(Option::as_ref)
                .and_then(Value::as_int)
                .and_then(|t| u64::try_from(t).ok())
                .filter(|t| *t > 0)
                .and_then(filetime_utc);
            let visits = count
                .and_then(|i| row.get(i))
                .and_then(Option::as_ref)
                .and_then(Value::as_int);
            let day = at
                .as_deref()
                .and_then(|a| a.get(..10))
                .unwrap_or("")
                .to_string();
            let key = (
                search.query.to_lowercase(),
                search.form.to_lowercase(),
                search.input.map(|n| n.to_string()).unwrap_or_default(),
                day,
            );
            if let Some(&i) = seen.get(&key) {
                // The earliest time the search was reached.
                if at.is_some() && (rows[i].occurred.is_none() || at < rows[i].occurred) {
                    rows[i].occurred = at.clone();
                    rows[i].data.insert("accessed".into(), at.clone().into());
                }
                return scanned < MAX_SCANNED;
            }
            let mut r = NewArtifact {
                kind: "cortana.web".into(),
                occurred: at.clone(),
                title: Some(search.query.clone()),
                ..Default::default()
            };
            let d = &mut r.data;
            d.insert("query".into(), search.query.into());
            if let Some(a) = at {
                d.insert("accessed".into(), a.into());
            }
            if search.input == Some(2) {
                d.insert("mode".into(), "voice".into());
            }
            if let Some(n) = search.input {
                d.insert("input".into(), n.into());
            }
            if !search.form.is_empty() {
                d.insert("form".into(), search.form.into());
            }
            if !container.is_empty() {
                d.insert("container".into(), container.clone().into());
            }
            if let Some(v) = visits {
                d.insert("visits".into(), v.into());
            }
            d.insert("url".into(), search.url.into());
            seen.insert(key, rows.len());
            rows.push(r);
            scanned < MAX_SCANNED && rows.len() < MAX_WEB_ROWS
        })
        .map_err(|e| e.to_string())?;
    }
    super::mark_db_state(&mut rows, &super::ese_state(&db));
    Ok(rows)
}

/// Cache rows examined at most, and searches kept.
const MAX_SCANNED: usize = 3_000_000;
const MAX_WEB_ROWS: usize = 100_000;

/// A Bing search address.
#[derive(Debug, PartialEq)]
struct BingSearch {
    query: String,
    form: String,
    input: Option<u32>,
    /// The address as it was visited, without the history's `Visited: user@`.
    url: String,
}

/// `Visited: zoe@https://www.bing.com/search?q=...` (or a plain address) as a
/// search; `None` for anything else, or an empty query.
fn bing_search(address: &str) -> Option<BingSearch> {
    let url = match address.find("@http") {
        Some(at) => &address[at + 1..],
        None => address,
    };
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let (host, path) = rest.split_once('/')?;
    if !host.eq_ignore_ascii_case("www.bing.com") && !host.eq_ignore_ascii_case("bing.com") {
        return None;
    }
    let query_string = path.strip_prefix("search?")?;
    let mut q = None;
    let (mut form, mut input) = (String::new(), None);
    for pair in query_string.split(['&', '#']) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k.to_ascii_lowercase().as_str() {
            "q" if q.is_none() => q = Some(crate::util::percent_decode(v, true)),
            "form" => form = v.to_string(),
            "input" => input = v.parse().ok(),
            _ => {}
        }
    }
    let query = q?.trim().to_string();
    (!query.is_empty()).then(|| BingSearch {
        query,
        form,
        input,
        url: url.to_string(),
    })
}

// ---- voice --------------------------------------------------------------

/// A recording of a voice search (`LocalState\LocalRecorder\Speech\
/// SpeechAudioFile_<n>.wav`): PCM audio. The row says how long it is, or that
/// it holds no audio (a header only: the recording was cut short or erased).
pub fn voice(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let head = input
        .source
        .read_range(0..input.source.len().min(256))
        .map_err(|e| e.to_string())?;
    let name = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let Some(wav) = wav_header(&head, input.source.len()) else {
        return Ok(Vec::new());
    };
    let mut r = NewArtifact {
        kind: "cortana.voice".into(),
        title: Some(name.clone()),
        ..Default::default()
    };
    let d = &mut r.data;
    d.insert("name".into(), name.into());
    d.insert("size".into(), input.source.len().into());
    d.insert("sample_rate".into(), wav.sample_rate.into());
    d.insert("channels".into(), wav.channels.into());
    d.insert("bits".into(), wav.bits.into());
    d.insert(
        "duration".into(),
        if wav.seconds > 0.0 {
            format!("{:.1} s", wav.seconds)
        } else {
            "no audio".to_string()
        }
        .into(),
    );
    Ok(vec![r])
}

#[derive(Debug, PartialEq)]
struct Wav {
    sample_rate: u32,
    channels: u16,
    bits: u16,
    seconds: f64,
}

/// The format of a RIFF/WAVE file and the length of its audio; a `data` size
/// larger than the file (a recording that was never closed) is the rest of it.
fn wav_header(b: &[u8], file_len: u64) -> Option<Wav> {
    if b.len() < 12 || &b[..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return None;
    }
    let (mut at, mut fmt) = (12usize, None);
    while at + 8 <= b.len() {
        let id = &b[at..at + 4];
        let size = u32::from_le_bytes([b[at + 4], b[at + 5], b[at + 6], b[at + 7]]) as u64;
        if id == b"fmt " && b.len() >= at + 8 + 16 {
            let f = &b[at + 8..];
            fmt = Some((
                u16::from_le_bytes([f[2], f[3]]),
                u32::from_le_bytes([f[4], f[5], f[6], f[7]]),
                u32::from_le_bytes([f[8], f[9], f[10], f[11]]),
                u16::from_le_bytes([f[14], f[15]]),
            ));
        } else if id == b"data" {
            let (channels, sample_rate, byte_rate, bits) = fmt?;
            let available = file_len.saturating_sub(at as u64 + 8);
            let bytes = size.min(available);
            return Some(Wav {
                sample_rate,
                channels,
                bits,
                seconds: if byte_rate > 0 {
                    bytes as f64 / f64::from(byte_rate)
                } else {
                    0.0
                },
            });
        }
        at += 8 + size as usize + (size as usize & 1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value of Cortana's `IndexedDB.edb` for a prefix, cut after `lastLaunchTime`: the form was read in
    /// a real base, the dates are invented.
    fn blob() -> Vec<u8> {
        let hex = "00 00 00 01 1b 00 00 00 16 00 00 00 4c 00 61 00 73 00 74 00 55 00 70 00 64 00 61 00 74 00 65 00 64 00 00 00 06 00 00 00 00 f1 53 65 30 00 00 00 53 00 75 00 67 00 67 00 65 00 73 00 74 00 69 00 6f 00 6e 00 45 00 6e 00 67 00 61 00 67 00 65 00 6d 00 65 00 6e 00 74 00 44 00 61 00 74 00 61 00 1b 00 00 00 4c 00 00 00 30 00 09 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 2e 00 53 00 6b 00 79 00 70 00 65 00 41 00 70 00 70 00 5f 00 6b 00 7a 00 66 00 38 00 71 00 78 00 66 00 33 00 38 00 7a 00 67 00 35 00 63 00 21 00 41 00 70 00 70 00 1b 00 00 00 22 00 00 00 70 00 72 00 65 00 66 00 69 00 78 00 4c 00 61 00 75 00 6e 00 63 00 68 00 43 00 6f 00 75 00 6e 00 74 00 00 00 06 00 00 00 01 00 00 00 1c 00 00 00 6c 00 61 00 73 00 74 00 4c 00 61 00 75 00 6e 00 63 00 68 00 54 00 69 00 6d 00 65 00 00 00 06 00 00 00 00 f1 53 65 12 00 00 00 67 00 72 00 6f 00 75 00 70 00 54 00 79 00 70 00 65 00 00 00 06 00 00 00 00 00 00 00 ff ff ff ff";
        hex.split_whitespace()
            .map(|x| u8::from_str_radix(x, 16).unwrap())
            .collect()
    }

    #[test]
    fn a_typed_prefix_gives_the_app_chosen_and_when() {
        let e = engagement(&blob());
        assert_eq!(
            e.suggestion.as_deref(),
            Some("Microsoft.SkypeApp_kzf8qxf38zg5c!App")
        );
        assert_eq!(e.launch_count, Some(1));
        // 0x6553f100 = 2023-11-14 22:13:20 UTC.
        assert_eq!(e.last_updated, Some(0x6553_f100));
        assert_eq!(
            unix(e.last_launch.unwrap().into()).as_deref(),
            Some("2023-11-14 22:13:20")
        );
        // Damaged or foreign data is nothing, not a panic.
        assert_eq!(
            engagement(&blob()[..60]),
            Engagement {
                last_updated: Some(0x6553_f100),
                ..Default::default()
            }
        );
        assert_eq!(engagement(&[]), Engagement::default());
        assert_eq!(engagement(&[0xff; 300]), Engagement::default());
    }

    #[test]
    fn the_files_of_the_search_box_are_told_apart() {
        use crate::artifacts::{classify, Role};
        let pkg = "/Users/a/AppData/Local/Packages/Microsoft.Windows.Cortana_cw5n1h2txyewy";
        assert_eq!(
            classify(&format!("{pkg}/AppData/Indexed DB/IndexedDB.edb")),
            Some(Role::CortanaSearches)
        );
        assert_eq!(
            classify(&format!(
                "{pkg}/LocalState/LocalRecorder/Speech/SpeechAudioFile_0.wav"
            )),
            Some(Role::CortanaVoice)
        );
        assert_eq!(
            classify(&format!("{pkg}/LocalState/DeviceSearchCache/AppCache1.txt")),
            Some(Role::Cortana)
        );
        // Another app's IndexedDB, or a recording of another program: not these.
        let other = "/Users/a/AppData/Local/Packages/Microsoft.MicrosoftEdge_8wekyb3d8bbwe";
        assert_eq!(
            classify(&format!("{other}/AppData/Indexed DB/IndexedDB.edb")),
            None
        );
        assert_eq!(classify("/Users/a/Music/LocalRecorder/x.wav"), None);
    }

    #[test]
    fn bing_searches_are_told_from_other_addresses() {
        let s = bing_search("Visited: zoe@https://www.bing.com/search?q=%c3%89t%c3%a9+%c3%a0+la+plage+d%27Arcachon&input=2&nclid=AB12&FORM=WNSSCX&cc=FR").unwrap();
        assert_eq!(s.query, "Été à la plage d'Arcachon");
        assert_eq!((s.input, s.form.as_str()), (Some(2), "WNSSCX"));
        assert!(s.url.starts_with("https://www.bing.com/search?"));
        let typed =
            bing_search("https://www.bing.com/search?q=recette+gratin&form=EDGHPT&qs=AS").unwrap();
        assert_eq!(
            (typed.query.as_str(), typed.input, typed.form.as_str()),
            ("recette gratin", None, "EDGHPT")
        );
        // Not a search, not Bing, an empty query, a damaged escape.
        assert!(bing_search("https://www.bing.com/proactive/home").is_none());
        assert!(bing_search("https://example.com/search?q=x").is_none());
        assert!(bing_search("https://www.bing.com/search?q=&form=X").is_none());
        assert_eq!(
            bing_search("https://www.bing.com/search?q=50%zz%2")
                .unwrap()
                .query,
            "50%zz%2"
        );
        // A multi-byte character right after a percent sign is no escape.
        assert_eq!(
            bing_search("https://www.bing.com/search?q=%éé")
                .unwrap()
                .query,
            "%éé"
        );
    }

    fn wav(data: &[u8], declared: u32) -> Vec<u8> {
        let mut w = b"RIFF".to_vec();
        w.extend((36 + declared).to_le_bytes());
        w.extend(b"WAVEfmt ");
        w.extend(16u32.to_le_bytes());
        w.extend([1, 0, 1, 0]);
        w.extend(16_000u32.to_le_bytes());
        w.extend(32_000u32.to_le_bytes());
        w.extend([2, 0, 16, 0]);
        w.extend(b"data");
        w.extend(declared.to_le_bytes());
        w.extend(data);
        w
    }

    #[test]
    fn a_recording_has_a_duration_or_no_audio() {
        let b = wav(&vec![0; 96_000], 96_000);
        let w = wav_header(&b, b.len() as u64).unwrap();
        assert_eq!((w.sample_rate, w.channels, w.bits), (16_000, 1, 16));
        assert!((w.seconds - 3.0).abs() < 1e-9);
        // Never closed: the declared size is longer than the file.
        let b = wav(&vec![0; 32_000], 4_000_000);
        assert!((wav_header(&b, b.len() as u64).unwrap().seconds - 1.0).abs() < 1e-9);
        // A header and nothing else.
        let b = wav(&[], 0);
        assert_eq!(wav_header(&b, b.len() as u64).unwrap().seconds, 0.0);
        assert!(wav_header(b"not a wav file at all", 20).is_none());
    }
}
