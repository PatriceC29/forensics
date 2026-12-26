//! Windows Timeline (`ActivitiesCache.db`, one per user): what each user
//! opened and for how long, across the devices of the account. SQLite, with
//! its write-ahead log read too (recent activity often sits only there).
//! Tables and columns: `docs/artefacts-windows.md`.

use serde_json::Value as Json;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::job::room;
use crate::sqlite::Value;

/// Rows read at most.
const MAX_ROWS: usize = 500_000;

fn unix(v: Option<&Value>) -> Option<String> {
    let secs = v?.as_int().or_else(|| v?.as_f64().map(|f| f as i64))?;
    if secs <= 0 {
        return None;
    }
    crate::dates::text(secs)
}

/// Characters of a copied text kept.
const MAX_CLIPBOARD: usize = 4_000;

/// What was copied, from a `ClipboardPayload` (clipboard history, type 10): a
/// JSON list `[{"content": <base64>, "formatName": "Text"}, ...]`; the text
/// formats are decoded, the others (images, files) say nothing.
fn clipboard_text(v: &Value) -> Option<String> {
    use base64::Engine;
    let list: Json = match v {
        Value::Blob(b) => serde_json::from_slice(b).ok()?,
        Value::Text(t) => serde_json::from_str(t).ok()?,
        _ => return None,
    };
    // The decoder is told by the format's name (`UnicodeText` is UTF-16LE,
    // `Text` UTF-8), and one copy carries both: the wide one is kept, else the
    // narrow one.
    let decode = |format: &str| -> Option<String> {
        let entry = list.as_array()?.iter().find(|e| {
            e.get("formatName")
                .and_then(Json::as_str)
                .is_some_and(|f| f.eq_ignore_ascii_case(format))
        })?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(entry.get("content")?.as_str()?)
            .ok()?;
        let text = if format == "UnicodeText" {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(&raw).into_owned()
        };
        let text = text.trim_end_matches('\0');
        (!text.is_empty()).then(|| text.chars().take(MAX_CLIPBOARD).collect())
    };
    decode("UnicodeText").or_else(|| decode("Text"))
}

/// The application of an `AppId` (a JSON list of `{application, platform}`):
/// the Win32 executable (or UWP package) first.
fn application(app_id: &str) -> (Option<String>, Option<String>) {
    let Ok(Json::Array(list)) = serde_json::from_str::<Json>(app_id) else {
        return (None, None);
    };
    let field = |e: &Json, k: &str| e.get(k).and_then(Json::as_str).map(String::from);
    // Entries with an empty application (`packageId`, `alternateId` of a
    // Win32 program) say nothing.
    let named: Vec<&Json> = list
        .iter()
        .filter(|e| field(e, "application").is_some_and(|a| !a.is_empty()))
        .collect();
    let pick = named
        .iter()
        .find(|e| field(e, "platform").is_some_and(|p| p.contains("win32") || p.contains("exe")))
        .or_else(|| named.first())
        .copied();
    match pick {
        Some(e) => (field(e, "application"), field(e, "platform")),
        None => (None, None),
    }
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = super::open_sqlite(input)?;
    let Some(table) = db.table("Activity").map_err(|e| e.to_string())? else {
        return Ok(Vec::new());
    };
    let cols = crate::sqlite::table_columns(&table.sql);
    let at = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let clipboard = at("ClipboardPayload");
    let (app, kind, start, end, modified, expiry, payload, tag) = (
        at("AppId"),
        at("ActivityType"),
        at("StartTime"),
        at("EndTime"),
        at("LastModifiedTime"),
        at("ExpirationTime"),
        at("Payload"),
        at("Tag"),
    );
    let build = |rowid: Option<i64>, v: &[Value]| -> NewArtifact {
        let get = |i: Option<usize>| i.and_then(|i| v.get(i));
        let mut row = NewArtifact {
            kind: "timeline".into(),
            origin_locator: rowid.map(|r| format!("Activity row {r}")),
            ..Default::default()
        };
        let (name, platform) = get(app)
            .and_then(Value::as_text)
            .map(application)
            .unwrap_or((None, None));
        let start_t = unix(get(start));
        let end_t = unix(get(end));
        let last = unix(get(modified));
        let d = &mut row.data;
        put_text(d, "app_name", name.clone());
        put_text(d, "platform", platform);
        put_text(d, "start", start_t.clone());
        put_text(d, "end", end_t);
        put_text(d, "last_modified", last.clone());
        put_text(d, "expires", unix(get(expiry)));
        if let Some(k) = get(kind).and_then(Value::as_int) {
            d.insert("activity_type".into(), k.into());
        }
        // The payload: JSON in a BLOB (or text).
        let json: Option<Json> = get(payload).and_then(|p| match p {
            Value::Blob(b) => serde_json::from_slice(b).ok(),
            Value::Text(t) => serde_json::from_str(t).ok(),
            _ => None,
        });
        if let Some(j) = &json {
            let s = |k: &str| j.get(k).and_then(Json::as_str).map(String::from);
            put_text(
                d,
                "display_name",
                s("displayText").or_else(|| s("appDisplayName")),
            );
            put_text(
                d,
                "content",
                s("contentUri")
                    .or_else(|| s("description"))
                    .or_else(|| s("activationUri")),
            );
            if let Some(n) = j.get("activeDurationSeconds").and_then(Json::as_i64) {
                d.insert("focus_seconds".into(), n.into());
            }
        }
        put_text(d, "clipboard", get(clipboard).and_then(clipboard_text));
        // Settings-sync records (type 11) carry no display text: their tag
        // (`windows.data.bluelightreduction.settings`) says what they are.
        if !d.contains_key("display_name") {
            put_text(
                d,
                "display_name",
                get(tag).and_then(Value::as_text).map(String::from),
            );
        }
        if !d.contains_key("display_name") {
            put_text(
                d,
                "display_name",
                d.get("clipboard")
                    .and_then(|c| c.as_str())
                    .map(|c| c.chars().take(80).collect()),
            );
        }
        if !d.contains_key("focus_seconds") {
            if let (Some(a), Some(b)) = (
                get(start).and_then(Value::as_int),
                get(end).and_then(Value::as_int),
            ) {
                if a > 0 && b > a {
                    d.insert("focus_seconds".into(), (b - a).into());
                }
            }
        }
        row.title = d
            .get("display_name")
            .or_else(|| d.get("app_name"))
            .and_then(|x| x.as_str())
            .map(String::from);
        row.occurred = start_t.or(last);
        row
    };
    let mut rows = Vec::new();
    db.scan(table.root, &mut |rowid, v| {
        rows.push(build(rowid, &v));
        room(rows.len(), MAX_ROWS, "activities")
    })
    .map_err(|e| e.to_string())?;
    // What was deleted and is still in the file, after the rows that are
    // there; a failure to carve loses only these.
    for gone in db.recover(&table).unwrap_or_default() {
        if !room(rows.len(), MAX_ROWS, "activities") {
            break;
        }
        let mut row = build(gone.rowid, &gone.values);
        let origin = match gone.origin {
            "freeblock" => "free block",
            other => other,
        };
        row.data.insert("deleted".into(), origin.into());
        rows.push(row);
    }
    Ok(rows)
}

fn put_text(d: &mut std::collections::BTreeMap<String, Json>, col: &str, v: Option<String>) {
    if let Some(v) = v.filter(|v| !v.is_empty()) {
        d.insert(col.into(), v.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copied_text_is_decoded_by_its_format_and_one_is_kept() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let wide = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        let both = format!(
            r#"[{{"content":"{}","formatName":"Text"}},{{"content":"{}","formatName":"UnicodeText"}},{{"content":"{}","formatName":"Html"}}]"#,
            b64("Привет".as_bytes()),
            b64(&wide("Привет")),
            b64(b"<b>x</b>")
        );
        // Both formats of one copy: the text once, not twice; a script that is
        // not Latin is not mistaken for UTF-8.
        assert_eq!(
            clipboard_text(&Value::Blob(both.into_bytes())).as_deref(),
            Some("Привет")
        );
        let narrow = format!(r#"[{{"content":"{}","formatName":"Text"}}]"#, b64(b"hello"));
        assert_eq!(
            clipboard_text(&Value::Text(narrow)).as_deref(),
            Some("hello")
        );
        assert!(clipboard_text(&Value::Text("not json".into())).is_none());
        assert!(clipboard_text(&Value::Text("[]".into())).is_none());
    }
}
