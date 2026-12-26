//! Windows' notification database (`AppData\Local\Microsoft\Windows\
//! Notifications\wpndatabase.db`, one per user): what apps showed as toasts,
//! tile updates and badges, with the XML each carried -- the text the user
//! saw. SQLite, with its write-ahead log. SRUM only counts these (their kind
//! and size): the content is here. Deleted rows still in the file are listed
//! too, marked.

use serde_json::Value as Json;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::filetime_utc;
use crate::job::room;
use crate::sqlite::Value;

/// Rows read at most.
const MAX_ROWS: usize = 500_000;
/// Characters of a payload kept.
const PAYLOAD_LEN: usize = 4_000;

/// A payload's bytes as text: UTF-8, or UTF-16 with a byte order mark (or
/// plainly every other byte NUL).
fn payload_text(b: &[u8]) -> String {
    let wide = b.starts_with(&[0xFF, 0xFE])
        || (b.len() >= 4 && b.iter().skip(1).step_by(2).take(16).all(|x| *x == 0));
    let text = if wide {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b).into_owned()
    };
    text.trim_start_matches('\u{feff}')
        .trim_end_matches('\0')
        .to_string()
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The text of every `<text>` element of a tile, toast or badge payload, in
/// order (a toast's title and lines, a tile's captions).
fn texts(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find("<text") {
        rest = &rest[at + 5..];
        // `<text>` or `<text id="1" ...>`, not `<textBox`.
        if !rest.starts_with(['>', ' ', '\t', '\r', '\n', '/']) {
            continue;
        }
        let Some(open_end) = rest.find('>') else {
            break;
        };
        if rest[..open_end].ends_with('/') {
            continue;
        }
        let body = &rest[open_end + 1..];
        let Some(close) = body.find("</text>") else {
            break;
        };
        let t = unescape(body[..close].trim());
        if !t.is_empty() {
            out.push(t);
        }
        rest = &body[close..];
    }
    out
}

/// An `ArrivalTime`/`ExpiryTime` (a FILETIME; 0 says none) as naive UTC.
fn date(v: Option<&Value>) -> Option<String> {
    let t = v?.as_int()?;
    (t > 0).then(|| filetime_utc(t as u64)).flatten()
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = super::open_sqlite(input)?;
    let (Some(table), Some(handlers)) = (
        db.table("Notification").map_err(|e| e.to_string())?,
        db.table("NotificationHandler").map_err(|e| e.to_string())?,
    ) else {
        return Ok(Vec::new());
    };
    // The apps: RecordId (the row id) to (PrimaryId, HandlerType).
    let handler_cols = crate::sqlite::table_columns(&handlers.sql);
    let (primary, kind) = (
        handler_cols
            .iter()
            .position(|c| c.eq_ignore_ascii_case("PrimaryId")),
        handler_cols
            .iter()
            .position(|c| c.eq_ignore_ascii_case("HandlerType")),
    );
    let mut apps = std::collections::HashMap::<i64, (String, Option<String>)>::new();
    db.scan(handlers.root, &mut |rowid, v| {
        if let (Some(id), Some(Value::Text(app))) = (rowid, primary.and_then(|i| v.get(i))) {
            let kind = kind
                .and_then(|i| v.get(i))
                .and_then(Value::as_text)
                .map(String::from);
            apps.insert(id, (app.clone(), kind));
        }
        apps.len() < 100_000
    })
    .map_err(|e| e.to_string())?;

    let cols = crate::sqlite::table_columns(&table.sql);
    let at = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let (id, handler, kind_col, payload, tag, group, expiry, arrival) = (
        at("Id"),
        at("HandlerId"),
        at("Type"),
        at("Payload"),
        at("Tag"),
        at("Group"),
        at("ExpiryTime"),
        at("ArrivalTime"),
    );
    let build = |rowid: Option<i64>, v: &[Value]| -> NewArtifact {
        let get = |i: Option<usize>| i.and_then(|i| v.get(i));
        let text = |i| match get(i) {
            Some(Value::Text(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        };
        let arrived = date(get(arrival));
        let mut row = NewArtifact {
            kind: "notifications".into(),
            occurred: arrived.clone(),
            origin_locator: get(id)
                .and_then(Value::as_int)
                .or(rowid)
                .map(|n| format!("Notification {n}")),
            ..Default::default()
        };
        let xml = match get(payload) {
            Some(Value::Blob(b)) => Some(payload_text(b)),
            Some(Value::Text(t)) => Some(t.clone()),
            _ => None,
        };
        // A tile repeats its captions for each size: each once, in order.
        let mut lines = xml.as_deref().map(texts).unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        lines.retain(|l| seen.insert(l.clone()));
        let app = get(handler).and_then(Value::as_int).map(|h| {
            apps.get(&h)
                .cloned()
                .unwrap_or_else(|| (format!("#{h}"), None))
        });
        row.title = lines
            .first()
            .cloned()
            .or_else(|| app.as_ref().map(|a| a.0.clone()));
        let d = &mut row.data;
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                d.insert(k.into(), Json::from(v));
            }
        };
        put("arrival", arrived);
        put("expiry", date(get(expiry)));
        put("application", app.as_ref().map(|a| a.0.clone()));
        put("app_type", app.and_then(|a| a.1));
        put("notification_type", text(kind_col));
        put("text", (!lines.is_empty()).then(|| lines.join(" | ")));
        put("tag", text(tag));
        put("group", text(group));
        put(
            "payload",
            xml.map(|x| x.chars().take(PAYLOAD_LEN).collect::<String>()),
        );
        row
    };
    let mut rows = Vec::new();
    db.scan(table.root, &mut |rowid, v| {
        rows.push(build(rowid, &v));
        room(rows.len(), MAX_ROWS, "notifications")
    })
    .map_err(|e| e.to_string())?;
    // What was deleted and is still in the file, after the rows that are there.
    for gone in db.recover(&table).unwrap_or_default() {
        if !room(rows.len(), MAX_ROWS, "notifications") {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_of_a_payload_is_every_text_element() {
        let xml = "<toast><visual><binding template=\"ToastText02\"><text id=\"1\">Nouveau  message</text>\
                   <text id=\"2\">de Jean &amp; Marie</text><textBox/><text/></binding></visual></toast>";
        assert_eq!(texts(xml), ["Nouveau  message", "de Jean & Marie"]);
        assert!(texts("<tile/>").is_empty());
        // A payload cut short stops without a panic.
        assert!(texts("<text>abc").is_empty());
    }

    #[test]
    fn a_payload_is_utf8_or_utf16() {
        assert_eq!(payload_text(b"<tile/>"), "<tile/>");
        let wide: Vec<u8> = "<tile/>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(payload_text(&wide), "<tile/>");
        let mut bom = vec![0xFF, 0xFE];
        bom.extend(&wide);
        assert_eq!(payload_text(&bom), "<tile/>");
    }
}
