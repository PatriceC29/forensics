//! snapd's state (`/var/lib/snapd/state.json`): the snaps installed -- each with its
//! revisions, channel and last refresh -- and the changes (installs, refreshes,
//! removals) snapd kept, with the time each was started.

use serde_json::Value;

use crate::artifacts::{put, row, Input};
use crate::case::windows_artifacts::NewArtifact;

fn utc(v: Option<&Value>) -> Option<String> {
    crate::dates::text_after_1970(crate::dates::secs_of(v?.as_str()?)?)
}

/// The snaps and the changes of `state.json`.
pub(super) fn read(input: &Input) -> Vec<NewArtifact> {
    let len = input.source.len().min(64 << 20);
    let Some(state) = input
        .source
        .read_range(0..len)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return Vec::new();
    };
    let Some(data) = state.get("data") else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (name, snap) in data
        .get("snaps")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let current = snap.get("current").and_then(Value::as_str).unwrap_or("");
        // The revision in use, else the last one kept.
        let entry = snap
            .get("sequence")
            .and_then(|s| {
                // Older states: an array of revisions; newer: `{"snap-ids":..., "revisions":[...]}`.
                s.as_array()
                    .or_else(|| s.get("revisions").and_then(Value::as_array))
            })
            .and_then(|a| {
                a.iter()
                    .find(|e| e.get("revision").and_then(Value::as_str) == Some(current))
                    .or_else(|| a.last())
            });
        let text = |k: &str| {
            entry
                .and_then(|e| e.get(k))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let mut a = row("linux.packages");
        let refreshed = utc(snap.get("last-refresh-time"));
        a.occurred = refreshed.clone();
        a.title = Some(name.clone());
        put(&mut a, "package", Some(name.clone()));
        put(
            &mut a,
            "package_version",
            Some(format!(
                "revision {current}{}",
                snap.get("channel")
                    .and_then(Value::as_str)
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default()
            )),
        );
        put(
            &mut a,
            "status",
            Some(
                if snap.get("active").and_then(Value::as_bool) == Some(true) {
                    "snap (active)"
                } else {
                    "snap (inactive)"
                }
                .into(),
            ),
        );
        put(&mut a, "installed_at", refreshed);
        put(
            &mut a,
            "section",
            snap.get("type").and_then(Value::as_str).map(String::from),
        );
        put(&mut a, "description", text("summary"));
        put(
            &mut a,
            "maintainer",
            entry
                .and_then(|e| e.get("publisher"))
                .and_then(|p| p.get("display-name").or_else(|| p.get("username")))
                .and_then(Value::as_str)
                .map(String::from),
        );
        rows.push(a);
    }
    for change in data
        .get("changes")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
    {
        let spawn = utc(change.get("spawn-time"));
        let mut a = row("linux.package_log");
        a.occurred = spawn.clone();
        let summary = change.get("summary").and_then(Value::as_str).unwrap_or("");
        a.title = Some(summary.to_string());
        put(&mut a, "time", spawn);
        put(
            &mut a,
            "action",
            change.get("kind").and_then(Value::as_str).map(String::from),
        );
        // `Install "hello" snap` -> hello.
        put(
            &mut a,
            "package",
            summary.split('"').nth(1).map(String::from),
        );
        put(
            &mut a,
            "command",
            Some(summary.to_string()).filter(|s| !s.is_empty()),
        );
        put(
            &mut a,
            "requested_by",
            change
                .get("status")
                .and_then(Value::as_str)
                .map(|s| format!("status: {s}")),
        );
        put(&mut a, "log", Some("snapd".into()));
        rows.push(a);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;
    use std::sync::Arc;

    #[test]
    fn snaps_and_changes_become_rows() {
        let state = r#"{"data":{"snaps":{"hello":{"type":"app","active":true,"current":"7","channel":"latest/stable",
          "last-refresh-time":"2026-10-01T10:00:00Z",
          "sequence":[{"name":"hello","revision":"6","summary":"old"},{"name":"hello","revision":"7","summary":"Hello world","publisher":{"display-name":"Canonical"}}]},
          "core22":{"type":"base","active":false,"current":"1","sequence":{"revisions":[{"revision":"1"}]}}},
          "changes":{"3":{"kind":"install-snap","summary":"Install \"hello\" snap","status":"Done","spawn-time":"2026-10-01T09:59:58Z"}}}}"#;
        let no = |_: &str| None;
        let input = Input {
            path: "/var/lib/snapd/state.json",
            source: Arc::new(BytesSource::new(state.as_bytes().to_vec())),
            sibling: &no,
        };
        let rows = read(&input);
        assert_eq!(rows.len(), 3);
        let hello = rows.iter().find(|r| r.data["package"] == "hello").unwrap();
        assert_eq!(hello.data["package_version"], "revision 7 (latest/stable)");
        assert_eq!(hello.data["description"], "Hello world");
        assert_eq!(hello.data["maintainer"], "Canonical");
        assert_eq!(hello.data["installed_at"], "2026-10-01 10:00:00");
        let change = rows.iter().find(|r| r.kind == "linux.package_log").unwrap();
        assert_eq!(change.data["action"], "install-snap");
        assert_eq!(change.data["package"], "hello");
        assert_eq!(change.data["time"], "2026-10-01 09:59:58");
        let bad = Input {
            path: "/var/lib/snapd/state.json",
            source: Arc::new(BytesSource::new(b"{".to_vec())),
            sibling: &no,
        };
        assert!(read(&bad).is_empty());
    }
}
