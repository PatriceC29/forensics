//! Shortcuts (`.lnk`) of the places a user leaves them: `Recent` (what was
//! opened -- Explorer makes one for each file), Office's own `Recent`, the
//! desktop, the Start menu, Quick Launch and SendTo. A shortcut keeps the
//! target's dates and size *as they were when it was made* -- proof a file
//! existed even when it is gone -- its volume, and the machine and network
//! card it came from (the distributed-link tracker). The startup folders'
//! shortcuts are "Startup items"; the ones in jump lists are theirs.
//! The shortcut file's own dates are on its row in the file browser.

use super::{jumplist, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::viewer::lnk;

/// Which of those places a (lower-case, `/`-separated) path is in, for a
/// `.lnk` of a user's profile, of the all-users data or of an old
/// `Documents and Settings`; `None` elsewhere (program folders hold
/// thousands of shortcuts that say nothing about anyone).
pub(super) fn location(lower: &str) -> Option<&'static str> {
    if !(lower.contains("/users/")
        || lower.contains("/documents and settings/")
        || lower.contains("/programdata/"))
    {
        return None;
    }
    [
        ("/microsoft/office/recent/", "Office Recent"),
        ("/recent/", "Recent"),
        ("/desktop/", "Desktop"),
        ("/start menu/", "Start Menu"),
        ("/quick launch/", "Quick Launch"),
        ("/sendto/", "SendTo"),
    ]
    .into_iter()
    .find(|(part, _)| lower.contains(part))
    .map(|(_, name)| name)
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(1 << 20))
        .map_err(|e| e.to_string())?;
    let Some(groups) = lnk::parse(&bytes) else {
        // Not a shortcut after all, or damaged: nothing to say.
        return Ok(Vec::new());
    };
    let name = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let mut row = NewArtifact {
        kind: "shortcuts".into(),
        ..Default::default()
    };
    row.data.insert("name".into(), name.into());
    if let Some(place) = location(&input.path.to_lowercase().replace('\\', "/")) {
        row.data.insert("location".into(), place.into());
    }
    // The columns jump lists share: target, arguments, volume, target dates.
    jumplist::link_columns(&bytes, &mut row);
    let get = |g: &str, c: &str| -> Option<String> {
        groups
            .iter()
            .find(|(n, _)| n == g)?
            .1
            .iter()
            .find(|(k, _)| k == c)
            .map(|(_, v)| v.clone())
    };
    let d = &mut row.data;
    for (group, code, column) in [
        ("lnkTarget", "workingDir", "working_dir"),
        ("lnkTarget", "networkShare", "network_share"),
        ("lnk", "description", "description"),
        ("lnk", "attributes", "attributes"),
        ("lnkVolume", "driveType", "drive_type"),
        ("lnkTracker", "machineId", "machine_id"),
        ("lnkTracker", "macAddress", "mac_address"),
    ] {
        if let Some(v) = get(group, code) {
            d.insert(column.into(), v.into());
        }
    }
    // "4096 bytes" in the viewer's own wording: the number.
    if let Some(n) = get("lnk", "targetSize").and_then(|s| {
        s.split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
    }) {
        d.insert("target_size".into(), n.into());
    }
    row.occurred = d
        .get("target_modified")
        .or_else(|| d.get("target_created"))
        .and_then(|v| v.as_str())
        .map(String::from);
    if row.title.is_none() {
        row.title = Some(name.to_string());
    }
    Ok(vec![row])
}
