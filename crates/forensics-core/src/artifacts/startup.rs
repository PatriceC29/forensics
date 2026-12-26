//! Startup folders: programs and shortcuts Windows runs at logon -- the
//! all-users folder under `ProgramData` and each user's under `AppData`.
//! A shortcut is followed to its target (`viewer::lnk`); anything else is
//! the program itself. (The `Run` keys are "AutoRun Items".)

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::viewer::lnk;

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let name = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let all_users = input.path.to_lowercase().contains("/programdata/");
    let mut row = NewArtifact {
        kind: "startup_items".into(),
        title: Some(name.clone()),
        ..Default::default()
    };
    row.data.insert("name".into(), name.clone().into());
    row.data.insert(
        "scope".into(),
        if all_users { "all users" } else { "user" }.into(),
    );
    row.data.insert("entry_type".into(), "Startup".into());
    let mut target = None;
    if name.to_lowercase().ends_with(".lnk") {
        let bytes = input
            .source
            .read_range(0..input.source.len().min(1 << 20))
            .map_err(|e| e.to_string())?;
        if let Some(groups) = lnk::parse(&bytes) {
            let get = |g: &str, c: &str| {
                groups
                    .iter()
                    .find(|(n, _)| n == g)
                    .and_then(|(_, items)| items.iter().find(|(k, _)| k == c))
                    .map(|(_, v)| v.clone())
            };
            target = get("lnkTarget", "localPath")
                .or_else(|| get("lnkTarget", "idListPath"))
                .or_else(|| get("lnkTarget", "relativePath"));
            if let Some(a) = get("lnkTarget", "arguments") {
                row.data.insert("arguments".into(), a.into());
            }
            row.occurred = get("lnk", "targetModified");
        }
    }
    row.data.insert(
        "path".into(),
        target.unwrap_or_else(|| input.path.to_string()).into(),
    );
    Ok(vec![row])
}
