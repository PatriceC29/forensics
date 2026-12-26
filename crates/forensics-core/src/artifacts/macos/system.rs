//! The machine's own records: what was installed and when
//! (`InstallHistory.plist`), its backups (`com.apple.TimeMachine.plist`) and the
//! login window (who logged in last, what was open when they left).

use super::*;

/// `InstallHistory.plist`: one entry for each installation or update.
pub(super) fn install_history(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for item in doc
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Plist::as_dictionary)
    {
        let mut a = row("macos.install_history");
        a.occurred = plist_date(item.get("date"));
        let name = show(item.get("displayName"));
        a.title = name.clone();
        let when = a.occurred.clone();
        put(&mut a, "timestamp", when);
        put(&mut a, "name", name);
        put(&mut a, "version", show(item.get("displayVersion")));
        put(&mut a, "process", show(item.get("processName")));
        put(&mut a, "content_type", show(item.get("contentType")));
        if let Some(ids) = item.get("packageIdentifiers").and_then(Plist::as_array) {
            let list: Vec<String> = ids.iter().filter_map(|i| show(Some(i))).collect();
            if !list.is_empty() {
                a.data.insert("packages".into(), list.into());
            }
        }
        rows.push(a);
        if !room(rows.len(), MAX_ROWS, "installations") {
            break;
        }
    }
    Ok(rows)
}

/// A package receipt (`/private/var/db/receipts/<identifier>.plist`): what was
/// installed, which version, by which process, and when.
pub(super) fn receipt(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut a = row("macos.package_receipts");
    a.occurred = plist_date(d.get("InstallDate"));
    let id = show(d.get("PackageIdentifier"));
    a.title = id.clone();
    let when = a.occurred.clone();
    put(&mut a, "timestamp", when);
    put(&mut a, "package", id);
    put(&mut a, "version", show(d.get("PackageVersion")));
    put(&mut a, "process", show(d.get("InstallProcessName")));
    put(&mut a, "prefix", show(d.get("InstallPrefixPath")));
    put(&mut a, "file", show(d.get("PackageFileName")));
    Ok(vec![a])
}

/// `com.apple.TimeMachine.plist`: the backup disks, the dates of their backups
/// and what the user excluded from them.
pub(super) fn time_machine(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let top_name = show(root.get("LocalizedDiskImageVolumeName"));
    for dest in root
        .get("Destinations")
        .and_then(Plist::as_array)
        .into_iter()
        .flatten()
        .filter_map(Plist::as_dictionary)
    {
        let name = show(dest.get("VolumeName"))
            .or_else(|| show(dest.get("LastKnownVolumeName")))
            .or_else(|| top_name.clone());
        let base = |event: &str, date: Option<String>| {
            let mut a = row("macos.time_machine");
            a.occurred = date.clone();
            a.title = name.clone();
            put(&mut a, "event", Some(event.into()));
            put(&mut a, "date", date);
            put(&mut a, "destination", name.clone());
            put(&mut a, "destination_id", show(dest.get("DestinationID")));
            put(&mut a, "filesystem", show(dest.get("FilesystemTypeName")));
            put(
                &mut a,
                "encryption",
                show(dest.get("LastKnownEncryptionState")),
            );
            put_number(&mut a, "bytes_used", plist_int(dest.get("BytesUsed")));
            put_number(
                &mut a,
                "bytes_available",
                plist_int(dest.get("BytesAvailable")),
            );
            a
        };
        for date in dest
            .get("SnapshotDates")
            .and_then(Plist::as_array)
            .into_iter()
            .flatten()
        {
            rows.push(base("backup", plist_date(Some(date))));
        }
        // The disk itself, as of the last backup.
        rows.push(base(
            "destination",
            plist_date(dest.get("ReferenceLocalSnapshotDate")),
        ));
    }
    if let Some(date) = plist_date(root.get("LastConfigurationTraceDate")) {
        let mut a = row("macos.time_machine");
        a.occurred = Some(date.clone());
        a.title = top_name.clone();
        put(&mut a, "event", Some("configuration".into()));
        put(&mut a, "date", Some(date));
        put(&mut a, "destination", top_name);
        rows.push(a);
    }
    // What the user kept out of the backups.
    for key in ["SkipPaths", "ExcludeByPath"] {
        for path in root
            .get(key)
            .and_then(Plist::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| show(Some(p)))
        {
            let mut a = row("macos.time_machine");
            a.title = Some(path.clone());
            put(&mut a, "event", Some("excluded".into()));
            put(&mut a, "path", Some(path));
            rows.push(a);
        }
    }
    Ok(rows)
}

/// `com.apple.loginwindow.plist`, the system's (who logged in last, automatic
/// login) and each user's (the applications to open again at the next login).
pub(super) fn login_window(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(root) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let scope = if input.path.to_lowercase().contains("/users/") {
        "user"
    } else {
        "system"
    };
    let mut rows = Vec::new();
    let mut add = |setting: &str, value: String, date: Option<String>| {
        let mut a = row("macos.login_window");
        a.occurred = date.clone();
        a.title = Some(setting.to_string());
        put(&mut a, "scope", Some(scope.into()));
        put(&mut a, "setting", Some(setting.into()));
        put(&mut a, "value", Some(value));
        put(&mut a, "date", date);
        rows.push(a);
    };
    for (key, v) in root {
        // The disk optimiser's build numbers say nothing of the user.
        if key.starts_with("Optimizer") {
            continue;
        }
        match v {
            Plist::Array(apps) if key == "TALAppsToRelaunchAtLogin" => {
                for app in apps.iter().filter_map(Plist::as_dictionary) {
                    let id = show(app.get("BundleID")).unwrap_or_default();
                    let path = show(app.get("Path"));
                    let hidden = app.get("BackgroundState").and_then(|b| plist_int(Some(b)));
                    let mut value = id;
                    if let Some(p) = path {
                        value = format!("{value} ({p})");
                    }
                    if hidden == Some(2) {
                        value.push_str(", hidden");
                    }
                    add("relaunch_at_login", value, None);
                }
            }
            // Apple's time: the last time the login window crashed.
            Plist::Real(r) if key == "lastLoginPanic" => {
                add(key, r.to_string(), cocoa(*r));
            }
            // Who came to the login window: the recent users, those the window hides,
            // and those who logged in on the console (`AccountInfo`) -- an account deleted
            // since still appears here.
            Plist::Array(names) if matches!(key.as_str(), "RecentUsers" | "HiddenUsersList") => {
                let setting = if key == "RecentUsers" {
                    "recent_user"
                } else {
                    "hidden_user"
                };
                for name in names.iter().filter_map(|n| show(Some(n))) {
                    add(setting, name, None);
                }
            }
            Plist::Dictionary(info) if key == "AccountInfo" => {
                for (group, setting) in
                    [("FirstLogins", "first_login"), ("OnConsole", "on_console")]
                {
                    if let Some(users) = info.get(group).and_then(Plist::as_dictionary) {
                        for name in users.keys() {
                            add(setting, name.clone(), None);
                        }
                    }
                }
            }
            Plist::Array(_) | Plist::Dictionary(_) | Plist::Data(_) | Plist::Uid(_) => {}
            other => {
                if let Some(s) = show(Some(other)) {
                    add(key, s, None);
                }
            }
        }
    }
    Ok(rows)
}

// --- Application permissions (TCC) -----------------------------------------------

/// `com.apple.TCC/TCC.db` -- the user's and the system's: which application was
/// allowed or refused which protected resource (camera, microphone, contacts,
/// disk...), why, and when. The table is `access`; macOS 10.14 and before keep
/// `allowed` (0/1) and `prompt_count`, 10.15 and later `auth_value` (0 refused,
/// 2 allowed, 3 limited) and `auth_reason`.
pub(super) fn tcc(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let lower = input.path.to_lowercase().replace('\\', "/");
    let scope = if lower.contains("/users/") {
        "user"
    } else {
        "system"
    };
    let mut rows = Vec::new();
    for r in table_rows(&db, "access", None) {
        let Some(service) = text_of(&r, "service") else {
            continue;
        };
        let mut a = row("macos.tcc");
        let modified = int_of(&r, "last_modified").and_then(unix_text);
        a.occurred = modified.clone();
        let client = text_of(&r, "client");
        a.title = client.clone();
        let allowed = match (int_of(&r, "auth_value"), int_of(&r, "allowed")) {
            (Some(0), _) | (None, Some(0)) => Some("refused"),
            (Some(1), _) => Some("unknown"),
            (Some(2), _) | (None, Some(1)) => Some("allowed"),
            (Some(3), _) => Some("limited"),
            _ => None,
        };
        let reason = int_of(&r, "auth_reason").map(|n| match n {
            1 => "error".to_string(),
            2 => "the user consented".to_string(),
            3 => "the user set it".to_string(),
            4 => "the system set it".to_string(),
            5 => "service policy".to_string(),
            6 => "device management".to_string(),
            7 => "override".to_string(),
            8 => "usage description missing".to_string(),
            9 => "prompt timed out".to_string(),
            10 => "preflight unknown".to_string(),
            11 => "entitled".to_string(),
            12 => "app type policy".to_string(),
            n => format!("reason {n}"),
        });
        put(
            &mut a,
            "service",
            Some(
                service
                    .strip_prefix("kTCCService")
                    .unwrap_or(&service)
                    .to_string(),
            ),
        );
        put(&mut a, "client", client);
        put(
            &mut a,
            "client_type",
            int_of(&r, "client_type").map(|t| if t == 1 { "path" } else { "bundle" }.to_string()),
        );
        put(&mut a, "allowed", allowed.map(String::from));
        put(&mut a, "reason", reason);
        put_number(&mut a, "prompt_count", int_of(&r, "prompt_count"));
        put(
            &mut a,
            "target",
            text_of(&r, "indirect_object_identifier").filter(|t| t != "UNUSED"),
        );
        put(&mut a, "modified", modified);
        put(&mut a, "scope", Some(scope.into()));
        rows.push(a);
    }
    Ok(rows)
}

// --- The system's version ------------------------------------------------------------

/// `SystemVersion.plist` (what is installed) and `PreviousSystemVersion.plist`
/// (what it was before the last upgrade, in `/private/var/db/`).
pub(super) fn os_version(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let previous = input.path.to_lowercase().contains("previoussystemversion");
    let mut a = row("macos.os_version");
    let name = show(d.get("ProductName"));
    let version =
        show(d.get("ProductUserVisibleVersion")).or_else(|| show(d.get("ProductVersion")));
    a.title = Some(format!(
        "{} {}",
        name.clone().unwrap_or_default(),
        version.clone().unwrap_or_default()
    ))
    .filter(|t| !t.trim().is_empty());
    put(
        &mut a,
        "state",
        Some(if previous { "previous" } else { "current" }.into()),
    );
    put(&mut a, "product", name);
    put(&mut a, "version", version);
    put(&mut a, "build", show(d.get("ProductBuildVersion")));
    put(&mut a, "ios_support", show(d.get("iOSSupportVersion")));
    put(&mut a, "copyright", show(d.get("ProductCopyright")));
    Ok(vec![a])
}
