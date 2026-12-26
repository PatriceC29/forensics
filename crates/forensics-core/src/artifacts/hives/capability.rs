//! The Capability Access Manager (Windows 10 and later): which applications
//! asked to use the camera, the microphone, the location and the like, and
//! when they last did -- `ConsentStore\<capability>\<package>` for store
//! applications, `...\NonPackaged\<path with # for \>` for the others. Kept
//! per machine (`SOFTWARE`) and per user (`NTUSER.DAT`).

use super::{put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le64};
use crate::registry::Key;

const STORE: &str = "Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore";

/// The applications of the consent store that were *used* -- the ones with a
/// start or a stop time (the others only hold a setting, by the hundred).
/// `prefix` is what leads to `Microsoft` in this hive (`Software\` in a user
/// hive, nothing in `SOFTWARE`); `scope`: `user` or `machine`.
pub(super) fn consent(c: &Ctx, prefix: &str, scope: &str) -> Vec<NewArtifact> {
    let base = format!("{prefix}{STORE}");
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let time = |k: &Key, name: &str| {
        c.hive
            .value(k, name)
            .and_then(|v| le64(&v.data, 0))
            .and_then(filetime_utc)
    };
    let mut rows = Vec::new();
    for capability in c.hive.subkeys(&root) {
        let cap_path = format!("{base}\\{}", capability.name);
        let mut apps: Vec<(Key, String, bool)> = Vec::new();
        for k in c.hive.subkeys(&capability) {
            if k.name.eq_ignore_ascii_case("NonPackaged") {
                for app in c.hive.subkeys(&k) {
                    // `C:#Windows#System32#cmd.exe`.
                    let name = app.name.replace('#', "\\");
                    apps.push((app, name, false));
                }
            } else {
                let name = k.name.clone();
                apps.push((k, name, true));
            }
        }
        for (app, name, packaged) in apps {
            let (start, stop) = (
                time(&app, "LastUsedTimeStart"),
                time(&app, "LastUsedTimeStop"),
            );
            if start.is_none() && stop.is_none() {
                continue;
            }
            let mut row = c.row("capability_access", &cap_path, &app);
            row.occurred = start.clone().or_else(|| stop.clone());
            row.origin_locator = Some(format!("{}\\{cap_path}\\{}", c.name, app.name));
            row.title = Some(name.clone());
            put(&mut row, "capability", Some(capability.name.clone()));
            put(&mut row, "application", Some(name));
            put(
                &mut row,
                "app_type",
                Some(if packaged { "store" } else { "desktop" }),
            );
            put(&mut row, "scope", Some(scope));
            put(&mut row, "permission", c.text(&app, "Value"));
            put(&mut row, "last_used_start", start);
            put(&mut row, "last_used_stop", stop);
            rows.push(row);
        }
    }
    rows
}
