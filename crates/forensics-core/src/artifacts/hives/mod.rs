//! Artefacts read from registry hives (`crate::registry`): the system ones
//! (`SYSTEM`, `SOFTWARE`, `SAM`) and each user's (`NTUSER.DAT`). One reader
//! per artefact, grouped by the hive they live in; [`read`] opens the hive
//! (with its transaction logs beside it, when it was not cleanly written)
//! and runs the readers asked for. What each value means -- and which
//! Windows versions differ -- is in `docs/artefacts-windows.md`.

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::Value;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::DataSource;
use crate::filesystem::archive::{filetime_utc, le64};
use crate::registry::{Hive, Key, Value as RegValue};

mod amcache;
mod capability;
mod deleted;
mod mounted;
pub(super) use mounted::open as open_sibling_hive;
mod ntuser;
mod office;
mod sam;
mod shell;
mod software;
mod system;
#[cfg(test)]
mod tests;

/// A kind of hive the readers know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiveKind {
    System,
    Software,
    Sam,
    NtUser,
    /// `UsrClass.dat`: a user's shell settings (Windows 7 and later).
    UsrClass,
    /// `Amcache.hve`.
    Amcache,
}

impl HiveKind {
    /// The artefacts this hive feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            HiveKind::System => &[
                "timezone",
                "system_services",
                "shim_cache",
                "connected_devices",
                "networking",
                "os_info",
                "bam",
                "known_dlls",
                "registry_deleted",
            ],
            HiveKind::Software => &[
                "os_info",
                "networking",
                "autorun",
                "user_accounts",
                "default_browser",
                "capability_access",
                "logon_banner",
                "registry_deleted",
            ],
            HiveKind::Sam => &["user_accounts", "registry_deleted"],
            HiveKind::NtUser => &[
                "userassist",
                "mru.run_commands",
                "mru.recent",
                "mru.opened_saved",
                "mru.folder_access",
                "shellbags",
                "application_usage",
                "autorun",
                "default_browser",
                "file_associations",
                "mount_points",
                "mru.typed_paths",
                "mru.typed_urls",
                "mru.searches",
                "muicache",
                "rdp",
                "office.recent",
                "office.trusted",
                "capability_access",
                "network_shares",
                "apps.paint",
                "apps.wordpad",
                "apps.media_player",
                "apps.regedit",
                "registry_deleted",
            ],
            HiveKind::UsrClass => &["shellbags", "muicache", "registry_deleted"],
            HiveKind::Amcache => &["amcache", "registry_deleted"],
        }
    }
}

/// The hive a path is, from its lowercase `/` path.
pub fn classify(lower: &str) -> Option<HiveKind> {
    let name = lower.rsplit('/').next().unwrap_or("");
    if lower.contains("/windows/system32/config/") && !lower.contains("/systemprofile/") {
        return match name {
            "system" => Some(HiveKind::System),
            "software" => Some(HiveKind::Software),
            "sam" => Some(HiveKind::Sam),
            _ => None,
        };
    }
    match name {
        "ntuser.dat" => Some(HiveKind::NtUser),
        "usrclass.dat" => Some(HiveKind::UsrClass),
        "amcache.hve" => Some(HiveKind::Amcache),
        _ => None,
    }
}

/// What every reader works with.
pub(super) struct Ctx<'a> {
    pub hive: &'a Hive,
    /// The hive's name for locators (`SYSTEM`, `NTUSER.DAT`...).
    pub name: &'a str,
}

impl Ctx<'_> {
    /// A new row of `kind` for `key`: its locator is the key's path, its
    /// date the key's last write.
    pub fn row(&self, kind: &str, path: &str, key: &Key) -> NewArtifact {
        NewArtifact {
            kind: kind.into(),
            occurred: key.last_written.clone(),
            origin_locator: Some(format!("{}\\{}", self.name, path)),
            ..Default::default()
        }
    }

    /// A value of `key` as text (strings, numbers, lists).
    pub fn text(&self, key: &Key, name: &str) -> Option<String> {
        self.hive
            .value(key, name)
            .map(|v| v.display())
            .filter(|s| !s.is_empty())
    }

    pub fn number(&self, key: &Key, name: &str) -> Option<u64> {
        self.hive.value(key, name).and_then(|v| v.as_u64())
    }
}

/// `row.data[col] = value` when there is one.
pub(super) fn put(row: &mut NewArtifact, col: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        row.data.insert(col.into(), v.into());
    }
}

/// A FILETIME stored as eight bytes (`REG_BINARY`, `REG_QWORD` or the
/// registry's `FILETIME` type), as naive UTC.
pub(super) fn filetime_value(v: &RegValue) -> Option<String> {
    filetime_utc(le64(&v.data, 0)?)
}

/// The control set the system booted with (`Select\Current`), as its key
/// name -- `ControlSet001` when the hive doesn't say.
pub(super) fn current_control_set(h: &Hive) -> String {
    h.key("Select")
        .and_then(|k| h.value(&k, "Current"))
        .and_then(|v| v.as_u32())
        .map(|n| format!("ControlSet{n:03}"))
        .filter(|name| h.key(name).is_some())
        .unwrap_or_else(|| "ControlSet001".into())
}

/// Reads one hive for the `wanted` artefacts.
pub fn read(
    kind: HiveKind,
    input: &Input,
    wanted: &HashSet<&str>,
) -> Result<Vec<NewArtifact>, String> {
    if !kind.kinds().iter().any(|k| wanted.contains(k)) {
        return Ok(Vec::new());
    }
    // An empty file is no hive and no error: Windows 10 1803+ leaves the
    // `RegBack` copies at zero bytes.
    if input.source.is_empty() {
        return Ok(Vec::new());
    }
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let logs: Vec<Arc<dyn DataSource>> = [".LOG1", ".LOG2", ".LOG"]
        .iter()
        .filter_map(|ext| (input.sibling)(&format!("{file}{ext}")))
        .collect();
    let log_refs: Vec<&dyn DataSource> = logs.iter().map(|l| l.as_ref()).collect();
    let hive = Hive::open_with_logs(input.source.as_ref(), &log_refs).map_err(|e| e.to_string())?;
    let ctx = Ctx {
        hive: &hive,
        name: file,
    };
    let want = |k: &str| wanted.contains(k);
    let mut rows = Vec::new();
    if want("registry_deleted") {
        rows.extend(deleted::rows(&ctx));
    }
    match kind {
        HiveKind::System => {
            if want("timezone") {
                rows.extend(system::timezone(&ctx));
            }
            if want("system_services") {
                rows.extend(system::services(&ctx));
            }
            if want("shim_cache") {
                rows.extend(system::shim_cache(&ctx));
            }
            if want("connected_devices") {
                rows.extend(system::devices(&ctx));
            }
            if want("networking") {
                rows.extend(system::interfaces(&ctx));
            }
            if want("os_info") {
                rows.extend(system::os_info(&ctx));
            }
            if want("bam") {
                rows.extend(system::bam(&ctx));
            }
            if want("known_dlls") {
                rows.extend(system::known_dlls(&ctx));
            }
        }
        HiveKind::Software => {
            if want("os_info") {
                rows.extend(software::os_info(&ctx));
            }
            if want("networking") {
                rows.extend(software::network_profiles(&ctx));
            }
            if want("autorun") {
                rows.extend(software::autorun(&ctx));
            }
            if want("user_accounts") {
                rows.extend(software::profiles(&ctx));
            }
            if want("default_browser") {
                rows.extend(software::default_browser(&ctx));
            }
            if want("application_usage") {
                rows.extend(software::application_usage(&ctx));
            }
            if want("scheduled_tasks") {
                rows.extend(software::task_cache(&ctx));
            }
            if want("capability_access") {
                rows.extend(capability::consent(&ctx, "", "machine"));
            }
            if want("logon_banner") {
                rows.extend(software::logon_banner(&ctx));
            }
        }
        HiveKind::Sam => {
            if want("user_accounts") {
                rows.extend(sam::users(&ctx, input));
            }
        }
        HiveKind::NtUser => {
            if want("userassist") {
                rows.extend(ntuser::userassist(&ctx));
            }
            if want("mru.run_commands") {
                rows.extend(ntuser::run_mru(&ctx));
            }
            if want("mru.recent") {
                rows.extend(ntuser::recent_docs(&ctx));
            }
            if want("mru.opened_saved") {
                rows.extend(shell::opened_saved(&ctx));
            }
            if want("mru.folder_access") {
                rows.extend(shell::folder_access(&ctx));
            }
            if want("shellbags") {
                rows.extend(shell::shellbags(&ctx));
            }
            if want("application_usage") {
                rows.extend(ntuser::application_usage(&ctx));
            }
            if want("autorun") {
                rows.extend(ntuser::autorun(&ctx));
            }
            if want("default_browser") {
                rows.extend(ntuser::default_browser(&ctx));
            }
            if want("file_associations") {
                rows.extend(ntuser::file_associations(&ctx));
            }
            if want("mount_points") {
                rows.extend(ntuser::mount_points(&ctx, &mounted::load(input)));
            }
            if want("mru.typed_urls") {
                rows.extend(ntuser::typed_urls(&ctx));
            }
            if want("mru.typed_paths") {
                rows.extend(ntuser::typed_paths(&ctx));
            }
            if want("mru.searches") {
                rows.extend(ntuser::searches(&ctx));
            }
            if want("muicache") {
                rows.extend(ntuser::muicache(&ctx));
            }
            if want("rdp") {
                rows.extend(ntuser::rdp(&ctx));
            }
            if want("office.recent") {
                rows.extend(office::recent(&ctx));
            }
            if want("office.trusted") {
                rows.extend(office::trusted(&ctx));
            }
            if want("capability_access") {
                rows.extend(capability::consent(&ctx, "Software\\", "user"));
            }
            if want("network_shares") {
                rows.extend(ntuser::network_shares(&ctx));
            }
            if want("apps.regedit") {
                rows.extend(ntuser::regedit(&ctx));
            }
            for app in ["apps.paint", "apps.wordpad", "apps.media_player"] {
                if want(app) {
                    rows.extend(ntuser::applet_recent(&ctx, app));
                }
            }
        }
        HiveKind::UsrClass => {
            if want("shellbags") {
                rows.extend(shell::shellbags(&ctx));
            }
            if want("muicache") {
                rows.extend(ntuser::muicache(&ctx));
            }
        }
        HiveKind::Amcache => {
            if want("amcache") {
                rows.extend(amcache::entries(&ctx));
            }
        }
    }
    // A hive that could not be brought up to date says so, on every row.
    if hive.dirty {
        let note = match &hive.recovery {
            Some(r) if r.applied > 0 => format!("recovered from {} log entries", r.applied),
            Some(r) if r.valid_entries > 0 => format!(
                "not recovered: logs start at sequence {} but the hive is at {}",
                r.first_sequence.unwrap_or(0),
                r.primary_sequence
            ),
            _ => "not recovered: no usable transaction log".into(),
        };
        for r in &mut rows {
            r.data
                .insert("hive_state".into(), format!("dirty ({note})").into());
        }
    }
    Ok(rows)
}
