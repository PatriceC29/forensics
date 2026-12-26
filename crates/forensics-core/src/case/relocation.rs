//! Missing sources and their relocation (§6.4): a physical disk, an image
//! file or a folder recorded in a case is routinely moved after the case
//! was created. At case open, every source whose own location is no longer
//! reachable is reported ([`find_missing`]); the examiner can point it at
//! its new location ([`relocate_path`]/[`relocate_device`], after the
//! compatibility checks below) or leave it unavailable -- it stays in the
//! case, unreachable until relocated. Availability is a fact about the
//! examiner's machine, not about the case, so it is re-checked at every
//! open rather than stored (the journal records what was decided).
//!
//! Only a source that points *outside* the case is relocatable: a file,
//! an image, a folder (`origin_path`) or a physical device (`device_id`).
//! Everything else (a partition, a volume, a snapshot, ...) is read
//! through its parent and follows it; a folder's own files follow the
//! folder (their paths are rebased with it).

use std::path::Path;

use forensics_device_protocol::{DeviceInfo, DeviceKind};
use rusqlite::Connection;

use super::sources::PersistedSource;
use super::CaseError;

/// What a relocatable source points at -- decides the picker offered and
/// the checks run on the new location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RelocationKind {
    File,
    Image,
    Folder,
    Device,
}

pub fn relocation_kind(backend_kind: &str) -> Option<RelocationKind> {
    match backend_kind {
        "local_file" => Some(RelocationKind::File),
        "raw_image" | "e01_image" | "dmg_image" | "vhd_image" | "vhdx_image" | "vmdk_image"
        | "vdi_image" | "qcow2_image" | "aff4_image" => Some(RelocationKind::Image),
        "folder" => Some(RelocationKind::Folder),
        "physical_device" => Some(RelocationKind::Device),
        _ => None,
    }
}

/// Whether a path-based source is reachable where the case says it is --
/// present *and* of the right kind (a folder where a file was is missing).
/// An unreadable location (permission denied, disconnected share) counts
/// as missing too: its content isn't accessible either way.
pub fn path_present(source: &PersistedSource, kind: RelocationKind) -> bool {
    let Some(path) = source.origin_path.as_deref() else {
        return false;
    };
    match std::fs::metadata(path) {
        Ok(m) if kind == RelocationKind::Folder => m.is_dir(),
        Ok(m) => m.is_file(),
        Err(_) => false,
    }
}

fn kind_str(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Physical => "physical",
        DeviceKind::Logical => "logical",
    }
}

/// Whether a recorded device is attached right now: by its volume UUID when
/// it has one (a device id can change between sessions -- `disk3s1` then
/// `disk5s1` on macOS), otherwise by device id, with the same kind and
/// size (the same id can name another disk after a reboot).
pub fn device_present(source: &PersistedSource, devices: &[DeviceInfo]) -> bool {
    if let Some(uuid) = source.volume_uuid.as_deref() {
        return devices
            .iter()
            .any(|d| d.volume_uuid.as_deref() == Some(uuid));
    }
    let Some(id) = source.device_id.as_deref() else {
        return false;
    };
    devices.iter().any(|d| {
        d.device_id == id
            && source.size_bytes.is_none_or(|s| s == d.size_bytes)
            && source
                .device_kind
                .as_deref()
                .is_none_or(|k| k == kind_str(d.kind))
    })
}

/// The relocatable sources that aren't reachable, top-most only: a missing
/// source whose ancestor is itself missing and relocatable isn't reported
/// (relocating the ancestor may bring it back -- a folder's files, a
/// disk's volumes). `present` answers for one relocatable source.
pub fn find_missing(
    sources: &[PersistedSource],
    present: impl Fn(&PersistedSource, RelocationKind) -> bool,
) -> Vec<i64> {
    use std::collections::{HashMap, HashSet};
    let parent: HashMap<i64, Option<i64>> = sources.iter().map(|s| (s.id, s.parent_id)).collect();
    let missing: HashSet<i64> = sources
        .iter()
        .filter(|s| relocation_kind(&s.backend_kind).is_some_and(|k| !present(s, k)))
        .map(|s| s.id)
        .collect();
    let has_missing_ancestor = |mut id: i64| {
        // Bounded: a parent cycle can't exist in a well-formed case, but a
        // damaged one must not hang the case open.
        for _ in 0..sources.len() {
            match parent.get(&id).copied().flatten() {
                Some(p) if missing.contains(&p) => return true,
                Some(p) => id = p,
                None => return false,
            }
        }
        false
    };
    sources
        .iter()
        .filter(|s| missing.contains(&s.id) && !has_missing_ancestor(s.id))
        .map(|s| s.id)
        .collect()
}

/// Why a picked location can't stand in for a source -- each checked
/// before anything is written, so a refusal changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase", tag = "reason")]
pub enum Incompatibility {
    NotAFile,
    NotAFolder,
    /// Another source of the case already points there.
    AlreadyInCase,
    SizeMismatch {
        expected: u64,
        found: u64,
    },
    /// An image of another format (`raw_image` picked for an `e01_image`).
    FormatMismatch {
        expected: String,
        found: String,
    },
    /// Smaller than the partitions recorded inside it reach.
    ImageTooSmall {
        needed: u64,
        found: u64,
    },
    /// None of the files and folders recorded directly inside it are there.
    UnrelatedFolder,
    DeviceNotFound,
    DeviceKindMismatch {
        expected: String,
        found: String,
    },
    /// Another volume (its UUID differs from the recorded one).
    VolumeMismatch,
}

/// A file source's new location: a regular file of the recorded size.
/// Returns its size.
pub fn check_file(source: &PersistedSource, path: &str) -> Result<u64, Incompatibility> {
    let meta = std::fs::metadata(path).map_err(|_| Incompatibility::NotAFile)?;
    if !meta.is_file() {
        return Err(Incompatibility::NotAFile);
    }
    check_size(source.size_bytes, meta.len())?;
    Ok(meta.len())
}

fn check_size(recorded: Option<u64>, found: u64) -> Result<(), Incompatibility> {
    match recorded {
        Some(expected) if expected != found => {
            Err(Incompatibility::SizeMismatch { expected, found })
        }
        _ => Ok(()),
    }
}

/// An image's new location, once opened: same format, same size when the
/// case knows it, and in any case large enough for every partition
/// recorded inside it. `children`: the image's direct children.
pub fn check_image(
    source: &PersistedSource,
    children: &[&PersistedSource],
    opened_kind: &str,
    opened_size: u64,
) -> Result<(), Incompatibility> {
    if opened_kind != source.backend_kind {
        return Err(Incompatibility::FormatMismatch {
            expected: source.backend_kind.clone(),
            found: opened_kind.to_string(),
        });
    }
    check_size(source.size_bytes, opened_size)?;
    let needed = children
        .iter()
        .filter_map(|c| Some(c.partition_offset? + c.size_bytes?))
        .max()
        .unwrap_or(0);
    if needed > opened_size {
        return Err(Incompatibility::ImageTooSmall {
            needed,
            found: opened_size,
        });
    }
    Ok(())
}

/// A folder's new location: a directory holding at least one of the
/// entries recorded directly inside the old one (none at all means another
/// folder was picked; some missing is fine -- those are reported missing
/// on their own afterwards). `children`: the folder's direct children.
pub fn check_folder(children: &[&PersistedSource], path: &str) -> Result<(), Incompatibility> {
    let dir = Path::new(path);
    if !dir.is_dir() {
        return Err(Incompatibility::NotAFolder);
    }
    let names: Vec<&str> = children
        .iter()
        .filter_map(|c| Path::new(c.origin_path.as_deref()?).file_name()?.to_str())
        .collect();
    if !names.is_empty() && !names.iter().any(|n| dir.join(n).exists()) {
        return Err(Incompatibility::UnrelatedFolder);
    }
    Ok(())
}

/// A device's new location: attached, of the same kind and size, and the
/// same volume when both carry a UUID.
pub fn check_device<'a>(
    source: &PersistedSource,
    devices: &'a [DeviceInfo],
    device_id: &str,
) -> Result<&'a DeviceInfo, Incompatibility> {
    let device = devices
        .iter()
        .find(|d| d.device_id == device_id)
        .ok_or(Incompatibility::DeviceNotFound)?;
    if let Some(expected) = source.device_kind.as_deref() {
        let found = kind_str(device.kind);
        if expected != found {
            return Err(Incompatibility::DeviceKindMismatch {
                expected: expected.to_string(),
                found: found.to_string(),
            });
        }
    }
    check_size(source.size_bytes, device.size_bytes)?;
    if let (Some(a), Some(b)) = (source.volume_uuid.as_deref(), device.volume_uuid.as_deref()) {
        if a != b {
            return Err(Incompatibility::VolumeMismatch);
        }
    }
    Ok(device)
}

/// The new `origin_path` of `source_id` and of every descendant whose own
/// path lies under the old one (a folder's files and subfolders, same place
/// under `new_path`), without writing anything -- shared by the collision
/// check and [`relocate_path`], so both work from the exact same plan.
pub fn rebased_paths(
    conn: &Connection,
    source_id: i64,
    new_path: &str,
) -> Result<Vec<(i64, String)>, CaseError> {
    let old: Option<String> = conn.query_row(
        "SELECT origin_path FROM source WHERE id = ?1",
        [source_id],
        |r| r.get(0),
    )?;
    let mut plan = vec![(source_id, new_path.to_string())];
    let Some(old) = old else { return Ok(plan) };
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id) AS (
            SELECT id FROM source WHERE parent_source_id = ?1
            UNION
            SELECT source.id FROM source JOIN subtree ON source.parent_source_id = subtree.id
         )
         SELECT id, origin_path FROM source
         WHERE id IN (SELECT id FROM subtree) AND origin_path IS NOT NULL AND deleted_on IS NULL",
    )?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([source_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, path) in rows {
        // Component-wise, so `/cases/a` never matches `/cases/ab/...`.
        if let Ok(rest) = Path::new(&path).strip_prefix(&old) {
            plan.push((
                id,
                Path::new(new_path)
                    .join(rest)
                    .to_string_lossy()
                    .into_owned(),
            ));
        }
    }
    Ok(plan)
}

/// Whether applying `plan` would give a path that another live source of
/// the case -- one the plan doesn't move itself -- already points at: two
/// rows sharing an `origin_path` make reopening by path ambiguous. Checks
/// the whole plan, not just its root: a folder moved over another folder
/// already in the case collides through its contents.
pub fn plan_collides(conn: &Connection, plan: &[(i64, String)]) -> Result<bool, CaseError> {
    // One pass over the table, not one query per planned path: without an
    // index on `origin_path` a lookup costs ~2 ms, i.e. ~100 s for a folder
    // of 50 000 files (measured). Every live row is checked, so a path
    // shared by a moved row *and* an unmoved one still counts.
    let moved: std::collections::HashSet<i64> = plan.iter().map(|(id, _)| *id).collect();
    // Compared as paths, component by component: on Windows `/` and `\`
    // are both separators, so `C:/x/f` and `C:\x\f` are one file.
    let wanted: std::collections::HashSet<&Path> = plan.iter().map(|(_, p)| Path::new(p)).collect();
    let mut stmt = conn.prepare(
        "SELECT id, origin_path FROM source WHERE deleted_on IS NULL AND origin_path IS NOT NULL",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let path: String = row.get(1)?;
        if !moved.contains(&id) && wanted.contains(Path::new(&path)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether another live source of the case already points at `path`.
pub fn path_taken(conn: &Connection, source_id: i64, path: &str) -> Result<bool, CaseError> {
    plan_collides(conn, &[(source_id, path.to_string())])
}

/// Applies [`rebased_paths`]'s plan. Returns the ids whose row changed.
pub fn relocate_path(
    conn: &Connection,
    source_id: i64,
    new_path: &str,
) -> Result<Vec<i64>, CaseError> {
    let plan = rebased_paths(conn, source_id, new_path)?;
    for (id, path) in &plan {
        conn.execute(
            "UPDATE source SET origin_path = ?1 WHERE id = ?2",
            rusqlite::params![path, id],
        )?;
    }
    Ok(plan.into_iter().map(|(id, _)| id).collect())
}

/// Points a device source at the device now attached as `device`.
pub fn relocate_device(
    conn: &Connection,
    source_id: i64,
    device: &DeviceInfo,
) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE source SET device_id = ?1, volume_uuid = COALESCE(?2, volume_uuid) WHERE id = ?3",
        rusqlite::params![device.device_id, device.volume_uuid, source_id],
    )?;
    Ok(())
}

/// Records a source's size the first time it's known -- files and images
/// added directly used to be recorded without one, which a relocation then
/// has nothing to check against.
pub fn set_size_if_unknown(conn: &Connection, source_id: i64, size: u64) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE source SET size_bytes = ?1 WHERE id = ?2 AND size_bytes IS NULL",
        rusqlite::params![size as i64, source_id],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
