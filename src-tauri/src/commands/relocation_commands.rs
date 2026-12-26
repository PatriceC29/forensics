//! Missing sources at case open, and their relocation (§6.4) -- see
//! `forensics_core::case::relocation`'s module doc. The frontend asks
//! [`find_missing_sources`] right after opening a case, offers each one a
//! location picker suited to its kind, and either calls
//! [`relocate_source`] or leaves it unavailable
//! ([`record_source_unavailable`], journal only: availability is re-checked
//! at every open, never stored).

use forensics_core::case::relocation::{self, Incompatibility, RelocationKind};
use forensics_core::case::sources::{self, PersistedSource};
use forensics_core::case::Case;
use forensics_core::datasource::device_enum;
use forensics_core::datasource::provider::OpenHint;
use serde::Serialize;
use tauri::State;

use super::case_commands::CaseSourceDto;
use crate::state::AppState;

fn case_sources(state: &AppState) -> Result<Vec<PersistedSource>, String> {
    state
        .with_case(|case| sources::list_sources(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// The case row ids of the relocatable sources that aren't reachable, the
/// top-most only (a folder's missing files aren't listed under a missing
/// folder). Devices are only enumerated when the case has one.
#[tauri::command]
pub async fn find_missing_sources(state: State<'_, AppState>) -> Result<Vec<i64>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || missing(&owned_state))
        .await
        .map_err(|e| e.to_string())?
}

fn missing(state: &AppState) -> Result<Vec<i64>, String> {
    let all = case_sources(state)?;
    let has_device = all.iter().any(|s| s.backend_kind == "physical_device");
    let devices = if has_device {
        device_enum::list_devices().map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    Ok(relocation::find_missing(&all, |s, kind| match kind {
        RelocationKind::Device => relocation::device_present(s, &devices),
        _ => relocation::path_present(s, kind),
    }))
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum RelocationOutcome {
    /// Every case row the relocation changed (a folder's contents too).
    Relocated { sources: Vec<CaseSourceDto> },
    /// Nothing written: the picked location can't stand in for the source.
    Incompatible { incompatibility: Incompatibility },
}

/// Points `source_row_id` at `path` (a file, an image or a folder) or at
/// the attached device `device_id`, once the new location has passed the
/// checks for its kind (`relocation::check_*`). An image is opened for
/// real to check its format and size, exactly as it would be read.
#[tauri::command]
pub async fn relocate_source(
    state: State<'_, AppState>,
    source_row_id: i64,
    path: Option<String>,
    device_id: Option<String>,
) -> Result<RelocationOutcome, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        relocate(&owned_state, source_row_id, path, device_id)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn relocate(
    owned_state: &AppState,
    source_row_id: i64,
    path: Option<String>,
    device_id: Option<String>,
) -> Result<RelocationOutcome, String> {
    let all = case_sources(owned_state)?;
    let source = all
        .iter()
        .find(|s| s.id == source_row_id)
        .ok_or("this source is not part of the currently open case")?;
    let kind = relocation::relocation_kind(&source.backend_kind)
        .ok_or("this source is read through its parent and can't be relocated")?;
    let children: Vec<&PersistedSource> = all
        .iter()
        .filter(|s| s.parent_id == Some(source_row_id))
        .collect();
    let incompatible = |i| Ok(RelocationOutcome::Incompatible { incompatibility: i });

    let (from, to, known_size) = match kind {
        RelocationKind::Device => {
            let id = device_id.ok_or("no device picked")?;
            let devices = device_enum::list_devices().map_err(|e| e.to_string())?;
            let device = match relocation::check_device(source, &devices, &id) {
                Ok(d) => d.clone(),
                Err(i) => return incompatible(i),
            };
            with_case(owned_state, |c| {
                relocation::relocate_device(c.connection(), source_row_id, &device)
            })?;
            (
                source.device_id.clone().unwrap_or_default(),
                device.device_id,
                None,
            )
        }
        _ => {
            let path = path.ok_or("no location picked")?;
            let size = match kind {
                RelocationKind::File => match relocation::check_file(source, &path) {
                    Ok(size) => Some(size),
                    Err(i) => return incompatible(i),
                },
                RelocationKind::Folder => match relocation::check_folder(&children, &path) {
                    Ok(()) => None,
                    Err(i) => return incompatible(i),
                },
                _ => {
                    // A folder "opens" as an empty raw image: must be a file first.
                    if !std::path::Path::new(&path).is_file() {
                        return incompatible(Incompatibility::NotAFile);
                    }
                    let opened = match owned_state
                        .provider_registry()
                        .open(OpenHint::Image(path.clone().into()))
                    {
                        Ok(o) => o,
                        Err(_) => {
                            return incompatible(Incompatibility::FormatMismatch {
                                expected: source.backend_kind.clone(),
                                found: String::new(),
                            })
                        }
                    };
                    let opened_kind = opened.metadata().backend_kind.as_str();
                    if let Err(i) =
                        relocation::check_image(source, &children, opened_kind, opened.len())
                    {
                        return incompatible(i);
                    }
                    Some(opened.len())
                }
            };
            let taken = with_case(owned_state, |c| {
                relocation::rebased_paths(c.connection(), source_row_id, &path)
                    .and_then(|plan| relocation::plan_collides(c.connection(), &plan))
            })?;
            if taken {
                return incompatible(Incompatibility::AlreadyInCase);
            }
            with_case(owned_state, |c| {
                relocation::relocate_path(c.connection(), source_row_id, &path).map(|_| ())
            })?;
            (source.origin_path.clone().unwrap_or_default(), path, size)
        }
    };
    if let Some(size) = known_size {
        with_case(owned_state, |c| {
            relocation::set_size_if_unknown(c.connection(), source_row_id, size)
        })?;
    }
    crate::journal::source_relocated(owned_state, source_row_id, &from, &to);

    // Hand back the rows that changed (the source and, for a folder,
    // its rebased contents) for the tree to update in place.
    let now = case_sources(owned_state)?;
    let changed: Vec<i64> = subtree_ids(&now, source_row_id);
    Ok(RelocationOutcome::Relocated {
        sources: now
            .into_iter()
            .filter(|s| changed.contains(&s.id))
            .map(CaseSourceDto::from)
            .collect(),
    })
}

/// A case write, retried like every other one (`with_case_retrying`).
fn with_case<T>(
    state: &AppState,
    f: impl Fn(&Case) -> Result<T, forensics_core::case::CaseError>,
) -> Result<T, String> {
    state.with_case_retrying(f).map_err(|e| e.to_string())
}

/// `root` and every source under it.
fn subtree_ids(all: &[PersistedSource], root: i64) -> Vec<i64> {
    let mut ids = vec![root];
    let mut i = 0;
    while i < ids.len() {
        let parent = ids[i];
        ids.extend(
            all.iter()
                .filter(|s| s.parent_id == Some(parent))
                .map(|s| s.id),
        );
        i += 1;
    }
    ids
}

/// A missing source the examiner chose not to relocate now: it stays in
/// the case, unavailable -- recorded in the case's journal (§21).
#[tauri::command]
pub fn record_source_unavailable(
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<(), String> {
    let all = case_sources(&state)?;
    let source = all
        .iter()
        .find(|s| s.id == source_row_id)
        .ok_or("this source is not part of the currently open case")?;
    let location = source
        .origin_path
        .as_deref()
        .or(source.device_id.as_deref())
        .unwrap_or_default();
    crate::journal::source_unavailable(&state, source_row_id, location);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use forensics_core::case::sources::{add_source, NewSource};

    use super::*;

    /// A real RAW image moved after the case was made: found missing, a
    /// folder and a too-small image refused (nothing written), the right
    /// file accepted -- and its size, never recorded before, recorded now.
    #[test]
    fn a_moved_raw_image_is_found_missing_then_relocated_after_checks() {
        let state = AppState::new();
        let dir = tempfile::tempdir().unwrap();
        state.replace_current_case(
            Case::create(dir.path(), "TEST-RELOCATE", &BTreeMap::new(), None).unwrap(),
        );
        let old = dir.path().join("old.dd");
        let (image, _part) = state
            .with_case(|case| {
                let conn = case.connection();
                let host = forensics_core::case::hosts::create_host(conn, "PC").unwrap();
                let image = add_source(
                    conn,
                    &NewSource {
                        host_id: host,
                        display_name: "old.dd",
                        backend_kind: "raw_image",
                        origin_path: Some(old.to_str().unwrap()),
                        ..Default::default()
                    },
                )
                .unwrap();
                let part = add_source(
                    conn,
                    &NewSource {
                        host_id: host,
                        display_name: "p1",
                        backend_kind: "partition",
                        parent_source_id: Some(image),
                        partition_offset: Some(1024),
                        size_bytes: Some(2048),
                        ..Default::default()
                    },
                )
                .unwrap();
                (image, part)
            })
            .unwrap();

        assert_eq!(missing(&state).unwrap(), vec![image]);

        let refused = |outcome: RelocationOutcome| match outcome {
            RelocationOutcome::Incompatible { incompatibility } => incompatibility,
            RelocationOutcome::Relocated { .. } => panic!("should have been refused"),
        };
        let folder = dir.path().to_str().unwrap().to_string();
        assert_eq!(
            refused(relocate(&state, image, Some(folder), None).unwrap()),
            Incompatibility::NotAFile
        );
        let small = dir.path().join("small.dd");
        std::fs::write(&small, [0u8; 1024]).unwrap();
        assert_eq!(
            refused(relocate(&state, image, Some(small.to_str().unwrap().into()), None).unwrap()),
            Incompatibility::ImageTooSmall {
                needed: 3072,
                found: 1024
            }
        );

        let moved = dir.path().join("moved.dd");
        std::fs::write(&moved, [0u8; 4096]).unwrap();
        let RelocationOutcome::Relocated { sources } =
            relocate(&state, image, Some(moved.to_str().unwrap().into()), None).unwrap()
        else {
            panic!("should have been relocated");
        };
        let relocated = sources.iter().find(|s| s.id == image).unwrap();
        assert_eq!(relocated.origin_path.as_deref(), moved.to_str());
        assert_eq!(relocated.size_bytes, Some(4096));
        assert!(missing(&state).unwrap().is_empty());
    }
}
