use forensics_core::apfs::{self, ApfsContainer, ApfsSnapshotSummary};
use forensics_core::lvm::{self, LogicalVolume, PhysicalVolume};
use forensics_core::partition::recovery::{self, Found, FoundBy};
use forensics_core::partition::{layout_with_gaps, PartitionEntry, TableRow};
use forensics_core::vss::{self, ShadowCopyStore};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::state::{AppState, JobId, SourceId};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionRowDto {
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub name: Option<String>,
    pub partition_type: Option<String>,
    pub identifier: Option<String>,
    pub detected_filesystem: Option<String>,
    /// The filesystem's own volume label (FAT12/16/32 only today — see
    /// `PartitionEntry::volume_label`'s own doc comment), distinct from
    /// `name` above (a GPT partition-table-level label; MBR never has one).
    pub volume_label: Option<String>,
    /// GPT's attribute bits, `0x` and 16 hexadecimal digits.
    pub attributes: Option<String>,
    pub is_unallocated: bool,
}

impl From<PartitionEntry> for PartitionRowDto {
    fn from(e: PartitionEntry) -> Self {
        Self {
            start: e.start,
            end: e.end,
            size: e.size,
            name: e.name,
            partition_type: Some(e.partition_type),
            identifier: e.identifier,
            detected_filesystem: e.detected_filesystem,
            volume_label: e.volume_label,
            attributes: e.attributes.map(|a| format!("0x{a:016X}")),
            is_unallocated: false,
        }
    }
}

impl From<TableRow> for PartitionRowDto {
    fn from(row: TableRow) -> Self {
        match row {
            TableRow::Partition(entry) => entry.into(),
            TableRow::Unallocated { start, end, size } => Self {
                start,
                end,
                size,
                name: None,
                partition_type: None,
                identifier: None,
                detected_filesystem: None,
                volume_label: None,
                attributes: None,
                is_unallocated: true,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionTableDto {
    /// `"GPT"` / `"MBR"` / `None` when neither scheme recognizes the source.
    pub scheme: Option<String>,
    pub rows: Vec<PartitionRowDto>,
    /// Bytes the partitions declare past the end of the source (an image whose
    /// acquisition stopped early); the UI says so above the table.
    pub missing_bytes: u64,
    /// A GPT disk's own identifier.
    pub disk_identifier: Option<String>,
    /// A GPT's backup table at the disk's end: the same as the primary one,
    /// or not; `None` when unread (no GPT, an image cut short).
    pub backup_matches: Option<bool>,
}

/// Bytes the partitions declare past `len`, the end of the source.
fn bytes_past_end(entries: &[PartitionEntry], len: u64) -> u64 {
    entries
        .iter()
        .map(|e| {
            e.start
                .saturating_add(e.size)
                .saturating_sub(e.start.max(len))
        })
        .sum()
}

/// Reads whatever partition table (MBR/GPT) is present at the start of the
/// already-open source and lays it out with synthesized unallocated-space
/// rows. Works identically for a physical device or a raw/dd image file —
/// see `forensics_core::partition`'s module doc comment — since it only
/// depends on `DataSource`, not on how the source was opened.
#[tauri::command]
pub async fn get_partition_table(
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<PartitionTableDto, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;

        match owned_state
            .partition_registry()
            .identify(source.as_ref())
            .map_err(|e| e.to_string())?
        {
            Some((scheme_name, entries)) => {
                let gpt = (scheme_name == "GPT")
                    .then(|| forensics_core::partition::gpt::disk(source.as_ref()))
                    .flatten();
                Ok(PartitionTableDto {
                    disk_identifier: gpt.as_ref().map(|g| g.disk_guid.clone()),
                    backup_matches: gpt.and_then(|g| g.backup_matches),
                    scheme: Some(scheme_name.to_string()),
                    missing_bytes: bytes_past_end(&entries, source.len()),
                    rows: layout_with_gaps(entries, source.len())
                        .into_iter()
                        .map(Into::into)
                        .collect(),
                })
            }
            None => Ok(PartitionTableDto {
                scheme: None,
                rows: Vec::new(),
                missing_bytes: 0,
                disk_identifier: None,
                backup_matches: None,
            }),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A volume found by the partition search, as it is found.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundVolumeDto {
    pub start: u64,
    /// The size its header gives, when it does.
    pub size: Option<u64>,
    pub filesystem: String,
    pub label: Option<String>,
    /// `start`, or `backupBoot` (found through the volume's last sector).
    pub by: &'static str,
}

impl From<&Found> for FoundVolumeDto {
    fn from(f: &Found) -> Self {
        Self {
            start: f.start,
            size: f.size,
            filesystem: f.filesystem.clone(),
            label: f.label.clone(),
            by: match f.by {
                FoundBy::Start => "start",
                FoundBy::BackupBoot => "backupBoot",
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PartitionScanProgress {
    job_id: JobId,
    done: u64,
    total: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PartitionScanFound {
    job_id: JobId,
    volume: FoundVolumeDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PartitionScanDone {
    job_id: JobId,
    /// The partitions the volumes stand for (ends cut at the next volume).
    rows: Vec<PartitionRowDto>,
    cancelled: bool,
    error: Option<String>,
}

/// Looks for partitions from the filesystems themselves, in the background, on
/// the already-open disk image `source_id` (`deep`: every sector of it; else the
/// usual places and the chain of volumes). `partitionscan://progress`,
/// `partitionscan://found` for each volume as it is found, then
/// `partitionscan://done`. Cancelled through `cancel_job`. Nothing is written:
/// what is found is a proposal.
#[tauri::command]
pub fn start_partition_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    deep: bool,
) -> Result<JobId, String> {
    let source = state.get_source(source_id).map_err(|e| e.to_string())?;
    let owned_state = (*state).clone();
    let (job_id, cancel) = owned_state.start_caseless_job();
    std::thread::spawn(move || {
        let len = source.len();
        // A panic on a damaged image ends the search with an error, never leaves
        // the job running without an end.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if deep {
                let mut last = std::time::Instant::now();
                recovery::deep_scan(
                    source.as_ref(),
                    &|| cancel.is_cancelled(),
                    &mut |done, total| {
                        if last.elapsed().as_millis() >= 200 || done == total {
                            last = std::time::Instant::now();
                            let _ = app.emit(
                                "partitionscan://progress",
                                PartitionScanProgress {
                                    job_id,
                                    done,
                                    total,
                                },
                            );
                        }
                    },
                    &mut |f| {
                        let _ = app.emit(
                            "partitionscan://found",
                            PartitionScanFound {
                                job_id,
                                volume: f.into(),
                            },
                        );
                    },
                )
            } else {
                Ok(recovery::quick_found(source.as_ref()))
            }
        }))
        .unwrap_or_else(|_| {
            Err(forensics_core::error::ForensicsError::FileSystem(
                "recherche interrompue : une structure du disque est illisible".into(),
            ))
        });
        let cancelled = cancel.is_cancelled();
        owned_state.finish_job(job_id);
        let (rows, error) = match result {
            Ok(found) => (
                recovery::to_entries(found, len)
                    .into_iter()
                    .map(PartitionRowDto::from)
                    .collect(),
                None,
            ),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        let _ = app.emit(
            "partitionscan://done",
            PartitionScanDone {
                job_id,
                rows,
                cancelled,
                error,
            },
        );
    });
    Ok(job_id)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApfsVolumeDto {
    pub index: u32,
    pub name: String,
    /// Raw `apfs_role` bitfield (0 = no specific role); the frontend maps
    /// it to a localized label.
    pub role: u16,
    pub uuid: String,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApfsContainerDto {
    pub uuid: String,
    pub volumes: Vec<ApfsVolumeDto>,
}

impl From<ApfsContainer> for ApfsContainerDto {
    fn from(c: ApfsContainer) -> Self {
        Self {
            uuid: c.uuid,
            volumes: c
                .volumes
                .into_iter()
                .map(|v| ApfsVolumeDto {
                    index: v.index,
                    name: v.name,
                    role: v.role,
                    uuid: v.uuid,
                    used_bytes: v.used_bytes,
                })
                .collect(),
        }
    }
}

/// Enumerates the volumes of the APFS container at `container_offset` in
/// the already-open source (an `Apple APFS` GPT partition of a disk
/// image). Works on any `DataSource` — E01, RAW/DD, physical device alike.
/// See `forensics_core::apfs`'s module doc: enumeration only, no file tree.
#[tauri::command]
pub async fn read_apfs_container(
    state: State<'_, AppState>,
    source_id: SourceId,
    container_offset: u64,
) -> Result<ApfsContainerDto, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        apfs::read_container(source.as_ref(), container_offset)
            .map(ApfsContainerDto::from)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApfsSnapshotDto {
    /// The snapshot's own transaction id, as text -- its permanent
    /// identity, and what `open_apfs_snapshot` takes back (see
    /// `case::sources::ApfsSnapshotChild`'s own doc comment on why it's the
    /// dedup key, reusing the `volume_uuid` column the same way a VSS
    /// snapshot's store GUID does).
    pub xid: String,
    pub name: String,
    /// `None` when the snapshot's own creation-time field was unreadable.
    pub created_at: Option<String>,
}

impl From<ApfsSnapshotSummary> for ApfsSnapshotDto {
    fn from(s: ApfsSnapshotSummary) -> Self {
        Self {
            xid: s.xid.to_string(),
            name: s.name,
            created_at: s.created,
        }
    }
}

/// Enumerates the local snapshots of the APFS volume `volume_uuid` inside
/// the container at `container_offset` -- e.g. the sealed
/// `com.apple.os.update-...` snapshot every Big Sur+ system volume carries
/// (the exact state macOS boots from).
/// Oldest first; most volumes have never had one, so an empty list is the
/// common case, not a failure.
#[tauri::command]
pub async fn list_apfs_snapshots(
    state: State<'_, AppState>,
    source_id: SourceId,
    container_offset: u64,
    volume_uuid: String,
) -> Result<Vec<ApfsSnapshotDto>, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        apfs::list_snapshots(source.as_ref(), container_offset, &volume_uuid)
            .map(|snaps| snaps.into_iter().map(ApfsSnapshotDto::from).collect())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VssSnapshotDto {
    pub store_guid: String,
    /// `None` when the shadow copy's own FILETIME field was unreadable.
    pub created_at: Option<String>,
    pub size_bytes: u64,
}

impl From<ShadowCopyStore> for VssSnapshotDto {
    fn from(s: ShadowCopyStore) -> Self {
        Self {
            store_guid: s.guid,
            created_at: s.created_at,
            size_bytes: s.size_bytes,
        }
    }
}

/// Enumerates the VSS shadow copies of the NTFS partition at
/// `partition_offset` in the already-open source. Works on any
/// `DataSource` — E01, RAW/DD, physical device alike — exactly like
/// `read_apfs_container`, since every VSS structure is addressed by a
/// plain volume-relative byte offset (`forensics_core::vss`'s own module
/// doc), never through an NTFS path. Ordered oldest first; most volumes
/// have never had a shadow copy made, so an empty list is the common case,
/// not a failure.
#[tauri::command]
pub async fn read_vss_catalog(
    state: State<'_, AppState>,
    source_id: SourceId,
    partition_offset: u64,
) -> Result<Vec<VssSnapshotDto>, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        vss::read_catalog(source.as_ref(), partition_offset)
            .map(|stores| stores.into_iter().map(VssSnapshotDto::from).collect())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LvDto {
    pub uuid: String,
    pub name: String,
    pub size_bytes: u64,
}

impl From<LogicalVolume> for LvDto {
    fn from(lv: LogicalVolume) -> Self {
        Self {
            uuid: lv.uuid,
            name: lv.name,
            size_bytes: lv.size_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LvmPvDto {
    pub vg_name: String,
    pub vg_uuid: String,
    pub logical_volumes: Vec<LvDto>,
}

impl From<PhysicalVolume> for LvmPvDto {
    fn from(pv: PhysicalVolume) -> Self {
        Self {
            vg_name: pv.vg_name.clone(),
            vg_uuid: pv.vg_uuid.clone(),
            logical_volumes: pv.logical_volumes().into_iter().map(LvDto::from).collect(),
        }
    }
}

/// Reads the LVM2 physical volume label/metadata at `offset` in the
/// already-open source — either `0` (a physical volume with no partition
/// table, directly on the whole image/device) or a partition's own start
/// (one typed `Linux LVM`). `Err` for anything that isn't a recognizable
/// physical volume at all (this format has no natural "valid but empty"
/// state the way VSS's "no shadow copies" does) — the caller treats that
/// the same way it already treats a failed `read_apfs_container`: not a
/// physical volume, not a hard failure.
#[tauri::command]
pub async fn read_lvm_pv(
    state: State<'_, AppState>,
    source_id: SourceId,
    offset: u64,
) -> Result<LvmPvDto, String> {
    let owned_state = (*state).clone();

    tauri::async_runtime::spawn_blocking(move || {
        let source = owned_state
            .get_source(source_id)
            .map_err(|e| e.to_string())?;
        lvm::read_pv(source.as_ref(), offset)
            .map(LvmPvDto::from)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(start: u64, size: u64) -> PartitionEntry {
        PartitionEntry {
            start,
            end: start + size,
            size,
            partition_type: String::new(),
            identifier: None,
            detected_filesystem: None,
            name: None,
            volume_label: None,
            attributes: None,
        }
    }

    #[test]
    fn what_partitions_declare_past_the_end_of_the_image_is_counted() {
        // Whole, cut in two, and entirely past the end.
        let entries = [part(100, 400), part(600, 300), part(2000, 50)];
        assert_eq!(bytes_past_end(&entries[..1], 1000), 0);
        assert_eq!(bytes_past_end(&entries[..2], 700), 200);
        assert_eq!(bytes_past_end(&entries, 700), 200 + 50);
    }
}
