//! Sources attached to a case (cahier des charges §6.4).

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension};

use super::parts::{each, Parts};
use super::CaseError;
use crate::job::CancellationToken;

/// Every column `add_source` can write. `Default` lets a caller name only
/// the fields its own source kind actually has (a file has an origin path
/// and nothing device-shaped; a device subtree entry is the reverse)
/// instead of spelling out `None` for the rest -- there is exactly one
/// INSERT into `source` in this module, and it goes through here.
#[derive(Default)]
pub struct NewSource<'a> {
    pub host_id: i64,
    pub display_name: &'a str,
    pub backend_kind: &'a str,
    pub origin_path: Option<&'a str>,
    pub device_id: Option<&'a str>,
    pub volume_uuid: Option<&'a str>,
    pub size_bytes: Option<u64>,
    /// Case row id of the source this one nests under (§6.4's tree) — set
    /// both for a device's own volumes/snapshots (`record_subtree`) and for
    /// a disk image's partition children (`record_partition_children`).
    pub parent_source_id: Option<i64>,
    /// Set only for a partition-view child (`backend_kind: "partition"`) —
    /// its byte offset within the parent image, needed to reopen it later
    /// via `open_partition`. `None` for every other source kind.
    pub partition_offset: Option<u64>,
    /// "physical"/"logical" — see `SubtreeEntry::device_kind`. `None` for
    /// anything that isn't a device.
    pub device_kind: Option<&'a str>,
    pub is_snapshot: bool,
    /// The host filesystem's own timestamps (§5.1), captured once at
    /// `record_folder_tree` time for a folder/file added via "Ajouter un dossier…" --
    /// the same category of value `SourceMetadata.created/modified/accessed`
    /// already is for an opened `DataSource`, not `added_on`'s "when was
    /// this recorded in the case" RFC3339 string. `None` for every other
    /// source kind.
    pub created_on: Option<i64>,
    pub modified_on: Option<i64>,
    pub accessed_on: Option<i64>,
}

/// Records a source as belonging to the case, attached to `host_id`.
pub fn add_source(conn: &Connection, new: &NewSource) -> Result<i64, CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO source
            (host_id, display_name, backend_kind, origin_path, device_id, volume_uuid, size_bytes, parent_source_id, partition_offset, device_kind, is_snapshot, created_on, modified_on, accessed_on, added_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        rusqlite::params![
            new.host_id,
            new.display_name,
            new.backend_kind,
            new.origin_path,
            new.device_id,
            new.volume_uuid,
            new.size_bytes.map(|s| s as i64),
            new.parent_source_id,
            new.partition_offset.map(|o| o as i64),
            new.device_kind,
            new.is_snapshot,
            new.created_on,
            new.modified_on,
            new.accessed_on,
            now,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// The id of a non-deleted source already recorded under this origin path,
/// volume uuid, or device id, if any — checked in that order since
/// `volume_uuid` is the durable identity across a device_id reassignment
/// (see `CLAUDE.md` on macOS remounts), `origin_path` is exact for files,
/// and `device_id` is the fallback for a device with no volume uuid.
/// Reopening an already-known source (§6.4's lazy reopen — a case's
/// sources aren't reopened automatically, only on click) calls the same
/// `open_file`/`open_device` path as adding a brand new one, so without
/// this check every reopen (or every re-add of an already-pinned subtree)
/// would insert a fresh duplicate row instead of recognizing the source it
/// already has.
pub fn find_id(
    conn: &Connection,
    origin_path: Option<&str>,
    device_id: Option<&str>,
    volume_uuid: Option<&str>,
) -> Result<Option<i64>, CaseError> {
    if origin_path.is_none() && device_id.is_none() && volume_uuid.is_none() {
        return Ok(None);
    }
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           -- The path of a file of a volume is a path *in that volume*, never a host's.
           AND ((?1 IS NOT NULL AND origin_path = ?1 AND backend_kind <> 'volume_file')
             OR (?3 IS NOT NULL AND volume_uuid = ?3 AND backend_kind <> 'volume_file')
             OR (?2 IS NOT NULL AND device_id = ?2))
         LIMIT 1",
        rusqlite::params![origin_path, device_id, volume_uuid],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// The folders added to the case as roots (`folder` sources with no parent):
/// `(row id, display name, origin path)`. A folder inside one of them, or one
/// that holds one, would be inventoried twice.
pub fn folder_roots(conn: &Connection) -> Result<Vec<(i64, String, String)>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, display_name, origin_path FROM source
         WHERE deleted_on IS NULL AND backend_kind = 'folder'
           AND parent_source_id IS NULL AND origin_path IS NOT NULL
         ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Where the case's evidence is on this computer, each with its source's name.
pub struct Evidence {
    folders: Vec<(String, String)>,
    /// Images, and the archives of phones.
    files: Vec<(String, String)>,
    devices: Vec<(String, String)>,
}

/// The case's evidence, for [`Evidence::holding`].
pub fn evidence(conn: &Connection) -> Result<Evidence, CaseError> {
    let named = |column: &str, of: &str| -> Result<Vec<(String, String)>, CaseError> {
        let mut stmt = conn.prepare(&format!(
            "SELECT display_name, {column} FROM source
             WHERE deleted_on IS NULL AND {column} IS NOT NULL AND {of} ORDER BY id"
        ))?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    };
    Ok(Evidence {
        folders: named(
            "origin_path",
            "backend_kind = 'folder' AND parent_source_id IS NULL",
        )?,
        // The path of a file of a volume is a path in that volume.
        files: named(
            "origin_path",
            "backend_kind NOT IN ('folder', 'volume_file') AND parent_source_id IS NULL",
        )?,
        devices: named("device_id", "backend_kind = 'physical_device'")?,
    })
}

impl Evidence {
    /// The source a file written in folder `dir` would change, by name: a folder
    /// added to the case that holds `dir`, the folder of a phone's extraction
    /// (GrayKey, UFED: its archive is the source, what is beside it is evidence
    /// too), or a device of the case on whose physical disk `dir` lies. `None`
    /// when writing there touches no evidence. What an extraction, an export or a
    /// saved attachment checks before writing (evidence is read, never written).
    /// It looks at the disks: never with the case held.
    pub fn holding(self, dir: &Path) -> Option<String> {
        use crate::datasource::device_enum::{physical_disks_of_device, physical_disks_of_folder};
        use crate::filesystem::{graykey, ufed};
        // Not there: whatever creates it reports that.
        let dir = std::fs::canonicalize(dir).ok()?;
        let holds = |d: &Path| std::fs::canonicalize(d).is_ok_and(|d| dir.starts_with(d));
        let beside = |file: &Path| {
            let own = file.parent();
            let above = own.and_then(Path::parent);
            // The folders first: what is in them is read only then.
            (own.is_some_and(holds) || above.is_some_and(holds))
                && match graykey::of_zip(file) {
                    Some(_) => own,
                    None => ufed::folder_of(file),
                }
                .is_some_and(holds)
        };
        let folder = self.folders.into_iter().find(|(_, f)| holds(Path::new(f)));
        let found = folder.or_else(|| {
            let mut files = self.files.into_iter();
            files.find(|(_, f)| beside(Path::new(f)))
        });
        if let Some((name, _)) = found {
            return Some(name);
        }
        if self.devices.is_empty() {
            return None;
        }
        let of_dir = physical_disks_of_folder(&dir).unwrap_or_default();
        let on_it = |device: &str| {
            physical_disks_of_device(device).is_some_and(|d| d.iter().any(|d| of_dir.contains(d)))
        };
        let mut devices = self.devices.into_iter();
        devices.find(|(_, d)| on_it(d)).map(|(name, _)| name)
    }
}

/// The host id and display timezone (§6.6) of an already-recorded source,
/// by its own row id -- used when `record_source_in_case` short-circuits
/// on an already-known source (a lazy reopen, or a re-add of an
/// already-pinned device) and still needs to report both.
pub fn host_and_timezone_of(
    conn: &Connection,
    source_id: i64,
) -> Result<(i64, Option<String>), CaseError> {
    conn.query_row(
        "SELECT host_id, display_timezone FROM source WHERE id = ?1",
        [source_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(CaseError::from)
}

/// Sets (or clears, with `None`) a source's own display timezone override
/// (§6.6) -- `None` means "inherit the case's own timezone", the frontend's
/// resolution rule, not enforced here. Editable at any time via the
/// InfoPanel/Détails tab, unlike the case's own timezone (fixed at
/// creation, no edit surface yet).
pub fn set_source_display_timezone(
    conn: &Connection,
    source_id: i64,
    timezone: Option<&str>,
) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE source SET display_timezone = ?1 WHERE id = ?2",
        rusqlite::params![timezone, source_id],
    )?;
    Ok(())
}

/// The id of an already-recorded partition child of `parent_source_id` at
/// `offset`, if any — the partition counterpart of `find_id` (which
/// dedups by origin path/device id/volume uuid, none of which a partition
/// view has). Used both by `record_partition_children` (skip re-inserting
/// an already-known partition) and by `open_partition` (a partition is
/// only ever recorded once, at discovery time — opening it later just
/// looks the row back up, never creates one).
pub fn find_partition_child_id(
    conn: &Connection,
    parent_source_id: i64,
    offset: u64,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND partition_offset = ?2
         LIMIT 1",
        rusqlite::params![parent_source_id, offset as i64],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// The host a matching already-recorded source belongs to, if any — lets
/// `record_subtree` reuse the host a device subtree was first pinned
/// under instead of generating a fresh one every time the same disk is
/// re-added (e.g. after reopening a case, where the picker can no longer
/// tell it's already covered — see `record_device_subtree`).
pub fn find_host_id(
    conn: &Connection,
    device_id: &str,
    volume_uuid: Option<&str>,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT host_id FROM source WHERE deleted_on IS NULL
           AND ((?2 IS NOT NULL AND volume_uuid = ?2) OR device_id = ?1)
         LIMIT 1",
        rusqlite::params![device_id, volume_uuid],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

pub struct SubtreeEntry<'a> {
    pub device_id: &'a str,
    pub parent_device_id: Option<&'a str>,
    pub volume_uuid: Option<&'a str>,
    pub display_name: &'a str,
    // "physical" / "logical", mirroring `DeviceKind` -- kept as a plain
    // string here (rather than pulling in forensics-device-protocol, which
    // this crate has no other reason to depend on) since the case DB just
    // stores and echoes it back, never interprets it.
    pub device_kind: Option<&'a str>,
    pub is_snapshot: bool,
    pub size_bytes: Option<u64>,
}

/// Records a whole device subtree — disk, volumes, snapshots — as it's
/// pinned into the tree ("Ajouter un disque" adds the full shape already
/// known from the unprivileged device list, not just whatever gets opened
/// later), so a case reopen can rebuild the same arborescence instead of
/// only the leaf that happened to get opened (§6.4, X-Ways-style).
/// `entries` must be in top-down order (parents before children) — the
/// caller's already-known device list is walked that way naturally. An
/// entry already recorded (matched by volume uuid, falling back to device
/// id) is left as-is rather than duplicated. Returns every entry's own
/// case row id (new or already-known) keyed by `device_id`, so the
/// frontend can address (and later delete) a device node it never had to
/// open first to learn the id of.
pub fn record_subtree(
    conn: &Connection,
    host_id: i64,
    entries: &[SubtreeEntry],
) -> Result<HashMap<String, i64>, CaseError> {
    let mut ids: HashMap<String, i64> = HashMap::new();
    for entry in entries {
        if let Some(existing) = find_id(conn, None, Some(entry.device_id), entry.volume_uuid)? {
            ids.insert(entry.device_id.to_string(), existing);
            continue;
        }
        let parent_source_id = entry.parent_device_id.and_then(|p| ids.get(p).copied());
        let row_id = add_source(
            conn,
            &NewSource {
                host_id,
                display_name: entry.display_name,
                backend_kind: "physical_device",
                device_id: Some(entry.device_id),
                volume_uuid: entry.volume_uuid,
                size_bytes: entry.size_bytes,
                parent_source_id,
                device_kind: entry.device_kind,
                is_snapshot: entry.is_snapshot,
                ..Default::default()
            },
        )?;
        ids.insert(entry.device_id.to_string(), row_id);
    }
    Ok(ids)
}

/// Soft-deletes `source_id` and its whole descendant subtree (§6.4) —
/// the persistence counterpart of the tree's own recursive removal
/// (`AddedSourcesTree`'s "✕", which already closes every open handle in a
/// node's subtree): without cascading, a deleted parent would leave its
/// children as orphan rows, still matching `deleted_on IS NULL`, that a
/// case reopen could never reach again (`list_sources`/`buildPersistedTree`
/// only walk from an existing parent's own id) but that would also never
/// be cleaned up. A no-op, not an error, if `source_id` is already deleted
/// or doesn't exist.
/// Moves `source_id` and its whole descendant subtree to `host_id` (§6.4) --
/// unlike `hosts::merge_hosts` (every source of one host onto another),
/// this moves one evidence item that was pinned under the wrong host,
/// leaving its siblings alone. Same recursive-CTE shape as
/// [`soft_delete`]'s own subtree walk. A no-op, not an error, if
/// `source_id` doesn't exist or is already on `host_id`.
pub fn move_to_host(conn: &Connection, source_id: i64, host_id: i64) -> Result<(), CaseError> {
    conn.execute(
        "WITH RECURSIVE subtree(id) AS (
            SELECT ?1
            UNION ALL
            SELECT source.id FROM source JOIN subtree ON source.parent_source_id = subtree.id
         )
         UPDATE source SET host_id = ?2 WHERE id IN (SELECT id FROM subtree)",
        rusqlite::params![source_id, host_id],
    )?;
    Ok(())
}

/// The evidence of the case: how many top-level sources (an image, a disk, a
/// folder -- not the partitions and volumes inside them) and the bytes they
/// hold, those whose size is known.
pub fn evidence_totals(conn: &Connection) -> Result<(i64, u64), CaseError> {
    let (count, bytes): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM source
         WHERE parent_source_id IS NULL AND deleted_on IS NULL",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((count, bytes.max(0) as u64))
}

/// Marks `source_id` and every source below it removed from the case: out of
/// every view at once. What came from them is erased next (`reset::purge`).
pub fn soft_delete(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "WITH RECURSIVE subtree(id) AS (
            SELECT ?1
            UNION ALL
            SELECT source.id FROM source JOIN subtree ON source.parent_source_id = subtree.id
         )
         UPDATE source SET deleted_on = ?2
         WHERE id IN (SELECT id FROM subtree) AND deleted_on IS NULL",
        rusqlite::params![source_id, now],
    )?;
    Ok(())
}

pub struct PartitionChildEntry<'a> {
    pub display_name: &'a str,
    pub offset: u64,
    pub size: u64,
    /// APFS volumes enumerated inside this partition (`crate::apfs`) — one
    /// nesting level deeper, `backend_kind: "apfs_volume"`. Empty for a
    /// non-APFS partition.
    pub apfs_volumes: &'a [ApfsVolumeChild<'a>],
    /// VSS shadow copies found on this partition (`crate::vss`), one
    /// nesting level deeper, `backend_kind: "vss_snapshot"`. Empty for a
    /// non-NTFS partition, or an NTFS one with no shadow copies (by far
    /// the common case).
    pub vss_snapshots: &'a [VssSnapshotChild<'a>],
    /// LVM logical volumes found on this partition (`crate::lvm`) when it's
    /// typed `Linux LVM`, one nesting level deeper, `backend_kind: "lv"`.
    /// Empty for anything else. The whole-image (no partition table) case
    /// goes through the separate [`record_lvm_children`] instead, since
    /// there's no partition row here to nest under.
    pub lvm_volumes: &'a [LvChild<'a>],
}

/// One APFS volume to record under its container partition. Unlike
/// `VssSnapshotChild`, no `partition_offset` of its own (a volume still
/// isn't a byte range -- `ApfsVolumeSource` reads through its parent
/// container instead, see its own doc comment); `used_bytes` is
/// `apfs_fs_alloc_count * block_size` and lands in `size_bytes`. Opening
/// one (`open_apfs_volume`) makes it a real, fully browsable
/// `FileSystem`-mountable source, same as `VssSnapshotChild`/`LvChild` --
/// no longer "informational only" (Phase 6 §24).
pub struct ApfsVolumeChild<'a> {
    pub display_name: &'a str,
    pub uuid: &'a str,
    pub used_bytes: u64,
    /// This volume's own local snapshots (`crate::apfs::catalog::
    /// list_snapshots`), one nesting level deeper still,
    /// `backend_kind: "apfs_snapshot"`. Empty for a volume that has never
    /// had one -- the common case for anything but a sealed Big Sur+
    /// system volume.
    pub snapshots: &'a [ApfsSnapshotChild<'a>],
}

/// One VSS shadow copy to record under its NTFS partition. Unlike
/// `ApfsVolumeChild`, this **is** a full `DataSource` once opened
/// (`vss::VssSnapshotSource` reconstructs the whole volume) — `size_bytes`
/// is the snapshot's own recorded volume size, not a used/allocated
/// fraction of something shared. No separate `created_at` column: the
/// caller (`AppShell.tsx`, mirroring how it already formats an APFS
/// volume's own label) bakes the creation time straight into
/// `display_name` before calling `record_partition_children` — nothing
/// else in this row's own dedup/opening logic needs it as structured data.
pub struct VssSnapshotChild<'a> {
    pub display_name: &'a str,
    pub store_guid: &'a str,
    pub size_bytes: u64,
}

/// Records a disk image's partitions as children of its own case row, once
/// discovered (right after "Ajouter une image disque…" succeeds) — the
/// image counterpart of `record_subtree` for a physical device's own
/// volumes. Mostly a single flat level; the one exception is an APFS
/// container partition, which also gets its volumes recorded one level
/// deeper (see `partition/mod.rs`'s doc comment on why full
/// filesystem-internal parsing is still out of scope). Idempotent like
/// `record_subtree`: an already-recorded partition (same parent + offset)
/// or APFS volume (same partition + uuid) is left as-is. Returns the row
/// ids of the partitions it touched, so the caller can re-list their
/// (grand)children too.
pub fn record_partition_children(
    conn: &Connection,
    host_id: i64,
    parent_source_id: i64,
    children: &[PartitionChildEntry],
) -> Result<Vec<i64>, CaseError> {
    let mut partition_ids = Vec::with_capacity(children.len());
    for child in children {
        let partition_id = match find_partition_child_id(conn, parent_source_id, child.offset)? {
            // A previously-recorded partition keeps its case row (its id
            // is what every re-open/tag/note points at), but its
            // `display_name` is only ever a detection *result* (there is
            // no rename command for a partition, unlike a host) -- so a
            // rescan refreshes it to the current detection's label. This
            // is what lets a detection improvement (e.g. a BitLocker
            // volume that used to be misread as "FAT32") reach a case
            // recorded before the fix, not just a freshly-added one.
            Some(id) => {
                conn.execute(
                    "UPDATE source SET display_name = ?1 WHERE id = ?2 AND display_name != ?1",
                    rusqlite::params![child.display_name, id],
                )?;
                id
            }
            None => add_source(
                conn,
                &NewSource {
                    host_id,
                    display_name: child.display_name,
                    backend_kind: "partition",
                    size_bytes: Some(child.size),
                    parent_source_id: Some(parent_source_id),
                    partition_offset: Some(child.offset),
                    ..Default::default()
                },
            )?,
        };
        partition_ids.push(partition_id);

        for volume in child.apfs_volumes {
            let volume_id = match find_apfs_volume_id(conn, partition_id, volume.uuid)? {
                Some(id) => id,
                None => add_source(
                    conn,
                    &NewSource {
                        host_id,
                        display_name: volume.display_name,
                        backend_kind: "apfs_volume",
                        // "logical" so the tree draws it as a volume and
                        // `PartitionTable`'s container branch recognizes the
                        // partition above it as a container.
                        device_kind: Some("logical"),
                        volume_uuid: Some(volume.uuid),
                        size_bytes: Some(volume.used_bytes),
                        parent_source_id: Some(partition_id),
                        ..Default::default()
                    },
                )?,
            };
            record_apfs_snapshot_children(conn, host_id, volume_id, volume.snapshots)?;
        }

        for snapshot in child.vss_snapshots {
            if find_vss_snapshot_id(conn, partition_id, snapshot.store_guid)?.is_some() {
                continue;
            }
            add_source(
                conn,
                &NewSource {
                    host_id,
                    display_name: snapshot.display_name,
                    backend_kind: "vss_snapshot",
                    device_kind: Some("logical"),
                    // Reused as the dedup key, same as an APFS volume's own
                    // UUID above -- a shadow copy's GUID plays exactly the
                    // same role.
                    volume_uuid: Some(snapshot.store_guid),
                    size_bytes: Some(snapshot.size_bytes),
                    parent_source_id: Some(partition_id),
                    ..Default::default()
                },
            )?;
        }

        record_lvm_children(conn, host_id, partition_id, child.lvm_volumes)?;
    }
    Ok(partition_ids)
}

/// The id of an already-recorded APFS volume of `partition_source_id` with
/// this `volume_uuid` — the `apfs_volume` counterpart of
/// `find_partition_child_id` (a volume has no `partition_offset` to dedup
/// on, only its UUID).
pub fn find_apfs_volume_id(
    conn: &Connection,
    partition_source_id: i64,
    volume_uuid: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND volume_uuid = ?2 AND backend_kind = 'apfs_volume'
         LIMIT 1",
        rusqlite::params![partition_source_id, volume_uuid],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// The id of an already-recorded VSS snapshot of `partition_source_id` with
/// this `store_guid` — the `vss_snapshot` counterpart of
/// `find_apfs_volume_id`.
pub fn find_vss_snapshot_id(
    conn: &Connection,
    partition_source_id: i64,
    store_guid: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND volume_uuid = ?2 AND backend_kind = 'vss_snapshot'
         LIMIT 1",
        rusqlite::params![partition_source_id, store_guid],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// One LVM logical volume to record. Unlike `ApfsVolumeChild`/
/// `VssSnapshotChild`, its parent isn't always a `partition` row --
/// [`record_lvm_children`] takes an arbitrary `parent_source_id` (an image's
/// own row when its physical volume has no partition table at all, or a
/// partition's row when it's nested inside one typed `Linux LVM`) rather
/// than always creating/finding a partition first the way
/// `record_partition_children` does. Like `VssSnapshotChild`, an LV **is** a
/// full `DataSource` once opened (`lvm::LvSource` resolves its segments) --
/// `size_bytes` is the LV's own recorded size, not a used/allocated
/// fraction of something shared.
pub struct LvChild<'a> {
    pub display_name: &'a str,
    pub lv_uuid: &'a str,
    pub size_bytes: u64,
}

/// Records LVM logical volumes under `parent_source_id` -- either an
/// image's own row (a physical volume with no partition table, the common
/// real-world LVM deployment) or a partition's row already created by
/// [`record_partition_children`] (a physical volume inside a partition
/// typed `Linux LVM`). Idempotent like `record_partition_children`'s own
/// children: an already-recorded LV (same parent + UUID) is left as-is.
pub fn record_lvm_children(
    conn: &Connection,
    host_id: i64,
    parent_source_id: i64,
    lvs: &[LvChild],
) -> Result<(), CaseError> {
    for lv in lvs {
        if find_lv_id(conn, parent_source_id, lv.lv_uuid)?.is_some() {
            continue;
        }
        add_source(
            conn,
            &NewSource {
                host_id,
                display_name: lv.display_name,
                backend_kind: "lv",
                // "logical" so the tree draws it as a volume, same
                // convention as an APFS volume/VSS snapshot.
                device_kind: Some("logical"),
                // Reused as the dedup key, same as a VSS snapshot's own
                // store GUID -- an LV's UUID plays exactly the same role.
                volume_uuid: Some(lv.lv_uuid),
                size_bytes: Some(lv.size_bytes),
                parent_source_id: Some(parent_source_id),
                ..Default::default()
            },
        )?;
    }
    Ok(())
}

/// One iPhone/iPad backup found in a volume (`filesystem::ios_backup`): the
/// folder holding its `Manifest.db`, as a path of that volume. Its parent is
/// the volume's own row; the folder is the dedup key, in the `volume_uuid`
/// column as an LV's UUID is (unique below one parent).
pub struct IosBackupChild<'a> {
    pub display_name: &'a str,
    pub folder: &'a str,
}

/// Records phone backups under the volume `parent_source_id`. Idempotent: a
/// known folder is left as it is.
pub fn record_ios_backup_children(
    conn: &Connection,
    host_id: i64,
    parent_source_id: i64,
    backups: &[IosBackupChild],
) -> Result<Vec<i64>, CaseError> {
    let mut added = Vec::new();
    for b in backups {
        if let Some(id) = find_ios_backup_id(conn, parent_source_id, b.folder)? {
            // Recorded before the name said its model and date (just the phone's
            // name): it takes the fuller one. A name that does not start the new
            // one is the examiner's own, and stays.
            conn.execute(
                "UPDATE source SET display_name = ?2
                 WHERE id = ?1 AND display_name <> ?2 AND substr(?2, 1, length(display_name)) = display_name",
                rusqlite::params![id, b.display_name],
            )?;
            continue;
        }
        added.push(add_source(
            conn,
            &NewSource {
                host_id,
                display_name: b.display_name,
                backend_kind: "ios_backup",
                // "logical": the tree draws it as a volume.
                device_kind: Some("logical"),
                volume_uuid: Some(b.folder),
                parent_source_id: Some(parent_source_id),
                ..Default::default()
            },
        )?);
    }
    Ok(added)
}

pub fn find_ios_backup_id(
    conn: &Connection,
    parent_source_id: i64,
    folder: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND volume_uuid = ?2 AND backend_kind = 'ios_backup'
         LIMIT 1",
        rusqlite::params![parent_source_id, folder],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// A file of a volume added as a source of its own (a virtual machine's disk the
/// examiner found, a memory dump, an archive, an unknown file). It is a source of
/// **the host of the volume that holds it** -- a root of that host, beside the
/// image the volume is in, never nested under the volume. Where the file is stays
/// recorded: `volume_uuid` is `<the volume's row>|<the file's address in it>`
/// ([`volume_file_key`]), `origin_path` its path there, and **what the examiner
/// said it is** is in `device_kind` (`disk`, `memory`, `archive`, `virtual_disk`:
/// [`FILE_KINDS`]).
pub const VOLUME_FILE: &str = "volume_file";

/// What a file added as a source can be told to be.
pub const FILE_KINDS: [&str; 4] = ["disk", "memory", "archive", "virtual_disk"];

pub struct VolumeFileChild<'a> {
    pub display_name: &'a str,
    pub address: &'a str,
    pub path: &'a str,
    pub kind: &'a str,
    pub size_bytes: u64,
}

/// The `volume_uuid` of a volume file: its volume's row and its address there.
pub fn volume_file_key(volume_source_id: i64, address: &str) -> String {
    format!("{volume_source_id}|{address}")
}

/// Splits [`volume_file_key`] back: the volume's row and the file's address.
pub fn parse_volume_file_key(key: &str) -> Option<(i64, &str)> {
    let (volume, address) = key.split_once('|')?;
    Some((volume.parse().ok()?, address))
}

/// Records `file` of the volume `volume_source_id` as a root source of the volume's
/// host (`host_id`). Idempotent: the same file of the same volume is the same
/// source (its kind is updated: the examiner may have been wrong). Returns its row id.
pub fn record_volume_file(
    conn: &Connection,
    host_id: i64,
    volume_source_id: i64,
    file: &VolumeFileChild,
) -> Result<i64, CaseError> {
    if !FILE_KINDS.contains(&file.kind) {
        return Err(CaseError::InvalidReference(format!(
            "unknown kind of source file: {}",
            file.kind
        )));
    }
    if let Some(id) = find_volume_file_id(conn, volume_source_id, file.address)? {
        conn.execute(
            "UPDATE source SET device_kind = ?2 WHERE id = ?1",
            rusqlite::params![id, file.kind],
        )?;
        return Ok(id);
    }
    add_source(
        conn,
        &NewSource {
            host_id,
            display_name: file.display_name,
            backend_kind: VOLUME_FILE,
            origin_path: Some(file.path),
            device_kind: Some(file.kind),
            volume_uuid: Some(&volume_file_key(volume_source_id, file.address)),
            size_bytes: Some(file.size_bytes),
            ..Default::default()
        },
    )
}

pub fn find_volume_file_id(
    conn: &Connection,
    volume_source_id: i64,
    address: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND volume_uuid = ?1 AND backend_kind = 'volume_file'
         LIMIT 1",
        rusqlite::params![volume_file_key(volume_source_id, address)],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// One state of a virtual machine disk to record under its image
/// (`datasource::vdisk::snapshots`): an earlier or later disk of its
/// snapshot chain, or a QCOW2 internal snapshot. Its stable key (relative
/// file path or snapshot id) is the dedup key, in the `volume_uuid` column
/// as an LV's UUID is.
pub struct VmSnapshotChild<'a> {
    pub display_name: &'a str,
    pub key: &'a str,
    pub size_bytes: u64,
}

/// Records virtual machine snapshots directly under the image's own row.
/// Idempotent: a known key is left as it is.
pub fn record_vm_snapshot_children(
    conn: &Connection,
    host_id: i64,
    parent_source_id: i64,
    snapshots: &[VmSnapshotChild],
) -> Result<(), CaseError> {
    for snap in snapshots {
        if find_vm_snapshot_id(conn, parent_source_id, snap.key)?.is_some() {
            continue;
        }
        add_source(
            conn,
            &NewSource {
                host_id,
                display_name: snap.display_name,
                backend_kind: "vm_snapshot",
                // A whole disk (its partitions nest under it), like an
                // image.
                volume_uuid: Some(snap.key),
                size_bytes: Some(snap.size_bytes),
                parent_source_id: Some(parent_source_id),
                ..Default::default()
            },
        )?;
    }
    Ok(())
}

pub fn find_vm_snapshot_id(
    conn: &Connection,
    parent_source_id: i64,
    key: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND volume_uuid = ?2 AND backend_kind = 'vm_snapshot'
         LIMIT 1",
        rusqlite::params![parent_source_id, key],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// One local APFS snapshot to record under its volume (`crate::apfs::
/// catalog::list_snapshots`) -- e.g. the sealed `com.apple.os.update-...`
/// snapshot every Big Sur+ system volume carries. Like `ApfsVolumeChild`
/// (never `VssSnapshotChild`/`LvChild`), no `size_bytes` of its own: a
/// snapshot is a tree-level, copy-on-write view of the *same* container,
/// not a separate byte range. `xid` (its own transaction id, permanent and
/// never reused) is the dedup key, reusing the `volume_uuid` column the
/// same way a VSS snapshot's store GUID does.
pub struct ApfsSnapshotChild<'a> {
    pub display_name: &'a str,
    pub xid: u64,
}

/// Records local APFS snapshots under `apfs_volume_source_id` (an
/// `ApfsVolumeChild` row `record_partition_children` already created) --
/// the one nesting level deeper than an APFS volume, same "arbitrary
/// parent" shape as [`record_lvm_children`] rather than
/// `record_partition_children`'s own fixed partition-then-volume nesting,
/// since a volume (not a partition) is always the parent here. Idempotent:
/// an already-recorded snapshot (same volume + xid) is left as-is.
pub fn record_apfs_snapshot_children(
    conn: &Connection,
    host_id: i64,
    apfs_volume_source_id: i64,
    snapshots: &[ApfsSnapshotChild],
) -> Result<(), CaseError> {
    for snap in snapshots {
        let xid_text = snap.xid.to_string();
        if find_apfs_snapshot_id(conn, apfs_volume_source_id, &xid_text)?.is_some() {
            continue;
        }
        add_source(
            conn,
            &NewSource {
                host_id,
                display_name: snap.display_name,
                backend_kind: "apfs_snapshot",
                device_kind: Some("logical"),
                volume_uuid: Some(&xid_text),
                parent_source_id: Some(apfs_volume_source_id),
                ..Default::default()
            },
        )?;
    }
    Ok(())
}

/// The id of an already-recorded APFS snapshot of `apfs_volume_source_id`
/// with this `xid` (as text) -- the `apfs_snapshot` counterpart of
/// `find_apfs_volume_id`.
pub fn find_apfs_snapshot_id(
    conn: &Connection,
    apfs_volume_source_id: i64,
    xid_text: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND volume_uuid = ?2 AND backend_kind = 'apfs_snapshot'
         LIMIT 1",
        rusqlite::params![apfs_volume_source_id, xid_text],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// The id of an already-recorded LV of `parent_source_id` with this
/// `lv_uuid` -- the `lv` counterpart of `find_vss_snapshot_id`.
pub fn find_lv_id(
    conn: &Connection,
    parent_source_id: i64,
    lv_uuid: &str,
) -> Result<Option<i64>, CaseError> {
    conn.query_row(
        "SELECT id FROM source WHERE deleted_on IS NULL
           AND parent_source_id = ?1 AND volume_uuid = ?2 AND backend_kind = 'lv'
         LIMIT 1",
        rusqlite::params![parent_source_id, lv_uuid],
        |row| row.get(0),
    )
    .optional()
    .map_err(CaseError::from)
}

/// What a folder walk found -- `cancelled` lets the caller (`add_folder`'s
/// background thread) report an honest `folder://done` even when the walk
/// was stopped early rather than finished, without conflating that with a
/// real error (a `CaseError` would suggest something went wrong, not "the
/// user clicked Cancel").
pub struct FolderWalkOutcome {
    pub found: u64,
    pub cancelled: bool,
}

/// How many newly-recorded (or already-known) entries between one
/// `on_progress` call and the next -- batched like `SearchMatchPayload`
/// rather than once per file, so a folder with tens of thousands of entries
/// doesn't flood the frontend with one IPC round-trip per file.
const PROGRESS_BATCH: u64 = 200;

/// Recursively records `root_path`'s own contents as case sources nested
/// under `root_source_id` (already created by the caller, `add_folder`) --
/// every subfolder becomes its own `backend_kind: "folder"` row (a pure
/// container, never itself opened -- see this module's top-level doc
/// comment on why a folder has no `DataSource` of its own), every file a
/// `backend_kind: "local_file"` row (the exact string `open_file` already
/// tags a plain file with, so reopening one of these later needs no new
/// code at all -- `record_source_in_case`'s existing `find_id` lookup by
/// `origin_path` already recognizes it).
///
/// Symlinks are skipped entirely (`DirEntry::metadata` does not follow
/// them: one is neither a file nor a folder there -- avoids both cycles and
/// escaping the picked folder). An unreadable
/// subfolder (permission denied) only fails its own `read_dir`, treated as
/// empty rather than aborting the rest of the walk -- one unreachable
/// corner is never a reason to lose everything else, the same tolerance
/// `OpenDevice::Failed` already extends to a single unreadable device.
///
/// Idempotent like `record_partition_children`: every insertion is preceded
/// by a `find_id` lookup by `origin_path`, so a re-walk after a partial,
/// cancelled run picks up where it left off instead of duplicating what's
/// already recorded.
///
/// The case is lent a moment at a time, never for the whole walk.
pub fn record_folder_tree(
    case: Parts,
    host_id: i64,
    root_source_id: i64,
    root_path: &Path,
    cancel: &CancellationToken,
    on_progress: &mut dyn FnMut(u64),
) -> Result<FolderWalkOutcome, CaseError> {
    let mut found: u64 = 0;
    // The folders left to read: their row, their path.
    let mut folders = vec![(root_source_id, root_path.to_path_buf())];
    while let Some((parent, dir)) = folders.pop() {
        if cancel.is_cancelled() {
            break;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let entries = entries.flatten().take_while(|_| !cancel.is_cancelled());
        each(case, entries, |conn, entry| {
            let Ok(metadata) = entry.metadata() else {
                return Ok(());
            };
            // A symlink is neither.
            let (is_dir, is_file) = (metadata.is_dir(), metadata.is_file());
            if !is_dir && !is_file {
                return Ok(());
            }
            let path = entry.path();
            let path_str = path.to_string_lossy();
            let row = match find_id(conn, Some(&path_str), None, None)? {
                Some(known) => known,
                None => {
                    let row = add_source(
                        conn,
                        &NewSource {
                            host_id,
                            display_name: &entry.file_name().to_string_lossy(),
                            backend_kind: if is_dir { "folder" } else { "local_file" },
                            origin_path: Some(&path_str),
                            parent_source_id: Some(parent),
                            created_on: metadata.created().ok().and_then(system_time_to_millis),
                            modified_on: metadata.modified().ok().and_then(system_time_to_millis),
                            accessed_on: metadata.accessed().ok().and_then(system_time_to_millis),
                            size_bytes: is_file.then_some(metadata.len()),
                            ..Default::default()
                        },
                    )?;
                    found += 1;
                    if found.is_multiple_of(PROGRESS_BATCH) {
                        on_progress(found);
                    }
                    row
                }
            };
            if is_dir {
                folders.push((row, path));
            }
            Ok(())
        })?;
    }
    on_progress(found);
    Ok(FolderWalkOutcome {
        found,
        cancelled: cancel.is_cancelled(),
    })
}

/// Milliseconds since the Unix epoch, same conversion
/// `source_commands::to_millis` already does for an opened `DataSource`'s
/// own `SourceMetadata.created/modified/accessed` -- `None` for a `SystemTime`
/// before the epoch (never happens in practice for a real host file, but a
/// clock reads as anything).
fn system_time_to_millis(t: std::time::SystemTime) -> Option<i64> {
    t.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as i64)
}

/// `root_id` and every descendant reachable through `parent_source_id`
/// chains -- built in memory from `list_sources`'s already-flat result
/// (a single `parent_id -> children` map, then a stack-based walk from
/// `root_id`) rather than a second `WITH RECURSIVE` query alongside
/// `soft_delete`'s -- `add_folder`'s caller needs exactly this shape right
/// after a folder walk finishes, to hand the frontend the whole new subtree
/// in one round trip (`buildPersistedTree` on the frontend then rebuilds
/// the nesting, the same helper a case reopen already uses for every
/// source at once).
pub fn list_subtree(conn: &Connection, root_id: i64) -> Result<Vec<PersistedSource>, CaseError> {
    let all = list_sources(conn)?;
    let mut children_of: HashMap<i64, Vec<usize>> = HashMap::new();
    for (i, s) in all.iter().enumerate() {
        if let Some(p) = s.parent_id {
            children_of.entry(p).or_default().push(i);
        }
    }
    let Some(root_index) = all.iter().position(|s| s.id == root_id) else {
        return Ok(Vec::new());
    };
    let mut keep = vec![root_index];
    let mut stack = vec![root_index];
    while let Some(i) = stack.pop() {
        let id = all[i].id;
        for &child_index in children_of.get(&id).into_iter().flatten() {
            keep.push(child_index);
            stack.push(child_index);
        }
    }
    keep.sort_unstable();
    Ok(all
        .into_iter()
        .enumerate()
        .filter(|(i, _)| keep.binary_search(i).is_ok())
        .map(|(_, s)| s)
        .collect())
}

pub struct PersistedSource {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub host_id: i64,
    pub display_name: String,
    pub backend_kind: String,
    pub origin_path: Option<String>,
    pub device_id: Option<String>,
    pub volume_uuid: Option<String>,
    pub device_kind: Option<String>,
    pub is_snapshot: bool,
    pub size_bytes: Option<u64>,
    pub display_timezone: Option<String>,
    pub partition_offset: Option<u64>,
    /// The host filesystem's own timestamps (§5.1) -- see `NewSource`'s own
    /// doc comment. `None` for anything but a folder/file added via
    /// "Ajouter un dossier…", or one added before this field existed.
    pub created_on: Option<i64>,
    pub modified_on: Option<i64>,
    pub accessed_on: Option<i64>,
}

/// Every non-deleted source recorded in the case (§6.4) — reopening a case
/// does not reopen these automatically (spec decision: shown as "not open"
/// nodes, reopened on click), so this is only ever read once, right after
/// `Case::open` succeeds. `parent_id` lets the frontend rebuild the same
/// disk/volume/snapshot nesting the tree had when it was added instead of
/// flattening it; `device_kind`/`is_snapshot` let it pick the same node
/// icon (physical disk / logical volume / snapshot) it had before too,
/// instead of falling back to a generic one once the live `DeviceInfo` a
/// freshly-added node reads them from isn't available anymore.
pub fn list_sources(conn: &Connection) -> Result<Vec<PersistedSource>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, parent_source_id, host_id, display_name, backend_kind, origin_path, device_id, volume_uuid, device_kind, is_snapshot, size_bytes, display_timezone, partition_offset, created_on, modified_on, accessed_on
         FROM source WHERE deleted_on IS NULL ORDER BY added_on",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(PersistedSource {
            id: row.get(0)?,
            parent_id: row.get(1)?,
            host_id: row.get(2)?,
            display_name: row.get(3)?,
            backend_kind: row.get(4)?,
            origin_path: row.get(5)?,
            device_id: row.get(6)?,
            volume_uuid: row.get(7)?,
            device_kind: row.get(8)?,
            is_snapshot: row.get(9)?,
            size_bytes: row.get::<_, Option<i64>>(10)?.map(|s| s as u64),
            display_timezone: row.get(11)?,
            partition_offset: row.get::<_, Option<i64>>(12)?.map(|o| o as u64),
            created_on: row.get(13)?,
            modified_on: row.get(14)?,
            accessed_on: row.get(15)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::{hosts, parts::in_hand, Case};

    #[test]
    fn record_subtree_preserves_parent_child_links() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SUBTREE", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "disk0").unwrap();

        let entries = vec![
            SubtreeEntry {
                device_id: "disk0",
                parent_device_id: None,
                volume_uuid: None,
                display_name: "disk0",
                device_kind: Some("physical"),
                is_snapshot: false,
                size_bytes: Some(1000),
            },
            SubtreeEntry {
                device_id: "disk0s1",
                parent_device_id: Some("disk0"),
                volume_uuid: Some("uuid-1"),
                display_name: "disk0s1",
                device_kind: Some("logical"),
                is_snapshot: false,
                size_bytes: Some(500),
            },
        ];
        record_subtree(conn, host_id, &entries).unwrap();

        let parent_id: i64 = find_id(conn, None, Some("disk0"), None).unwrap().unwrap();
        let child_parent: Option<i64> = conn
            .query_row(
                "SELECT parent_source_id FROM source WHERE device_id = 'disk0s1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(child_parent, Some(parent_id));
    }

    #[test]
    fn move_to_host_cascades_to_the_whole_subtree_leaving_siblings_alone() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MOVE-HOST", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_a = hosts::create_host(conn, "PC-A").unwrap();
        let host_b = hosts::create_host(conn, "PC-B").unwrap();

        let entries = vec![
            SubtreeEntry {
                device_id: "disk0",
                parent_device_id: None,
                volume_uuid: None,
                display_name: "disk0",
                device_kind: Some("physical"),
                is_snapshot: false,
                size_bytes: Some(1000),
            },
            SubtreeEntry {
                device_id: "disk0s1",
                parent_device_id: Some("disk0"),
                volume_uuid: Some("uuid-1"),
                display_name: "disk0s1",
                device_kind: Some("logical"),
                is_snapshot: false,
                size_bytes: Some(500),
            },
        ];
        let ids = record_subtree(conn, host_a, &entries).unwrap();
        // A sibling on the same host, added independently -- must not move.
        let sibling_id = add_source(
            conn,
            &NewSource {
                host_id: host_a,
                display_name: "other.dd",
                backend_kind: "raw_image",
                origin_path: Some("/tmp/other.dd"),
                ..Default::default()
            },
        )
        .unwrap();

        move_to_host(conn, ids["disk0"], host_b).unwrap();

        let host_of = |id: i64| -> i64 {
            conn.query_row("SELECT host_id FROM source WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        };
        assert_eq!(host_of(ids["disk0"]), host_b);
        assert_eq!(
            host_of(ids["disk0s1"]),
            host_b,
            "the child moves with its parent"
        );
        assert_eq!(host_of(sibling_id), host_a, "an unrelated source stays put");
    }

    #[test]
    fn record_subtree_returns_row_ids_and_soft_delete_cascades_to_children() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SUBTREE-DELETE", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "disk0").unwrap();

        let entries = vec![
            SubtreeEntry {
                device_id: "disk0",
                parent_device_id: None,
                volume_uuid: None,
                display_name: "disk0",
                device_kind: Some("physical"),
                is_snapshot: false,
                size_bytes: Some(1000),
            },
            SubtreeEntry {
                device_id: "disk0s1",
                parent_device_id: Some("disk0"),
                volume_uuid: Some("uuid-1"),
                display_name: "disk0s1",
                device_kind: Some("logical"),
                is_snapshot: false,
                size_bytes: Some(500),
            },
        ];
        let ids = record_subtree(conn, host_id, &entries).unwrap();
        let parent_id = ids["disk0"];
        let child_id = ids["disk0s1"];
        assert_eq!(
            find_id(conn, None, Some("disk0"), None).unwrap(),
            Some(parent_id)
        );
        assert_eq!(
            find_id(conn, None, Some("disk0s1"), Some("uuid-1")).unwrap(),
            Some(child_id)
        );

        soft_delete(conn, parent_id).unwrap();

        assert_eq!(find_id(conn, None, Some("disk0"), None).unwrap(), None);
        assert_eq!(
            find_id(conn, None, Some("disk0s1"), Some("uuid-1")).unwrap(),
            None,
            "the child must be cascaded, not left as an orphan"
        );
        let deleted_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM source WHERE deleted_on IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(deleted_count, 2);
    }

    #[test]
    fn record_subtree_does_not_duplicate_an_already_recorded_entry() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SUBTREE-2", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "disk0").unwrap();
        let entries = vec![SubtreeEntry {
            device_id: "disk0",
            parent_device_id: None,
            volume_uuid: Some("uuid-root"),
            display_name: "disk0",
            device_kind: Some("physical"),
            is_snapshot: false,
            size_bytes: Some(1000),
        }];

        record_subtree(conn, host_id, &entries).unwrap();
        record_subtree(conn, host_id, &entries).unwrap();

        let count: i64 = conn
            .query_row("SELECT count(*) FROM source", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn a_recorded_phone_backup_takes_the_fuller_name_and_keeps_the_examiners() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-IOS-NAMES", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "pc").unwrap();
        let volume = add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "volume",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let record = |name: &'static str, folder: &'static str| {
            record_ios_backup_children(
                conn,
                host_id,
                volume,
                &[IosBackupChild {
                    display_name: name,
                    folder,
                }],
            )
            .unwrap();
        };
        // Recorded with the phone's name only (before model and date were added).
        record("iPhone", "/a");
        record("iPhone", "/b");
        record("Le téléphone de Paul", "/c");
        let name_of = |folder: &str| -> String {
            let id = find_ios_backup_id(conn, volume, folder).unwrap().unwrap();
            conn.query_row("SELECT display_name FROM source WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        };
        let full = "iPhone · iPhone 13 Pro Max · 2025-01-02 03:04:05 UTC";
        record(full, "/a");
        assert_eq!(name_of("/a"), full);
        // Rewritten with the same name: unchanged; a name the new one does not
        // start with -- the examiner's -- is left.
        record(full, "/a");
        record(full, "/c");
        assert_eq!(name_of("/a"), full);
        assert_eq!(name_of("/c"), "Le téléphone de Paul");
        assert_eq!(name_of("/b"), "iPhone");
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM source WHERE backend_kind = 'ios_backup'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn record_partition_children_links_them_to_the_parent_and_dedupes() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-PARTITIONS", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();
        let image_id = add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                origin_path: Some("/tmp/disk.dd"),
                size_bytes: Some(1000),
                ..Default::default()
            },
        )
        .unwrap();

        let apfs_volumes = vec![
            ApfsVolumeChild {
                display_name: "Data — Macintosh HD",
                uuid: "AAAAAAAA-0000-0000-0000-000000000001",
                used_bytes: 4096,
                snapshots: &[],
            },
            ApfsVolumeChild {
                display_name: "Preboot",
                uuid: "AAAAAAAA-0000-0000-0000-000000000002",
                used_bytes: 512,
                snapshots: &[],
            },
        ];
        let children = vec![
            PartitionChildEntry {
                display_name: "P1 (Apple APFS)",
                offset: 512,
                size: 200,
                apfs_volumes: &apfs_volumes,
                vss_snapshots: &[],
                lvm_volumes: &[],
            },
            PartitionChildEntry {
                display_name: "P2",
                offset: 800,
                size: 100,
                apfs_volumes: &[],
                vss_snapshots: &[],
                lvm_volumes: &[],
            },
        ];
        let partition_ids = record_partition_children(conn, host_id, image_id, &children).unwrap();
        assert_eq!(partition_ids.len(), 2);
        // Re-recording the same offsets/uuids must not duplicate anything.
        record_partition_children(conn, host_id, image_id, &children).unwrap();

        // 2 partitions directly under the image.
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM source WHERE parent_source_id = ?1",
                [image_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);

        // 2 APFS volumes under P1, still just 2 after the re-record.
        let vol_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM source WHERE parent_source_id = ?1 AND backend_kind = 'apfs_volume'",
                [partition_ids[0]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(vol_count, 2);
        assert!(find_apfs_volume_id(
            conn,
            partition_ids[0],
            "AAAAAAAA-0000-0000-0000-000000000002"
        )
        .unwrap()
        .is_some());
        assert!(
            find_apfs_volume_id(conn, partition_ids[1], "whatever")
                .unwrap()
                .is_none(),
            "P2 is not APFS and has no volumes"
        );

        let p1_id = find_partition_child_id(conn, image_id, 512)
            .unwrap()
            .unwrap();
        let (backend_kind, size_bytes): (String, Option<i64>) = conn
            .query_row(
                "SELECT backend_kind, size_bytes FROM source WHERE id = ?1",
                [p1_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(backend_kind, "partition");
        assert_eq!(size_bytes, Some(200));

        assert_eq!(find_partition_child_id(conn, image_id, 999).unwrap(), None);
    }

    #[test]
    fn record_partition_children_refreshes_a_stale_display_name_on_rescan() {
        // A partition recorded under an older/buggier detection (e.g. a
        // BitLocker volume once misread as "FAT32") must pick up the
        // corrected label the next time the image is rescanned -- there is
        // no rename command for a partition, so its name is only ever a
        // detection result, never a user edit to preserve.
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-STALE-LABEL", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();
        let image_id = add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "disk.E01",
                backend_kind: "e01_image",
                origin_path: Some("/tmp/disk.E01"),
                size_bytes: Some(1000),
                ..Default::default()
            },
        )
        .unwrap();

        let stale = vec![PartitionChildEntry {
            display_name: "FAT32",
            offset: 512,
            size: 200,
            apfs_volumes: &[],
            vss_snapshots: &[],
            lvm_volumes: &[],
        }];
        let ids_before = record_partition_children(conn, host_id, image_id, &stale).unwrap();

        let corrected = vec![PartitionChildEntry {
            display_name: "BitLocker",
            offset: 512,
            size: 200,
            apfs_volumes: &[],
            vss_snapshots: &[],
            lvm_volumes: &[],
        }];
        let ids_after = record_partition_children(conn, host_id, image_id, &corrected).unwrap();

        assert_eq!(ids_before, ids_after, "same case row, not a duplicate");
        let display_name: String = conn
            .query_row(
                "SELECT display_name FROM source WHERE id = ?1",
                [ids_after[0]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(display_name, "BitLocker");
    }

    #[test]
    fn find_host_id_recovers_the_host_of_an_already_recorded_entry() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SUBTREE-3", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "disk0").unwrap();
        record_subtree(
            conn,
            host_id,
            &[SubtreeEntry {
                device_id: "disk0",
                parent_device_id: None,
                volume_uuid: Some("uuid-root"),
                display_name: "disk0",
                device_kind: Some("physical"),
                is_snapshot: false,
                size_bytes: None,
            }],
        )
        .unwrap();

        let found = find_host_id(conn, "disk0", Some("uuid-root")).unwrap();
        assert_eq!(found, Some(host_id));
    }

    #[test]
    fn source_display_timezone_round_trips_via_set_and_host_and_timezone_of() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SOURCE-TZ", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();
        let source_id = add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "test.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/test.dd"),
                ..Default::default()
            },
        )
        .unwrap();

        let (found_host, found_tz) = host_and_timezone_of(conn, source_id).unwrap();
        assert_eq!(found_host, host_id);
        assert_eq!(found_tz, None);

        set_source_display_timezone(conn, source_id, Some("Europe/Paris")).unwrap();
        let (_, found_tz) = host_and_timezone_of(conn, source_id).unwrap();
        assert_eq!(found_tz, Some("Europe/Paris".to_string()));

        set_source_display_timezone(conn, source_id, None).unwrap();
        let (_, found_tz) = host_and_timezone_of(conn, source_id).unwrap();
        assert_eq!(found_tz, None);
    }

    fn folder_root(conn: &Connection, host_id: i64, path: &std::path::Path) -> i64 {
        add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "root",
                backend_kind: "folder",
                origin_path: Some(&path.to_string_lossy()),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn record_folder_tree_links_nested_files_and_subfolders() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FOLDER", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();

        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        std::fs::write(evidence.join("a.txt"), b"hello").unwrap();
        let sub = evidence.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), b"world").unwrap();

        let root_id = folder_root(conn, host_id, &evidence);
        let cancel = CancellationToken::new();
        let outcome = record_folder_tree(
            &in_hand(conn),
            host_id,
            root_id,
            &evidence,
            &cancel,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(outcome.found, 3); // a.txt, sub/, sub/b.txt
        assert!(!outcome.cancelled);

        let a_path = evidence.join("a.txt").to_string_lossy().into_owned();
        let a_id = find_id(conn, Some(&a_path), None, None).unwrap().unwrap();
        let (_, backend_kind): (Option<i64>, String) = conn
            .query_row(
                "SELECT parent_source_id, backend_kind FROM source WHERE id = ?1",
                [a_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(backend_kind, "local_file");

        let sub_path = sub.to_string_lossy().into_owned();
        let sub_id = find_id(conn, Some(&sub_path), None, None).unwrap().unwrap();
        let (sub_parent, sub_kind): (Option<i64>, String) = conn
            .query_row(
                "SELECT parent_source_id, backend_kind FROM source WHERE id = ?1",
                [sub_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(sub_parent, Some(root_id));
        assert_eq!(sub_kind, "folder");

        let b_path = sub.join("b.txt").to_string_lossy().into_owned();
        let b_id = find_id(conn, Some(&b_path), None, None).unwrap().unwrap();
        let b_parent: Option<i64> = conn
            .query_row(
                "SELECT parent_source_id FROM source WHERE id = ?1",
                [b_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(b_parent, Some(sub_id));
    }

    #[test]
    fn record_folder_tree_captures_the_host_filesystems_own_dates() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FOLDER-DATES", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();

        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        std::fs::write(evidence.join("a.txt"), b"hello").unwrap();
        let sub = evidence.join("sub");
        std::fs::create_dir(&sub).unwrap();

        let root_id = folder_root(conn, host_id, &evidence);
        let cancel = CancellationToken::new();
        record_folder_tree(
            &in_hand(conn),
            host_id,
            root_id,
            &evidence,
            &cancel,
            &mut |_| {},
        )
        .unwrap();

        let sources = list_sources(conn).unwrap();
        let file = sources.iter().find(|s| s.display_name == "a.txt").unwrap();
        // `created`/`accessed` aren't reliable on every OS/filesystem (some
        // don't track one or the other), but `modified` always is -- a file
        // this test itself just wrote is never `None`.
        assert!(file.modified_on.is_some());
        assert!(file.modified_on.unwrap() > 0);

        let folder = sources.iter().find(|s| s.display_name == "sub").unwrap();
        assert!(folder.modified_on.is_some());
    }

    #[test]
    fn record_folder_tree_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FOLDER-2", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();

        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        std::fs::write(evidence.join("a.txt"), b"hello").unwrap();

        let root_id = folder_root(conn, host_id, &evidence);
        let cancel = CancellationToken::new();
        record_folder_tree(
            &in_hand(conn),
            host_id,
            root_id,
            &evidence,
            &cancel,
            &mut |_| {},
        )
        .unwrap();
        record_folder_tree(
            &in_hand(conn),
            host_id,
            root_id,
            &evidence,
            &cancel,
            &mut |_| {},
        )
        .unwrap();

        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM source WHERE parent_source_id = ?1",
                [root_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    #[cfg(unix)]
    fn record_folder_tree_skips_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FOLDER-SYMLINK", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();

        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        let real = dir.path().join("outside.txt");
        std::fs::write(&real, b"hello").unwrap();
        std::os::unix::fs::symlink(&real, evidence.join("link.txt")).unwrap();

        let root_id = folder_root(conn, host_id, &evidence);
        let cancel = CancellationToken::new();
        let outcome = record_folder_tree(
            &in_hand(conn),
            host_id,
            root_id,
            &evidence,
            &cancel,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(outcome.found, 0);
    }

    #[test]
    fn record_folder_tree_stops_when_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FOLDER-CANCEL", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();

        let evidence = dir.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        std::fs::write(evidence.join("a.txt"), b"hello").unwrap();

        let root_id = folder_root(conn, host_id, &evidence);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let outcome = record_folder_tree(
            &in_hand(conn),
            host_id,
            root_id,
            &evidence,
            &cancel,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(outcome.found, 0);
        assert!(outcome.cancelled);
    }

    #[test]
    fn list_subtree_returns_only_the_root_and_its_descendants() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SUBTREE-FETCH", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();

        let evidence_a = dir.path().join("a");
        std::fs::create_dir(&evidence_a).unwrap();
        std::fs::write(evidence_a.join("f.txt"), b"hello").unwrap();
        let root_a = folder_root(conn, host_id, &evidence_a);
        let cancel = CancellationToken::new();
        record_folder_tree(
            &in_hand(conn),
            host_id,
            root_a,
            &evidence_a,
            &cancel,
            &mut |_| {},
        )
        .unwrap();

        let evidence_b = dir.path().join("b");
        std::fs::create_dir(&evidence_b).unwrap();
        std::fs::write(evidence_b.join("g.txt"), b"world").unwrap();
        let root_b = folder_root(conn, host_id, &evidence_b);
        record_folder_tree(
            &in_hand(conn),
            host_id,
            root_b,
            &evidence_b,
            &cancel,
            &mut |_| {},
        )
        .unwrap();

        let subtree = list_subtree(conn, root_a).unwrap();
        assert_eq!(subtree.len(), 2); // root_a itself + f.txt
        assert!(subtree.iter().any(|s| s.id == root_a));
        assert!(subtree.iter().all(|s| s.id != root_b));
    }

    #[test]
    fn record_apfs_snapshot_children_nests_under_the_volume_and_dedupes() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-APFS-SNAPSHOTS", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "PC-A").unwrap();
        let image_id = add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "disk.dmg",
                backend_kind: "dmg_image",
                origin_path: Some("/tmp/disk.dmg"),
                ..Default::default()
            },
        )
        .unwrap();
        let snapshots = vec![ApfsSnapshotChild {
            display_name: "com.apple.os.update-TEST",
            xid: 40,
        }];
        let apfs_volumes = vec![ApfsVolumeChild {
            display_name: "Système — Macintosh HD",
            uuid: "AAAAAAAA-0000-0000-0000-000000000001",
            used_bytes: 4096,
            snapshots: &snapshots,
        }];
        let children = vec![PartitionChildEntry {
            display_name: "P1 (Apple APFS)",
            offset: 512,
            size: 200,
            apfs_volumes: &apfs_volumes,
            vss_snapshots: &[],
            lvm_volumes: &[],
        }];
        // Nesting the snapshot directly in the same call that records the
        // volume is the normal path now (`record_partition_children`'s own
        // recursion into `apfs_volumes[].snapshots`); recording again must
        // not duplicate it.
        let partition_ids = record_partition_children(conn, host_id, image_id, &children).unwrap();
        record_partition_children(conn, host_id, image_id, &children).unwrap();
        let volume_id = find_apfs_volume_id(
            conn,
            partition_ids[0],
            "AAAAAAAA-0000-0000-0000-000000000001",
        )
        .unwrap()
        .unwrap();

        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM source WHERE parent_source_id = ?1 AND backend_kind = 'apfs_snapshot'",
                [volume_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert!(find_apfs_snapshot_id(conn, volume_id, "40")
            .unwrap()
            .is_some());
        assert!(find_apfs_snapshot_id(conn, volume_id, "99")
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_file_of_a_volume_is_a_source_keyed_by_its_address_and_keeps_the_kind_said() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-VOLFILE", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "pc").unwrap();
        let volume = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "C:",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let file = |kind| VolumeFileChild {
            display_name: "vm.vmdk",
            address: "ntfs:42-3",
            path: "/VMs/vm.vmdk",
            kind,
            size_bytes: 1 << 30,
        };
        let id = record_volume_file(conn, host, volume, &file("virtual_disk")).unwrap();
        // Again: the same source, with the kind the examiner chose last.
        assert_eq!(
            record_volume_file(conn, host, volume, &file("disk")).unwrap(),
            id
        );
        assert_eq!(
            find_volume_file_id(conn, volume, "ntfs:42-3").unwrap(),
            Some(id)
        );
        assert_eq!(
            find_volume_file_id(conn, volume, "ntfs:43-1").unwrap(),
            None
        );
        let row = list_sources(conn)
            .unwrap()
            .into_iter()
            .find(|s| s.id == id)
            .unwrap();
        assert_eq!(
            (
                row.backend_kind.as_str(),
                row.parent_id,
                row.origin_path.as_deref()
            ),
            // A root of the host, not nested under the volume.
            ("volume_file", None, Some("/VMs/vm.vmdk"))
        );
        assert_eq!(
            row.volume_uuid.as_deref().and_then(parse_volume_file_key),
            Some((volume, "ntfs:42-3"))
        );
        assert_eq!(row.device_kind.as_deref(), Some("disk"));
        // It belongs to the host of the volume that holds it.
        assert_eq!(row.host_id, host);
        assert!(record_volume_file(conn, host, volume, &file("nonsense")).is_err());
        // Its path is not a host's: a host file of the same path is another source.
        assert_eq!(
            find_id(conn, Some("/VMs/vm.vmdk"), None, None).unwrap(),
            None
        );
        assert_eq!(find_id(conn, None, None, Some("ntfs:42-3")).unwrap(), None);
    }

    /// A folder added to the case holds its subfolders: nothing is written
    /// there. A folder beside it is free, and so is the folder of the case.
    #[test]
    fn an_output_inside_a_folder_source_is_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(&dir.path().join("case"), "T", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "pc").unwrap();
        let evidence = dir.path().join("evidence");
        std::fs::create_dir_all(evidence.join("sub")).unwrap();
        std::fs::create_dir_all(dir.path().join("out")).unwrap();
        add_source(
            conn,
            &NewSource {
                host_id,
                display_name: "Pièces",
                backend_kind: "folder",
                origin_path: Some(&evidence.to_string_lossy()),
                ..Default::default()
            },
        )
        .unwrap();
        let held = |p: &Path| super::evidence(conn).unwrap().holding(p);
        assert_eq!(held(&evidence.join("sub")).as_deref(), Some("Pièces"));
        assert_eq!(held(&evidence.join("sub/..")).as_deref(), Some("Pièces"));
        assert_eq!(held(&dir.path().join("out")), None);
        assert_eq!(held(dir.path()), None);
    }

    /// The folder of a phone's extraction is evidence though only its ZIP is a source; the folder of
    /// any other ZIP is not.
    #[test]
    fn an_output_beside_a_phones_extraction_is_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(&dir.path().join("case"), "T", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "phone").unwrap();
        for folder in ["graykey", "ufed/FFS 01", "plain"] {
            let folder = dir.path().join(folder);
            std::fs::create_dir_all(folder.join("sub")).unwrap();
            let zip = folder.join("R1_files_full.zip");
            std::fs::write(&zip, b"PK").unwrap();
            add_source(
                conn,
                &NewSource {
                    host_id,
                    display_name: "R1",
                    backend_kind: "local_file",
                    origin_path: Some(&zip.to_string_lossy()),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("graykey/R1_keychain.plist"), b"").unwrap();
        let ufd = "[Dumps]\nFileDump=R1_files_full.zip\n";
        std::fs::write(dir.path().join("ufed/FFS 01/phone.ufd"), ufd).unwrap();
        let held = |p: &str| evidence(conn).unwrap().holding(&dir.path().join(p));
        assert_eq!(held("ufed/FFS 01/sub").as_deref(), Some("R1"));
        assert_eq!(held("ufed"), None);
        std::fs::write(dir.path().join("ufed/EvidenceCollection.ufdx"), b"").unwrap();
        assert_eq!(held("ufed").as_deref(), Some("R1"));
        assert_eq!(held("graykey").as_deref(), Some("R1"));
        assert_eq!(held("graykey/sub").as_deref(), Some("R1"));
        assert_eq!(held("plain"), None);
    }
}
